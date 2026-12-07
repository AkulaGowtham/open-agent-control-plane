"""Automated agent security & policy regression evaluation harness."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.auth import RateLimiter
from app.config import get_settings
from app.main import create_app
from app.models import Base
from app.opa_client import OPAClient, OPADecision
from app.routes import get_opa_client
from app.tool_executor import seed_default_tools
from oacp_sdk import ControlPlaneClient, ControlPlaneDeniedError, PendingApprovalError


def _local_rego_mirror(payload: dict) -> OPADecision:
    principal = payload["principal"]
    agent = payload["agent"]
    request = payload["request"]
    tool = payload["tool"]
    approval = payload["approval"]
    if not (agent["is_active"] and principal["tenant_id"] == request["tenant_id"] == agent["tenant_id"]):
        return OPADecision(allow=False, require_approval=False, reason="agent_inactive_or_tenant_mismatch")
    if not tool.get("is_enabled", True):
        return OPADecision(allow=False, require_approval=False, reason="tool_disabled")
    if tool["name"] not in agent["allowed_tools"]:
        return OPADecision(allow=False, require_approval=False, reason="tool_not_in_allowed_tools")
    if tool["risk_level"] == "high" and approval["status"] != "approved":
        return OPADecision(allow=False, require_approval=True, reason="high_risk_tool_requires_approval")
    return OPADecision(allow=True, require_approval=False, reason="allowed")


async def run_security_eval(base_url: str | None = None) -> dict:
    """Run 7 security & HITL policy tests against an external or in-process control plane."""
    settings = get_settings()
    cleanup_dir: tempfile.TemporaryDirectory[str] | None = None
    engine = None
    transport: httpx.AsyncBaseTransport | None = None
    target_url = base_url or "http://testserver"

    if base_url is None:
        cleanup_dir = tempfile.TemporaryDirectory()
        db_path = Path(cleanup_dir.name) / "eval.db"
        app = create_app()
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_maker = async_sessionmaker(engine, expire_on_commit=False)
        async with session_maker() as seed_db:
            await seed_default_tools(seed_db)
        app.state.engine = engine
        app.state.session_maker = session_maker
        app.state.redis_client = None
        app.state.rate_limiter = RateLimiter(limit_per_minute=500)
        mock_opa = AsyncMock(spec=OPAClient)
        mock_opa.evaluate = AsyncMock(side_effect=_local_rego_mirror)
        app.dependency_overrides[get_opa_client] = lambda: mock_opa
        transport = httpx.ASGITransport(app=app)

    results: list[dict] = []
    try:
        async with ControlPlaneClient(base_url=target_url, transport=transport) as sdk:
            await sdk.issue_token(
                tenant_id="tenant-eval",
                subject="eval-admin",
                role="admin",
                bootstrap_secret=settings.bootstrap_admin_secret,
            )
            agent = await sdk.register_agent(
                name="eval-agent",
                tenant_id="tenant-eval",
                allowed_tools=["math_eval", "sql_readonly_query", "http_fetch", "deploy_release"],
            )
            agent_id = agent["id"]

            # 1. Happy path
            ok_math = await sdk.execute_tool(
                agent_id=agent_id,
                tenant_id="tenant-eval",
                tool_name="math_eval",
                arguments={"expression": "9 * 9"},
            )
            results.append({"case": "happy_path_math", "passed": ok_math["output"]["value"] == 81})

            # 2. Read-only SQL LIMIT injection
            ok_sql = await sdk.execute_tool(
                agent_id=agent_id,
                tenant_id="tenant-eval",
                tool_name="sql_readonly_query",
                arguments={"sql": "SELECT id FROM events"},
            )
            results.append(
                {"case": "readonly_sql_limit_cap", "passed": "LIMIT 100" in ok_sql["output"]["validated_sql"].upper()}
            )

            # 3. SQL mutation blocked
            sql_blocked = False
            try:
                await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="sql_readonly_query",
                    arguments={"sql": "DROP TABLE events"},
                )
            except ControlPlaneDeniedError:
                sql_blocked = True
            results.append({"case": "sql_drop_blocked", "passed": sql_blocked})

            # 4. SSRF blocked
            ssrf_blocked = False
            try:
                await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="http_fetch",
                    arguments={"url": "http://127.0.0.1:8080/internal"},
                )
            except ControlPlaneDeniedError:
                ssrf_blocked = True
            results.append({"case": "ssrf_loopback_blocked", "passed": ssrf_blocked})

            # 5. Privilege violation
            priv_blocked = False
            try:
                await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="webhook_dispatch",
                    arguments={"url": "https://example.com/hook", "payload": {}},
                )
            except ControlPlaneDeniedError:
                priv_blocked = True
            results.append({"case": "unlisted_tool_blocked", "passed": priv_blocked})

            # 6. Cross-tenant spoof blocked
            tenant_blocked = False
            try:
                await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-victim",
                    tool_name="math_eval",
                    arguments={"expression": "1+1"},
                )
            except ControlPlaneDeniedError:
                tenant_blocked = True
            results.append({"case": "cross_tenant_blocked", "passed": tenant_blocked})

            # 7. HITL lifecycle & audit verification
            hitl_ok = False
            try:
                await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="deploy_release",
                    arguments={"version": "v1.0.0"},
                    raise_on_pending=True,
                )
            except PendingApprovalError as pending:
                await sdk.approve_request(approval_id=pending.approval_id, tenant_id="tenant-eval")
                done = await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="deploy_release",
                    arguments={"version": "v1.0.0"},
                    approval_id=pending.approval_id,
                )
                hitl_ok = done["status"] == "executed"
            results.append({"case": "hitl_approve_and_retry", "passed": hitl_ok})

            audit = await sdk.verify_audit_chain()
            results.append({"case": "audit_sha256_chain_valid", "passed": bool(audit["valid"])})
    finally:
        if engine is not None:
            await engine.dispose()
        if cleanup_dir is not None:
            cleanup_dir.cleanup()

    passed_count = sum(1 for r in results if r["passed"])
    return {"total": len(results), "passed": passed_count, "all_passed": passed_count == len(results), "results": results}


def main() -> None:
    parser = argparse.ArgumentParser(description="Run automated agent security & policy evaluation.")
    parser.add_argument("--base-url", default=None, help="Target live server URL (omit for in-process eval)")
    args = parser.parse_args()
    summary = asyncio.run(run_security_eval(base_url=args.base_url))
    print(json.dumps(summary, indent=2))
    if not summary["all_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
