"""Production test matrix: auth/RBAC, 4-tier OPA security, real OPA HTTP, SQL/SSRF safety, hash-chain, rate limits, and Alembic."""

import asyncio
import os
import shutil
import socket
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.auth import RateLimiter, create_access_token
from app.config import Settings, get_settings, validate_runtime_security
from app.main import create_app
from app.models import Agent, ApprovalRequest, AuditLog, Base
from app.opa_client import OPAClient, OPADecision
from app.routes import get_opa_client
from app.tool_executor import seed_default_tools
from benchmarks.agent_security_eval import run_security_eval
from oacp_sdk import ControlPlaneClient, ControlPlaneDeniedError, PendingApprovalError

REPO_ROOT = Path(__file__).resolve().parents[1]


def _find_opa_binary() -> str | None:
    on_path = shutil.which("opa")
    if on_path:
        return on_path
    candidate = Path.home() / ".local" / "bin" / ("opa.exe" if os.name == "nt" else "opa")
    return str(candidate) if candidate.exists() else None


def simulate_agent_authz_rego(payload: dict) -> OPADecision:
    """Mirror policies/agent_authz.rego evaluation rules for isolated unit tests."""
    principal = payload["principal"]
    agent = payload["agent"]
    request = payload["request"]
    tool = payload["tool"]
    approval = payload["approval"]

    tenant_matches = (
        agent["is_active"] is True
        and principal["tenant_id"] == request["tenant_id"]
        and agent["tenant_id"] == request["tenant_id"]
    )
    tool_enabled = tool.get("is_enabled", True) is True
    tool_permitted = tool["name"] in agent["allowed_tools"]
    is_high_risk = tool["risk_level"] == "high"
    is_approved = approval["status"] == "approved"

    if not tenant_matches:
        return OPADecision(allow=False, require_approval=False, reason="agent_inactive_or_tenant_mismatch")
    if not tool_enabled:
        return OPADecision(allow=False, require_approval=False, reason="tool_disabled")
    if not tool_permitted:
        return OPADecision(allow=False, require_approval=False, reason="tool_not_in_allowed_tools")
    if is_high_risk and not is_approved:
        return OPADecision(allow=False, require_approval=True, reason="high_risk_tool_requires_approval")
    return OPADecision(allow=True, require_approval=False, reason="allowed")


def _auth_headers(tenant_id: str, role: str = "agent_runner", subject: str = "worker-1") -> dict[str, str]:
    token, _ = create_access_token(subject=subject, tenant_id=tenant_id, role=role, settings=get_settings())
    return {"Authorization": f"Bearer {token}"}


@pytest_asyncio.fixture
async def client(tmp_path: Path):
    """Provide isolated AsyncClient backed by SQLite, seeded tools, and mocked OPA."""
    db_path = tmp_path / "test_control_plane.db"
    app = create_app()
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_maker = async_sessionmaker(engine, expire_on_commit=False)
    async with session_maker() as seed_session:
        await seed_default_tools(seed_session)

    app.state.engine = engine
    app.state.session_maker = session_maker
    app.state.redis_client = None
    app.state.rate_limiter = RateLimiter(limit_per_minute=100)

    mock_opa = AsyncMock(spec=OPAClient)
    mock_opa.is_healthy = AsyncMock(return_value=True)
    mock_opa.evaluate = AsyncMock(side_effect=simulate_agent_authz_rego)
    app.dependency_overrides[get_opa_client] = lambda: mock_opa

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac, mock_opa, app

    app.dependency_overrides.clear()
    await engine.dispose()


async def _register_agent(ac: httpx.AsyncClient, tenant_id: str, allowed_tools: list[str]) -> str:
    resp = await ac.post(
        "/v1/agents",
        json={"name": "analyst-agent", "tenant_id": tenant_id, "allowed_tools": allowed_tools},
        headers=_auth_headers(tenant_id, role="admin", subject="admin-1"),
    )
    assert resp.status_code == 201
    return resp.json()["id"]


@pytest.mark.asyncio
async def test_health_readiness_and_prometheus_metrics(client):
    ac, _, _ = client
    assert (await ac.get("/health")).status_code == 200
    ready = await ac.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"
    metrics = await ac.get("/metrics")
    assert metrics.status_code == 200
    assert "control_plane_http_requests_total" in metrics.text


@pytest.mark.asyncio
async def test_auth_jwt_bootstrap_and_api_key_flow(client):
    ac, _, _ = client
    settings = get_settings()

    # Unauthenticated request fails with 401
    assert (await ac.get("/v1/tools")).status_code == 401

    # Bootstrap token issuance
    tok_resp = await ac.post(
        "/v1/auth/token",
        json={"tenant_id": "tenant-a", "subject": "admin-a", "role": "admin"},
        headers={"X-Bootstrap-Secret": settings.bootstrap_admin_secret},
    )
    assert tok_resp.status_code == 200
    bearer = tok_resp.json()["access_token"]

    # Mint tenant-scoped API key using admin JWT
    key_resp = await ac.post(
        "/v1/auth/api-keys",
        json={"tenant_id": "tenant-a", "subject": "runner-svc", "role": "agent_runner"},
        headers={"Authorization": f"Bearer {bearer}"},
    )
    assert key_resp.status_code == 201
    raw_key = key_resp.json()["api_key"]
    assert raw_key.startswith("oacp_")

    # Authenticate with X-API-Key
    tools_resp = await ac.get("/v1/tools", headers={"X-API-Key": raw_key})
    assert tools_resp.status_code == 200
    assert any(t["name"] == "sql_readonly_query" for t in tools_resp.json())


@pytest.mark.asyncio
async def test_happy_path_math_eval_and_sql_safety(client):
    ac, _, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["math_eval", "sql_readonly_query"])
    headers = _auth_headers("tenant-a", role="agent_runner")

    math_resp = await ac.post(
        "/v1/tools/execute",
        json={"agent_id": agent_id, "tenant_id": "tenant-a", "tool_name": "math_eval", "arguments": {"expression": "6 * 7"}},
        headers=headers,
    )
    assert math_resp.status_code == 200
    assert math_resp.json()["output"]["value"] == 42

    # Valid SELECT gets LIMIT 100 injected automatically
    sql_ok = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "sql_readonly_query",
            "arguments": {"sql": "SELECT id, name FROM accounts"},
        },
        headers=headers,
    )
    assert sql_ok.status_code == 200
    assert "LIMIT 100" in sql_ok.json()["output"]["validated_sql"].upper()

    # Mutating SQL blocked with 403
    sql_bad = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "sql_readonly_query",
            "arguments": {"sql": "DROP TABLE accounts"},
        },
        headers=headers,
    )
    assert sql_bad.status_code == 403


@pytest.mark.asyncio
async def test_ssrf_and_json_schema_validation(client):
    ac, _, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["http_fetch", "read_metrics"])
    headers = _auth_headers("tenant-a", role="agent_runner")

    # Invalid JSON Schema arguments rejected with 422
    bad_schema = await ac.post(
        "/v1/tools/execute",
        json={"agent_id": agent_id, "tenant_id": "tenant-a", "tool_name": "read_metrics", "arguments": {"bad_field": 1}},
        headers=headers,
    )
    assert bad_schema.status_code == 422

    # SSRF private/loopback target blocked with 403
    ssrf_resp = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "http_fetch",
            "arguments": {"url": "http://127.0.0.1:8080/internal"},
        },
        headers=headers,
    )
    assert ssrf_resp.status_code == 403


@pytest.mark.asyncio
async def test_tenant_breach_and_privilege_violation_logged(client):
    ac, _, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["read_metrics"])

    # Tenant B caller tries to execute on Tenant A's agent
    breach = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-b",
            "tool_name": "read_metrics",
            "arguments": {"service": "api"},
        },
        headers=_auth_headers("tenant-b", role="agent_runner"),
    )
    assert breach.status_code == 403

    # Tenant A caller tries unlisted tool
    priv = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "1.0.0"},
        },
        headers=_auth_headers("tenant-a", role="agent_runner"),
    )
    assert priv.status_code == 403

    logs = (await ac.get("/v1/audit-logs", headers=_auth_headers("tenant-a"))).json()
    assert logs[0]["decision"] == "denied"
    assert logs[0]["reason"] == "tool_not_in_allowed_tools"


@pytest.mark.asyncio
async def test_hitl_lifecycle_rbac_and_dynamic_tool_disable(client):
    ac, _, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["deploy_release", "read_metrics"])

    pending = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "2.1.0"},
        },
        headers=_auth_headers("tenant-a", role="agent_runner"),
    )
    assert pending.status_code == 202
    approval_id = pending.json()["approval_id"]

    # agent_runner cannot approve their own HITL request (RBAC 403)
    self_approve = await ac.post(
        f"/v1/approvals/{approval_id}/approve",
        json={"tenant_id": "tenant-a", "reason": "self"},
        headers=_auth_headers("tenant-a", role="agent_runner"),
    )
    assert self_approve.status_code == 403

    # Cross-tenant approver blocked (403)
    cross_approve = await ac.post(
        f"/v1/approvals/{approval_id}/approve",
        json={"tenant_id": "tenant-a", "reason": "cross"},
        headers=_auth_headers("tenant-b", role="approver"),
    )
    assert cross_approve.status_code == 403

    # Same-tenant approver succeeds
    ok_approve = await ac.post(
        f"/v1/approvals/{approval_id}/approve",
        json={"tenant_id": "tenant-a", "reason": "approved by sec-lead"},
        headers=_auth_headers("tenant-a", role="approver", subject="sec-lead"),
    )
    assert ok_approve.status_code == 200
    assert ok_approve.json()["approved_by"] == "sec-lead"

    retry = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "2.1.0"},
            "approval_id": approval_id,
        },
        headers=_auth_headers("tenant-a", role="agent_runner"),
    )
    assert retry.status_code == 200
    assert retry.json()["status"] == "executed"

    # Admin disables read_metrics dynamically -> denied
    disable = await ac.post(
        "/v1/tools",
        json={
            "name": "read_metrics",
            "risk_level": "low",
            "description": "disabled",
            "input_schema": {"type": "object", "properties": {"service": {"type": "string"}}, "required": ["service"]},
            "timeout_seconds": 3,
            "is_enabled": False,
        },
        headers=_auth_headers("tenant-a", role="admin"),
    )
    assert disable.status_code == 200
    blocked = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "read_metrics",
            "arguments": {"service": "api"},
        },
        headers=_auth_headers("tenant-a", role="agent_runner"),
    )
    assert blocked.status_code == 403
    assert "tool_disabled" in blocked.json()["detail"]


@pytest.mark.asyncio
async def test_audit_hash_chain_verification_and_tamper_detection(client):
    ac, _, app = client
    agent_id = await _register_agent(ac, "tenant-a", ["math_eval"])
    headers = _auth_headers("tenant-a", role="agent_runner")

    for expr in ("1 + 1", "2 * 3"):
        r = await ac.post(
            "/v1/tools/execute",
            json={"agent_id": agent_id, "tenant_id": "tenant-a", "tool_name": "math_eval", "arguments": {"expression": expr}},
            headers=headers,
        )
        assert r.status_code == 200

    verify_ok = await ac.get("/v1/audit-logs/verify", headers=headers)
    assert verify_ok.status_code == 200
    assert verify_ok.json()["valid"] is True
    assert verify_ok.json()["checked_entries"] == 2

    # Simulate direct DB tampering of first audit log row
    async with app.state.session_maker() as db:
        await db.execute(update(AuditLog).where(AuditLog.id == 1).values(reason="tampered_reason"))
        await db.commit()

    verify_bad = await ac.get("/v1/audit-logs/verify", headers=headers)
    assert verify_bad.status_code == 200
    assert verify_bad.json()["valid"] is False
    assert verify_bad.json()["broken_at_id"] == 1


@pytest.mark.asyncio
async def test_rate_limiting_and_idempotency(client):
    ac, mock_opa, app = client
    agent_id = await _register_agent(ac, "tenant-a", ["math_eval"])
    headers = _auth_headers("tenant-a", role="agent_runner")

    # Idempotency replay & 409 conflict
    payload = {
        "agent_id": agent_id,
        "tenant_id": "tenant-a",
        "tool_name": "math_eval",
        "arguments": {"expression": "10 + 5"},
    }
    r1 = await ac.post("/v1/tools/execute", json=payload, headers={**headers, "Idempotency-Key": "idem-1"})
    r2 = await ac.post("/v1/tools/execute", json=payload, headers={**headers, "Idempotency-Key": "idem-1"})
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json() == r2.json()
    assert mock_opa.evaluate.await_count == 1

    r3 = await ac.post(
        "/v1/tools/execute",
        json={**payload, "arguments": {"expression": "20 + 5"}},
        headers={**headers, "Idempotency-Key": "idem-1"},
    )
    assert r3.status_code == 409

    # Rate limit triggers 429
    app.state.rate_limiter = RateLimiter(limit_per_minute=2)
    assert (await ac.get("/v1/tools", headers=headers)).status_code == 200
    assert (await ac.get("/v1/tools", headers=headers)).status_code == 200
    limited = await ac.get("/v1/tools", headers=headers)
    assert limited.status_code == 429
    assert limited.headers.get("Retry-After") == "60"


@pytest.mark.asyncio
async def test_real_opa_server_evaluates_rego_policies(tmp_path: Path):
    opa_bin = _find_opa_binary()
    if opa_bin is None:
        pytest.skip("opa CLI binary not installed")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    proc = await asyncio.create_subprocess_exec(
        opa_bin,
        "run",
        "--server",
        "--addr",
        f"127.0.0.1:{port}",
        str(REPO_ROOT / "policies"),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    opa_url = f"http://127.0.0.1:{port}"
    try:
        async with httpx.AsyncClient() as probe:
            for _ in range(30):
                try:
                    if (await probe.get(f"{opa_url}/health", timeout=0.5)).status_code == 200:
                        break
                except httpx.HTTPError:
                    await asyncio.sleep(0.1)

        opa = OPAClient(opa_url=opa_url)
        assert await opa.is_healthy() is True

        allowed = await opa.evaluate(
            {
                "principal": {"subject": "u1", "tenant_id": "t1", "role": "agent_runner"},
                "agent": {"id": "a1", "tenant_id": "t1", "allowed_tools": ["math_eval"], "is_active": True},
                "request": {"tenant_id": "t1", "arguments": {"expression": "2+2"}},
                "tool": {"name": "math_eval", "risk_level": "low", "is_enabled": True},
                "approval": {"status": "none"},
            }
        )
        assert allowed.allow is True
        assert allowed.reason == "allowed"

        breach = await opa.evaluate(
            {
                "principal": {"subject": "u1", "tenant_id": "t2", "role": "agent_runner"},
                "agent": {"id": "a1", "tenant_id": "t1", "allowed_tools": ["math_eval"], "is_active": True},
                "request": {"tenant_id": "t2", "arguments": {}},
                "tool": {"name": "math_eval", "risk_level": "low", "is_enabled": True},
                "approval": {"status": "none"},
            }
        )
        assert breach.allow is False
        assert breach.reason == "agent_inactive_or_tenant_mismatch"
    finally:
        proc.terminate()
        await proc.wait()


def test_alembic_migrations_apply_cleanly(tmp_path: Path):
    db_file = tmp_path / "alembic_test.db"
    env = {**os.environ, "DATABASE_URL": f"sqlite+aiosqlite:///{db_file}"}
    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert db_file.exists()


@pytest.mark.asyncio
async def test_oacp_sdk_end_to_end_with_hitl_and_audit_verify(client):
    _, _, app = client
    settings = get_settings()
    transport = httpx.ASGITransport(app=app)

    async with ControlPlaneClient(base_url="http://testserver", transport=transport) as sdk:
        await sdk.issue_token(
            tenant_id="tenant-sdk",
            subject="sdk-admin",
            role="admin",
            bootstrap_secret=settings.bootstrap_admin_secret,
        )
        agent = await sdk.register_agent(
            name="sdk-agent",
            tenant_id="tenant-sdk",
            allowed_tools=["math_eval", "deploy_release"],
        )
        agent_id = agent["id"]

        ok = await sdk.execute_tool(
            agent_id=agent_id,
            tenant_id="tenant-sdk",
            tool_name="math_eval",
            arguments={"expression": "3 * 14"},
        )
        assert ok["output"]["value"] == 42

        with pytest.raises(ControlPlaneDeniedError):
            await sdk.execute_tool(
                agent_id=agent_id,
                tenant_id="tenant-sdk",
                tool_name="http_fetch",
                arguments={"url": "https://example.com"},
            )

        with pytest.raises(PendingApprovalError) as exc_info:
            await sdk.execute_tool(
                agent_id=agent_id,
                tenant_id="tenant-sdk",
                tool_name="deploy_release",
                arguments={"version": "v1.0.0"},
                raise_on_pending=True,
            )

        await sdk.approve_request(approval_id=exc_info.value.approval_id, tenant_id="tenant-sdk")
        done = await sdk.execute_tool(
            agent_id=agent_id,
            tenant_id="tenant-sdk",
            tool_name="deploy_release",
            arguments={"version": "v1.0.0"},
            approval_id=exc_info.value.approval_id,
        )
        assert done["status"] == "executed"

        verify = await sdk.verify_audit_chain()
        assert verify["valid"] is True
        assert verify["checked_entries"] >= 4


@pytest.mark.asyncio
async def test_live_integration_postgres_opa_redis():
    if os.getenv("RUN_LIVE_INTEGRATION") != "1":
        pytest.skip("Set RUN_LIVE_INTEGRATION=1 to run against live Postgres, OPA, and Redis")

    get_settings.cache_clear()
    settings = get_settings()
    app = create_app()

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as raw_client:
            ready = await raw_client.get("/ready")
            assert ready.status_code == 200, ready.text
            assert ready.json() == {"status": "ready", "database": "ok", "opa": "ok", "redis": "ok"}

        async with ControlPlaneClient(base_url="http://testserver", transport=transport) as sdk:
            await sdk.issue_token(
                tenant_id="tenant-live",
                subject="live-admin",
                role="admin",
                bootstrap_secret=settings.bootstrap_admin_secret,
            )
            agent = await sdk.register_agent(
                name="live-agent",
                tenant_id="tenant-live",
                allowed_tools=["math_eval", "deploy_release"],
            )
            res = await sdk.execute_tool(
                agent_id=agent["id"],
                tenant_id="tenant-live",
                tool_name="math_eval",
                arguments={"expression": "100 + 23"},
                idempotency_key="live-idem-1",
            )
            assert res["output"]["value"] == 123

            with pytest.raises(PendingApprovalError) as pending:
                await sdk.execute_tool(
                    agent_id=agent["id"],
                    tenant_id="tenant-live",
                    tool_name="deploy_release",
                    arguments={"version": "v1.0.0"},
                    raise_on_pending=True,
                )
            await sdk.approve_request(approval_id=pending.value.approval_id, tenant_id="tenant-live")
            executed = await sdk.execute_tool(
                agent_id=agent["id"],
                tenant_id="tenant-live",
                tool_name="deploy_release",
                arguments={"version": "v1.0.0"},
                approval_id=pending.value.approval_id,
            )
            assert executed["status"] == "executed"
            verify = await sdk.verify_audit_chain()
            assert verify["valid"] is True


@pytest.mark.asyncio
async def test_console_ui_agents_and_approvals_endpoints(client):
    ac, _, _ = client
    ui = await ac.get("/")
    assert ui.status_code == 200
    assert "Open Agent Control Plane" in ui.text

    agent_id = await _register_agent(ac, "tenant-a", ["deploy_release"])
    headers = _auth_headers("tenant-a", role="agent_runner")

    agents_resp = await ac.get("/v1/agents", headers=headers)
    assert agents_resp.status_code == 200
    assert any(a["id"] == agent_id for a in agents_resp.json())

    pending = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.0.1"},
        },
        headers=headers,
    )
    assert pending.status_code == 202

    approvals_resp = await ac.get("/v1/approvals", params={"status": "pending_approval"}, headers=headers)
    assert approvals_resp.status_code == 200
    assert len(approvals_resp.json()) == 1
    assert approvals_resp.json()[0]["tool_name"] == "deploy_release"


@pytest.mark.asyncio
async def test_agent_security_eval_harness():
    report = await run_security_eval(base_url=None)
    assert report["all_passed"] is True
    assert report["passed"] == 8


@pytest.mark.asyncio
async def test_approval_rejects_mutated_arguments_replay_and_expiry(client):
    ac, _, app = client
    agent_id = await _register_agent(ac, "tenant-a", ["deploy_release"])
    runner_hdr = _auth_headers("tenant-a", role="agent_runner")
    approver_hdr = _auth_headers("tenant-a", role="approver", subject="sec-lead")

    pending = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.0.0"},
        },
        headers=runner_hdr,
    )
    assert pending.status_code == 202
    approval_id = pending.json()["approval_id"]

    assert (
        await ac.post(
            f"/v1/approvals/{approval_id}/approve",
            json={"tenant_id": "tenant-a", "reason": "Approved v1.0.0"},
            headers=approver_hdr,
        )
    ).status_code == 200

    # Adversarial Use Case 1: Mutated arguments after approval MUST be rejected
    tampered = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v2.0.0-malicious"},
            "approval_id": approval_id,
        },
        headers=runner_hdr,
    )
    assert tampered.status_code == 403
    assert "hash mismatch" in tampered.json()["detail"].lower()

    # Exact approved intent succeeds once
    ok = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.0.0"},
            "approval_id": approval_id,
        },
        headers=runner_hdr,
    )
    assert ok.status_code == 200
    assert ok.json()["output"]["execution_mode"] == "simulated"

    # Adversarial Use Case 2: Replaying an already-consumed approval MUST fail with 409
    replay = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.0.0"},
            "approval_id": approval_id,
        },
        headers=runner_hdr,
    )
    assert replay.status_code == 409

    # Adversarial Use Case 3: Expired approval MUST be rejected
    pending2 = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.0.1"},
        },
        headers=runner_hdr,
    )
    exp_id = pending2.json()["approval_id"]
    async with app.state.session_maker() as db:
        await db.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == exp_id)
            .values(status="approved", expires_at=datetime.now(UTC) - timedelta(minutes=5))
        )
        await db.commit()

    expired_resp = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.0.1"},
            "approval_id": exp_id,
        },
        headers=runner_hdr,
    )
    assert expired_resp.status_code == 403
    assert "expired" in expired_resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_approval_blocked_when_agent_revoked_after_approval(client):
    ac, _, app = client
    agent_id = await _register_agent(ac, "tenant-a", ["deploy_release"])
    runner_hdr = _auth_headers("tenant-a", role="agent_runner")
    approver_hdr = _auth_headers("tenant-a", role="approver")

    pending = await ac.post(
        "/v1/tools/execute",
        json={"agent_id": agent_id, "tenant_id": "tenant-a", "tool_name": "deploy_release", "arguments": {"version": "v1.2"}},
        headers=runner_hdr,
    )
    approval_id = pending.json()["approval_id"]
    await ac.post(
        f"/v1/approvals/{approval_id}/approve",
        json={"tenant_id": "tenant-a", "reason": "ok"},
        headers=approver_hdr,
    )

    async with app.state.session_maker() as db:
        await db.execute(update(Agent).where(Agent.id == agent_id).values(is_active=False))
        await db.commit()

    revoked_resp = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.2"},
            "approval_id": approval_id,
        },
        headers=runner_hdr,
    )
    assert revoked_resp.status_code == 403


@pytest.mark.asyncio
async def test_unknown_tool_rejected_with_501_and_ssrf_edge_cases(client):
    ac, _, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["unimplemented_tool", "http_fetch"])
    headers = _auth_headers("tenant-a", role="agent_runner")

    unknown = await ac.post(
        "/v1/tools/execute",
        json={"agent_id": agent_id, "tenant_id": "tenant-a", "tool_name": "unimplemented_tool", "arguments": {}},
        headers=headers,
    )
    assert unknown.status_code == 501

    for bad_url in (
        "https://user:pass@example.com/resource",
        "http://[::ffff:127.0.0.1]/admin",
        "https://example.com:8443/internal",
    ):
        ssrf = await ac.post(
            "/v1/tools/execute",
            json={"agent_id": agent_id, "tenant_id": "tenant-a", "tool_name": "http_fetch", "arguments": {"url": bad_url}},
            headers=headers,
        )
        assert ssrf.status_code == 403, f"Expected 403 for {bad_url}"


@pytest.mark.asyncio
async def test_concurrent_audit_appends_never_fork_chain(client):
    ac, _, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["math_eval"])
    headers = _auth_headers("tenant-a", role="agent_runner")

    async def call_math(i: int):
        return await ac.post(
            "/v1/tools/execute",
            json={
                "agent_id": agent_id,
                "tenant_id": "tenant-a",
                "tool_name": "math_eval",
                "arguments": {"expression": f"{i} + 1"},
            },
            headers=headers,
        )

    responses = await asyncio.gather(*(call_math(i) for i in range(8)))
    assert all(r.status_code == 200 for r in responses)

    verify = await ac.get("/v1/audit-logs/verify", headers=headers)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    assert verify.json()["checked_entries"] == 8

    logs = (await ac.get("/v1/audit-logs", headers=headers)).json()
    assert sorted(entry["sequence"] for entry in logs) == list(range(1, 9))


def test_production_startup_fails_closed_on_dev_secrets():
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        validate_runtime_security(Settings(app_env="production"))

    with pytest.raises(RuntimeError, match="BOOTSTRAP_ADMIN_SECRET"):
        validate_runtime_security(
            Settings(app_env="production", jwt_secret_key="a" * 40, disable_bootstrap_auth=False)
        )

    validate_runtime_security(
        Settings(app_env="production", jwt_secret_key="a" * 40, disable_bootstrap_auth=True)
    )
