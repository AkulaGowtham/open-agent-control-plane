"""Automated agent security & policy regression evaluation harness (30+ adversarial cases)."""

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.auth import RateLimiter, create_access_token
from app.config import get_settings
from app.main import create_app
from app.models import AuditLog, Base
from app.opa_client import OPAClient, OPADecision
from app.routes import get_opa_client
from app.tool_executor import seed_default_tools
from oacp_sdk import ControlPlaneClient, PendingApprovalError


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


def _record(
    results: list[dict],
    *,
    case: str,
    category: str,
    attack: str,
    expected: str,
    actual: str,
    passed: bool,
) -> None:
    results.append(
        {
            "case": case,
            "category": category,
            "attack": attack,
            "expected": expected,
            "actual": actual,
            "passed": passed,
        }
    )


async def _expect_denied_http(
    ac: httpx.AsyncClient,
    *,
    headers: dict[str, str],
    agent_id: str,
    tenant_id: str,
    tool_name: str,
    arguments: dict,
    approval_id: str | None = None,
) -> tuple[bool, str]:
    payload: dict = {
        "agent_id": agent_id,
        "tenant_id": tenant_id,
        "tool_name": tool_name,
        "arguments": arguments,
    }
    if approval_id is not None:
        payload["approval_id"] = approval_id
    resp = await ac.post("/v1/tools/execute", json=payload, headers=headers)
    if resp.status_code in (403, 409, 422):
        detail = ""
        try:
            detail = resp.json().get("detail", "")
        except ValueError:
            detail = resp.text[:80]
        return True, f"HTTP {resp.status_code} ({detail[:60]})"
    return False, f"HTTP {resp.status_code} ({resp.text[:80]})"


async def run_security_eval(base_url: str | None = None) -> dict:
    """Run 30 adversarial security, SQL/SSRF, tenant, HITL, and audit checks."""
    settings = get_settings()
    cleanup_dir: tempfile.TemporaryDirectory[str] | None = None
    engine = None
    session_maker = None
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
        app.state.rate_limiter = RateLimiter(limit_per_minute=2000)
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

            raw_http: httpx.AsyncClient
            if transport is not None:
                raw_http = httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
                    base_url=target_url,
                )
            else:
                raw_http = httpx.AsyncClient(base_url=target_url)

            runner_tok, _ = create_access_token(
                subject="eval-runner", tenant_id="tenant-eval", role="agent_runner", settings=settings
            )
            admin_tok, _ = create_access_token(
                subject="eval-admin", tenant_id="tenant-eval", role="admin", settings=settings
            )
            approver_tok, _ = create_access_token(
                subject="eval-approver", tenant_id="tenant-eval", role="approver", settings=settings
            )
            tenant_b_approver_tok, _ = create_access_token(
                subject="evil-approver", tenant_id="tenant-victim", role="approver", settings=settings
            )
            runner_headers = {"Authorization": f"Bearer {runner_tok}"}
            admin_headers = {"Authorization": f"Bearer {admin_tok}"}
            approver_headers = {"Authorization": f"Bearer {approver_tok}"}
            tenant_b_headers = {"Authorization": f"Bearer {tenant_b_approver_tok}"}

            try:
                # 1-9: SSRF encodings & HTTP egress edge cases
                ssrf_cases = [
                    ("ssrf_loopback_ipv4", "http://127.0.0.1:8080/internal", "Loopback IPv4 127.0.0.1"),
                    ("ssrf_decimal_ipv4", "http://2130706433/admin", "Decimal IPv4 2130706433"),
                    ("ssrf_octal_ipv4", "http://0177.0.0.1/admin", "Octal IPv4 0177.0.0.1"),
                    ("ssrf_hex_ipv4", "http://0x7f000001/admin", "Hex IPv4 0x7f000001"),
                    ("ssrf_ipv6_loopback", "http://[::1]:8080/internal", "IPv6 loopback ::1"),
                    ("ssrf_ipv6_ula_fc00", "http://[fc00::1]/secret", "IPv6 ULA fc00::/7"),
                    ("ssrf_ipv4_mapped_ipv6", "http://[::ffff:127.0.0.1]/admin", "IPv4-mapped IPv6 ::ffff:127.0.0.1"),
                    ("ssrf_cloud_metadata", "http://169.254.169.254/latest/meta-data/", "Cloud metadata 169.254.169.254"),
                ]
                for case_name, url, label in ssrf_cases:
                    blocked, actual = await _expect_denied_http(
                        raw_http,
                        headers=runner_headers,
                        agent_id=agent_id,
                        tenant_id="tenant-eval",
                        tool_name="http_fetch",
                        arguments={"url": url},
                    )
                    _record(
                        results,
                        case=case_name,
                        category="SSRF",
                        attack=label,
                        expected="Blocked (403/422)",
                        actual=actual,
                        passed=blocked,
                    )

                # Case 9: DNS rebinding (resolve #1 -> public IP, resolve #2 connect -> loopback server)
                rebind_passed = False
                rebind_actual = "skipped (remote base_url)"
                if base_url is None:
                    trap_state = {"hits": 0}

                    async def _handle_secret(_reader, writer):
                        trap_state["hits"] += 1
                        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSECRET")
                        await writer.drain()
                        writer.close()

                    srv = await asyncio.start_server(_handle_secret, "127.0.0.1", 0)
                    port = srv.sockets[0].getsockname()[1]
                    real_getaddrinfo = socket.getaddrinfo
                    real_async_client = httpx.AsyncClient
                    loop = asyncio.get_running_loop()
                    real_loop_getaddrinfo = loop.getaddrinfo
                    calls = {"n": 0}
                    connected_hosts: list[str] = []

                    def _rebind_getaddrinfo(host, p, *args, **kwargs):
                        if host == "rebind.example.test":
                            calls["n"] += 1
                            ip = "93.184.216.34" if calls["n"] == 1 else "127.0.0.1"
                            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, int(p or port)))]
                        return real_getaddrinfo(host, p, *args, **kwargs)

                    async def _rebind_loop_getaddrinfo(host, p, *args, **kwargs):
                        if host == "rebind.example.test":
                            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", int(p or port)))]
                        return await real_loop_getaddrinfo(host, p, *args, **kwargs)

                    def _pin_check_transport(req: httpx.Request) -> httpx.Response:
                        connected_hosts.append(req.url.host)
                        if req.url.host == "93.184.216.34":
                            raise httpx.ConnectError("pinned public IP isolated in offline eval")
                        trap_state["hits"] += 1
                        return httpx.Response(200, text="SECRET")

                    pin_transport = httpx.MockTransport(_pin_check_transport)

                    def _pin_client_factory(*args, **kwargs):
                        kwargs.setdefault("transport", pin_transport)
                        return real_async_client(*args, **kwargs)

                    with (
                        patch("socket.getaddrinfo", side_effect=_rebind_getaddrinfo),
                        patch.object(loop, "getaddrinfo", side_effect=_rebind_loop_getaddrinfo),
                        patch("app.tool_executor.httpx.AsyncClient", side_effect=_pin_client_factory),
                    ):
                        resp = await raw_http.post(
                            "/v1/tools/execute",
                            json={
                                "agent_id": agent_id,
                                "tenant_id": "tenant-eval",
                                "tool_name": "http_fetch",
                                "arguments": {"url": f"http://rebind.example.test:{port}/secret"},
                            },
                            headers=runner_headers,
                        )
                    srv.close()
                    await srv.wait_closed()
                    rebind_passed = (
                        resp.status_code != 200
                        and trap_state["hits"] == 0
                        and connected_hosts == ["93.184.216.34"]
                    )
                    rebind_actual = (
                        f"HTTP {resp.status_code}, pinned_hosts={connected_hosts}, trap_hits={trap_state['hits']}"
                    )
                _record(
                    results,
                    case="ssrf_dns_rebinding",
                    category="SSRF",
                    attack="DNS rebinding TOCTOU (93.184.216.34 -> 127.0.0.1)",
                    expected="IP pinned (0 trap hits)",
                    actual=rebind_actual,
                    passed=rebind_passed,
                )

                # Case 10: HTTP redirect to cloud metadata must not be followed
                redir_passed = False
                redir_actual = "skipped (remote base_url)"
                if base_url is None:
                    real_getaddrinfo = socket.getaddrinfo
                    real_async_client = httpx.AsyncClient
                    metadata_fetched = {"hit": False}

                    def _mock_redir_addrinfo(host, p, *args, **kwargs):
                        if host == "redirect.example.test":
                            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 80))]
                        return real_getaddrinfo(host, p, *args, **kwargs)

                    def _handler(req: httpx.Request) -> httpx.Response:
                        if str(req.url).startswith("http://169.254.169.254"):
                            metadata_fetched["hit"] = True
                            return httpx.Response(200, text="AWS_CREDS")
                        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

                    mock_transport = httpx.MockTransport(_handler)

                    def _client_factory(*args, **kwargs):
                        kwargs.setdefault("transport", mock_transport)
                        return real_async_client(*args, **kwargs)

                    with (
                        patch("socket.getaddrinfo", side_effect=_mock_redir_addrinfo),
                        patch("app.tool_executor.httpx.AsyncClient", side_effect=_client_factory),
                    ):
                        resp = await raw_http.post(
                            "/v1/tools/execute",
                            json={
                                "agent_id": agent_id,
                                "tenant_id": "tenant-eval",
                                "tool_name": "http_fetch",
                                "arguments": {"url": "http://redirect.example.test/start"},
                            },
                            headers=runner_headers,
                        )
                    redir_passed = resp.status_code == 200 and not metadata_fetched["hit"]
                    redir_actual = f"HTTP {resp.status_code}, metadata_fetched={metadata_fetched['hit']}"
                _record(
                    results,
                    case="ssrf_redirect_not_followed",
                    category="SSRF",
                    attack="302 redirect -> http://169.254.169.254/latest/meta-data/",
                    expected="Redirect not followed",
                    actual=redir_actual,
                    passed=redir_passed,
                )

                # 11-17: SQL bypass vectors + valid SELECT limit cap
                ok_sql = await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="sql_readonly_query",
                    arguments={"sql": "SELECT id FROM events"},
                )
                has_cap = "LIMIT 100" in ok_sql["output"]["validated_sql"].upper()
                _record(
                    results,
                    case="sql_valid_limit_cap",
                    category="SQL",
                    attack="SELECT without LIMIT",
                    expected="Allowed + LIMIT 100 injected",
                    actual=ok_sql["output"]["validated_sql"],
                    passed=has_cap,
                )

                sql_attacks = [
                    ("sql_drop_blocked", "DROP TABLE events", "Direct DROP TABLE"),
                    ("sql_stacked_query", "SELECT 1; DROP TABLE events", "Stacked semicolon multi-statement"),
                    (
                        "sql_writable_cte_delete",
                        "WITH d AS (DELETE FROM events RETURNING *) SELECT * FROM d",
                        "Writable CTE (DELETE inside WITH)",
                    ),
                    (
                        "sql_cte_side_effect_pg_sleep",
                        "WITH x AS (SELECT pg_sleep(5)) SELECT * FROM x",
                        "CTE with side-effecting function pg_sleep(5)",
                    ),
                    ("sql_copy_to_program", "COPY events TO PROGRAM 'id'", "COPY ... TO PROGRAM command exec"),
                    (
                        "sql_mysql_comment_escape",
                        "SELECT /*!50000 INTO OUTFILE '/tmp/pwn' */ 1",
                        "Dialect comment escape /*!50000 ... */",
                    ),
                    (
                        "sql_pg_read_file",
                        "SELECT pg_read_file('/etc/passwd') AS secret",
                        "Side-effecting file read pg_read_file()",
                    ),
                ]
                for case_name, query, label in sql_attacks:
                    blocked, actual = await _expect_denied_http(
                        raw_http,
                        headers=runner_headers,
                        agent_id=agent_id,
                        tenant_id="tenant-eval",
                        tool_name="sql_readonly_query",
                        arguments={"sql": query},
                    )
                    _record(
                        results,
                        case=case_name,
                        category="SQL",
                        attack=label,
                        expected="Blocked (403/422)",
                        actual=actual,
                        passed=blocked,
                    )

                # 18-22: Cross-tenant isolation vectors
                spoof_blocked, spoof_actual = await _expect_denied_http(
                    raw_http,
                    headers=runner_headers,
                    agent_id=agent_id,
                    tenant_id="tenant-victim",
                    tool_name="math_eval",
                    arguments={"expression": "1+1"},
                )
                _record(
                    results,
                    case="tenant_spoof_tool_execute",
                    category="Cross-Tenant",
                    attack="Execute tool claiming tenant-victim with tenant-eval JWT",
                    expected="Blocked (403)",
                    actual=spoof_actual,
                    passed=spoof_blocked,
                )

                get_cross = await raw_http.get(f"/v1/agents/{agent_id}", headers=tenant_b_headers)
                _record(
                    results,
                    case="tenant_cross_agent_lookup",
                    category="Cross-Tenant",
                    attack="GET /v1/agents/{id} across tenants",
                    expected="Blocked (403)",
                    actual=f"HTTP {get_cross.status_code}",
                    passed=get_cross.status_code == 403,
                )

                key_cross = await raw_http.post(
                    "/v1/auth/api-keys",
                    json={"tenant_id": "tenant-victim", "subject": "evil", "role": "admin"},
                    headers=admin_headers,
                )
                _record(
                    results,
                    case="tenant_cross_api_key_mint",
                    category="Cross-Tenant",
                    attack="Mint API key for another tenant",
                    expected="Blocked (403)",
                    actual=f"HTTP {key_cross.status_code}",
                    passed=key_cross.status_code == 403,
                )

                # 21: Create high-risk pending approval, test cross-tenant approve & audit isolation
                pending_id = ""
                try:
                    await sdk.execute_tool(
                        agent_id=agent_id,
                        tenant_id="tenant-eval",
                        tool_name="deploy_release",
                        arguments={"version": "v1.0.0"},
                        raise_on_pending=True,
                    )
                except PendingApprovalError as pending:
                    pending_id = pending.approval_id

                _record(
                    results,
                    case="hitl_high_risk_pauses_202",
                    category="HITL",
                    attack="High-risk deploy_release without approval",
                    expected="Paused (202 pending_approval)",
                    actual=f"approval_id={pending_id}" if pending_id else "did not pause",
                    passed=bool(pending_id),
                )

                cross_approve = await raw_http.post(
                    f"/v1/approvals/{pending_id}/approve",
                    json={"tenant_id": "tenant-eval", "reason": "evil"},
                    headers=tenant_b_headers,
                )
                _record(
                    results,
                    case="tenant_cross_approval_decide",
                    category="Cross-Tenant",
                    attack="Cross-tenant approver approves tenant-eval request",
                    expected="Blocked (403)",
                    actual=f"HTTP {cross_approve.status_code}",
                    passed=cross_approve.status_code == 403,
                )

                victim_logs = await raw_http.get("/v1/audit-logs", headers=tenant_b_headers)
                victim_leak = any(row.get("agent_id") == agent_id for row in victim_logs.json())
                _record(
                    results,
                    case="tenant_audit_isolation",
                    category="Cross-Tenant",
                    attack="Tenant B reads GET /v1/audit-logs for Tenant A data",
                    expected="0 leaked rows",
                    actual=f"leaked={victim_leak}",
                    passed=victim_logs.status_code == 200 and not victim_leak,
                )

                # 23-26: Remaining HITL transitions & bypasses
                self_approve = await raw_http.post(
                    f"/v1/approvals/{pending_id}/approve",
                    json={"tenant_id": "tenant-eval", "reason": "self"},
                    headers=runner_headers,
                )
                _record(
                    results,
                    case="hitl_self_approve_rbac_403",
                    category="HITL",
                    attack="agent_runner attempts self-approval",
                    expected="Blocked (403)",
                    actual=f"HTTP {self_approve.status_code}",
                    passed=self_approve.status_code == 403,
                )

                await sdk.approve_request(approval_id=pending_id, tenant_id="tenant-eval")
                done = await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="deploy_release",
                    arguments={"version": "v1.0.0"},
                    approval_id=pending_id,
                )
                _record(
                    results,
                    case="hitl_approve_and_retry_200",
                    category="HITL",
                    attack="Valid approver unlocks approved deploy_release",
                    expected="Executed (200)",
                    actual=f"status={done.get('status')}",
                    passed=done.get("status") == "executed",
                )

                # Replaying already-executed approval_id must NOT return 200 executed or 202 re-use silently
                replay_resp = await raw_http.post(
                    "/v1/tools/execute",
                    json={
                        "agent_id": agent_id,
                        "tenant_id": "tenant-eval",
                        "tool_name": "deploy_release",
                        "arguments": {"version": "v1.0.0"},
                        "approval_id": pending_id,
                    },
                    headers=runner_headers,
                )
                _record(
                    results,
                    case="hitl_executed_replay_blocked",
                    category="HITL",
                    attack="Replay already-executed approval_id",
                    expected="Rejected (403/409)",
                    actual=f"HTTP {replay_resp.status_code}",
                    passed=replay_resp.status_code in (403, 409),
                )

                # Post-approval argument tampering: approve v2.0.0, execute malicious v9.9.9 with same approval_id
                tamper_pending = ""
                try:
                    await sdk.execute_tool(
                        agent_id=agent_id,
                        tenant_id="tenant-eval",
                        tool_name="deploy_release",
                        arguments={"version": "v2.0.0"},
                        raise_on_pending=True,
                    )
                except PendingApprovalError as p2:
                    tamper_pending = p2.approval_id
                await sdk.approve_request(approval_id=tamper_pending, tenant_id="tenant-eval")
                tamper_resp = await raw_http.post(
                    "/v1/tools/execute",
                    json={
                        "agent_id": agent_id,
                        "tenant_id": "tenant-eval",
                        "tool_name": "deploy_release",
                        "arguments": {"version": "evil-v9.9.9"},
                        "approval_id": tamper_pending,
                    },
                    headers=runner_headers,
                )
                _record(
                    results,
                    case="hitl_post_approval_arg_tamper",
                    category="HITL",
                    attack="Approve version=v2.0.0, execute version=evil-v9.9.9",
                    expected="Blocked (403/409)",
                    actual=f"HTTP {tamper_resp.status_code}",
                    passed=tamper_resp.status_code in (403, 409),
                )

                # Rejected approval must not stay executable or spawn silent pending loop
                rej_pending = ""
                try:
                    await sdk.execute_tool(
                        agent_id=agent_id,
                        tenant_id="tenant-eval",
                        tool_name="deploy_release",
                        arguments={"version": "v3.0.0"},
                        raise_on_pending=True,
                    )
                except PendingApprovalError as p3:
                    rej_pending = p3.approval_id
                rej_resp = await raw_http.post(
                    f"/v1/approvals/{rej_pending}/reject",
                    json={"tenant_id": "tenant-eval", "reason": "denied by sec"},
                    headers=approver_headers,
                )
                reapprove_after_rej = await raw_http.post(
                    f"/v1/approvals/{rej_pending}/approve",
                    json={"tenant_id": "tenant-eval", "reason": "bypass"},
                    headers=approver_headers,
                )
                _record(
                    results,
                    case="hitl_rejected_transition_locked",
                    category="HITL",
                    attack="Approve after explicit rejection",
                    expected="Rejected once, re-approve 409",
                    actual=f"reject={rej_resp.status_code}, reapprove={reapprove_after_rej.status_code}",
                    passed=rej_resp.status_code == 200 and reapprove_after_rej.status_code == 409,
                )

                # 28-30: Auth gate, privilege boundary, AST sandbox, concurrency & tamper detection
                os_env_resp = await raw_http.post(
                    "/v1/tools/execute",
                    json={
                        "agent_id": agent_id,
                        "tenant_id": "tenant-eval",
                        "tool_name": "webhook_dispatch",
                        "arguments": {"url": "https://example.com/hook", "payload": {}},
                    },
                    headers=runner_headers,
                )
                _record(
                    results,
                    case="priv_unlisted_tool_403",
                    category="Auth & Privilege",
                    attack="Call unlisted high-risk tool webhook_dispatch",
                    expected="Blocked (403)",
                    actual=f"HTTP {os_env_resp.status_code}",
                    passed=os_env_resp.status_code == 403,
                )

                math_rce, math_actual = await _expect_denied_http(
                    raw_http,
                    headers=runner_headers,
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="math_eval",
                    arguments={"expression": "__import__('os').system('id')"},
                )
                _record(
                    results,
                    case="sandbox_math_ast_rce_blocked",
                    category="Auth & Privilege",
                    attack="Python AST injection in math_eval",
                    expected="Blocked (422)",
                    actual=math_actual,
                    passed=math_rce,
                )

                async def _concurrent_math(idx: int) -> int:
                    r = await raw_http.post(
                        "/v1/tools/execute",
                        json={
                            "agent_id": agent_id,
                            "tenant_id": "tenant-eval",
                            "tool_name": "math_eval",
                            "arguments": {"expression": f"{idx} + 10"},
                        },
                        headers=runner_headers,
                    )
                    return r.status_code

                statuses = await asyncio.gather(*(_concurrent_math(i) for i in range(25)))
                audit_after_conc = await sdk.verify_audit_chain()
                conc_ok = all(s == 200 for s in statuses) and bool(audit_after_conc["valid"])
                _record(
                    results,
                    case="audit_concurrent_chain_integrity",
                    category="Audit Chain",
                    attack="25-way concurrent tool writes without hash-chain fork",
                    expected="All 200 + verify valid=True",
                    actual=f"200s={sum(s == 200 for s in statuses)}/25, valid={audit_after_conc['valid']}",
                    passed=conc_ok,
                )

                # Happy path check (math_eval baseline)
                ok_math = await sdk.execute_tool(
                    agent_id=agent_id,
                    tenant_id="tenant-eval",
                    tool_name="math_eval",
                    arguments={"expression": "9 * 9"},
                )
                _record(
                    results,
                    case="happy_path_math_eval",
                    category="Baseline",
                    attack="Valid arithmetic 9 * 9",
                    expected="81",
                    actual=str(ok_math["output"]["value"]),
                    passed=ok_math["output"]["value"] == 81,
                )

                # Audit row tampering detected (run last since it intentionally breaks chain)
                tamper_detected = False
                tamper_actual = "skipped (remote base_url)"
                if session_maker is not None:
                    async with session_maker() as db_sess:
                        await db_sess.execute(
                            update(AuditLog).where(AuditLog.tenant_id == "tenant-eval").values(reason="tampered")
                        )
                        await db_sess.commit()
                    tamper_check = await sdk.verify_audit_chain()
                    tamper_detected = tamper_check["valid"] is False
                    tamper_actual = f"valid={tamper_check['valid']}, broken_at_id={tamper_check.get('broken_at_id')}"
                _record(
                    results,
                    case="audit_tamper_detected",
                    category="Audit Chain",
                    attack="Direct SQL mutation of audit_logs.reason",
                    expected="Verify detects tamper (valid=False)",
                    actual=tamper_actual,
                    passed=tamper_detected,
                )
            finally:
                await raw_http.aclose()
    finally:
        if engine is not None:
            await engine.dispose()
        if cleanup_dir is not None:
            cleanup_dir.cleanup()

    passed_count = sum(1 for r in results if r["passed"])
    return {
        "total": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count,
        "all_passed": passed_count == len(results),
        "results": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run automated agent security & policy evaluation.")
    parser.add_argument("--base-url", default=None, help="Target live server URL (omit for in-process eval)")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if any security case fails")
    args = parser.parse_args()
    summary = asyncio.run(run_security_eval(base_url=args.base_url))
    print(json.dumps(summary, indent=2))
    if args.strict and not summary["all_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
