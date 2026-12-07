"""4-tier security, HITL lifecycle, idempotency, and fail-closed OPA tests."""

from pathlib import Path
import sys
from unittest.mock import AsyncMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.main import create_app
from app.models import Base
from app.opa_client import OPAClient, OPADecision
from app.routes import get_opa_client


def simulate_agent_authz_rego(payload: dict) -> OPADecision:
    """Mirror policies/agent_authz.rego evaluation rules for isolated unit tests."""
    agent = payload["agent"]
    request = payload["request"]
    tool = payload["tool"]
    approval = payload["approval"]

    tenant_matches = agent["is_active"] is True and agent["tenant_id"] == request["tenant_id"]
    tool_permitted = tool["name"] in agent["allowed_tools"]
    is_high_risk = tool["risk_level"] == "high"
    is_approved = approval["status"] == "approved"

    if not tenant_matches:
        return OPADecision(allow=False, require_approval=False, reason="agent_inactive_or_tenant_mismatch")
    if not tool_permitted:
        return OPADecision(allow=False, require_approval=False, reason="tool_not_in_allowed_tools")
    if is_high_risk and not is_approved:
        return OPADecision(allow=False, require_approval=True, reason="high_risk_tool_requires_approval")
    return OPADecision(allow=True, require_approval=False, reason="allowed")


@pytest_asyncio.fixture
async def client(tmp_path: Path):
    """Provide isolated AsyncClient backed by a fresh SQLite DB and mocked OPA sidecar."""
    db_path = tmp_path / "test_control_plane.db"
    app = create_app()
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    app.state.engine = engine
    app.state.session_maker = async_sessionmaker(engine, expire_on_commit=False)

    mock_opa = AsyncMock(spec=OPAClient)
    mock_opa.evaluate = AsyncMock(side_effect=simulate_agent_authz_rego)
    app.dependency_overrides[get_opa_client] = lambda: mock_opa

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac, mock_opa

    app.dependency_overrides.clear()
    await engine.dispose()


async def _register_agent(ac: httpx.AsyncClient, tenant_id: str, allowed_tools: list[str]) -> str:
    resp = await ac.post(
        "/v1/agents",
        json={"name": "analyst-agent", "tenant_id": tenant_id, "allowed_tools": allowed_tools},
    )
    assert resp.status_code == 201
    return resp.json()["id"]


@pytest.mark.asyncio
async def test_health(client):
    ac, _ = client
    resp = await ac.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_happy_path_allowed_tool_returns_200_and_logs_audit(client):
    ac, mock_opa = client
    agent_id = await _register_agent(ac, "tenant-a", ["read_metrics"])

    resp = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "read_metrics",
            "arguments": {"service": "checkout"},
        },
        headers={"X-Trace-ID": "trace-happy-1"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "executed"
    assert body["decision"] == "allowed"
    assert body["trace_id"] == "trace-happy-1"
    assert body["output"]["tool"] == "read_metrics"
    mock_opa.evaluate.assert_awaited_once()

    audit_resp = await ac.get("/v1/audit-logs", params={"tenant_id": "tenant-a"})
    assert audit_resp.status_code == 200
    logs = audit_resp.json()
    assert len(logs) == 1
    assert logs[0]["decision"] == "allowed"
    assert logs[0]["reason"] == "allowed"


@pytest.mark.asyncio
async def test_tenant_breach_returns_403_and_logs_denied(client):
    ac, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["read_metrics"])

    resp = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-b",
            "tool_name": "read_metrics",
            "arguments": {},
        },
    )
    assert resp.status_code == 403
    assert "tenant_mismatch" in resp.json()["detail"]

    audit_resp = await ac.get("/v1/audit-logs", params={"tenant_id": "tenant-b"})
    logs = audit_resp.json()
    assert len(logs) == 1
    assert logs[0]["decision"] == "denied"
    assert logs[0]["reason"] == "agent_inactive_or_tenant_mismatch"


@pytest.mark.asyncio
async def test_privilege_violation_unlisted_tool_returns_403(client):
    ac, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["read_metrics"])

    resp = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "delete_records",
            "arguments": {"table": "users"},
        },
    )
    assert resp.status_code == 403
    assert "tool_not_in_allowed_tools" in resp.json()["detail"]

    logs = (await ac.get("/v1/audit-logs", params={"tenant_id": "tenant-a"})).json()
    assert logs[0]["decision"] == "denied"
    assert logs[0]["tool_name"] == "delete_records"


@pytest.mark.asyncio
async def test_hitl_lifecycle_pending_to_approved_then_succeeds(client):
    ac, _ = client
    agent_id = await _register_agent(ac, "tenant-a", ["deploy_release"])

    first = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.2.0"},
        },
    )
    assert first.status_code == 202
    first_body = first.json()
    assert first_body["status"] == "pending_approval"
    approval_id = first_body["approval_id"]
    assert approval_id

    # Cross-tenant operator cannot approve tenant-a's request
    cross_approve = await ac.post(
        f"/v1/approvals/{approval_id}/approve",
        json={"tenant_id": "tenant-b", "actor": "attacker", "reason": "bypass"},
    )
    assert cross_approve.status_code == 403

    approve = await ac.post(
        f"/v1/approvals/{approval_id}/approve",
        json={"tenant_id": "tenant-a", "actor": "sec-lead", "reason": "change ticket approved"},
    )
    assert approve.status_code == 200
    assert approve.json()["status"] == "approved"

    retry = await ac.post(
        "/v1/tools/execute",
        json={
            "agent_id": agent_id,
            "tenant_id": "tenant-a",
            "tool_name": "deploy_release",
            "arguments": {"version": "v1.2.0"},
            "approval_id": approval_id,
        },
    )
    assert retry.status_code == 200
    assert retry.json()["status"] == "executed"
    assert retry.json()["approval_id"] == approval_id

    logs = (await ac.get("/v1/audit-logs", params={"tenant_id": "tenant-a"})).json()
    assert [entry["decision"] for entry in logs] == ["allowed", "approved", "pending_approval"]


@pytest.mark.asyncio
async def test_idempotency_key_replays_and_detects_conflict(client):
    ac, mock_opa = client
    agent_id = await _register_agent(ac, "tenant-a", ["read_metrics"])
    payload = {
        "agent_id": agent_id,
        "tenant_id": "tenant-a",
        "tool_name": "read_metrics",
        "arguments": {"window": "5m"},
    }

    r1 = await ac.post("/v1/tools/execute", json=payload, headers={"Idempotency-Key": "idem-123"})
    r2 = await ac.post("/v1/tools/execute", json=payload, headers={"Idempotency-Key": "idem-123"})
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json() == r2.json()
    assert mock_opa.evaluate.await_count == 1

    mutated = {**payload, "arguments": {"window": "15m"}}
    r3 = await ac.post("/v1/tools/execute", json=mutated, headers={"Idempotency-Key": "idem-123"})
    assert r3.status_code == 409


@pytest.mark.asyncio
async def test_opa_client_fails_closed_when_sidecar_errors(monkeypatch: pytest.MonkeyPatch):
    def error_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    transport = httpx.MockTransport(error_handler)
    real_async_client = httpx.AsyncClient

    def patched_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched_client)
    opa = OPAClient(opa_url="http://opa:8181")
    decision = await opa.evaluate({"agent": {}, "request": {}, "tool": {}, "approval": {}})
    assert decision.allow is False
    assert decision.require_approval is False
    assert decision.reason == "opa_unavailable"
