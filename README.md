# Open Agent Control Plane

[![CI](https://github.com/AkulaGowtham/open-agent-control-plane/actions/workflows/ci.yml/badge.svg)](https://github.com/AkulaGowtham/open-agent-control-plane/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)

A production-grade, open-source multi-tenant authorization, Human-in-the-Loop (HITL) approval, sandboxed tool execution, and tamper-evident audit control plane for AI agents built with **FastAPI**, **PostgreSQL**, **Redis**, **Alembic**, and **Open Policy Agent (OPA / Rego)**.

## Architecture

```mermaid
flowchart LR
    Caller["AI Agent / oacp_sdk"] -->|"JWT Bearer or X-API-Key\nPOST /v1/tools/execute"| API["FastAPI Gateway\n(Auth + RBAC + RateLimiter)"]
    API -->|"Per-Tenant Rate Limit"| Redis[("Redis")]
    API -->|"Schema + Agent + Audit Chain"| PG[("PostgreSQL\n(Alembic Migrations)")]
    API -->|"Evaluate Policy Input"| OPA["OPA Server\npolicies/agent_authz.rego"]
    OPA -->|"allow=true"| Sandbox["Sandboxed Tool Executor\n(sqlglot / SSRF Guard / AST)"]
    OPA -->|"require_approval=true"| HITL["202 pending_approval"]
    OPA -->|"allow=false"| Deny["403 Forbidden"]
    Approver["Approver / Admin"] -->|"POST /v1/approvals/{id}/approve"| API
    API -->|"Prometheus /metrics & /ready"| Ops["Observability"]
```

## Key Engineering Highlights
- **Authentication & RBAC ([auth.py](app/auth.py)):** JWT Bearer (`PyJWT`) and SHA-256 hashed tenant-scoped API keys (`X-API-Key`) with `agent_runner`, `approver`, and `admin` roles, plus Redis-backed per-tenant rate limiting (`429 Retry-After`) with in-memory fallback.
- **Defense-in-Depth Policy Engine ([agent_authz.rego](policies/agent_authz.rego), [agent_authz_test.rego](policies/agent_authz_test.rego)):** Default-deny Rego policy enforcing `principal.tenant_id == request.tenant_id == agent.tenant_id`, `tool.is_enabled`, `allowed_tools`, and HITL escalation for high-risk tools, verified via native `opa test`.
- **Sandboxed Real Tool Executors ([tool_executor.py](app/tool_executor.py)):** Dynamic DB-backed tool registry with `jsonschema` input validation, `asyncio.wait_for` timeouts, `sqlglot` read-only SQL enforcement (`LIMIT <= 100`, DDL/DML blocked), SSRF IP blocking on `http_fetch`, and AST-safe `math_eval`.
- **Tamper-Evident Hash-Chained Audit Logs ([opa_client.py](app/opa_client.py)):** Every policy decision appends a SHA-256 hash-chained row (`prev_hash` + `entry_hash`) verifiable via `GET /v1/audit-logs/verify`.
- **Python Client SDK (`oacp_sdk`) & Example ([oacp_sdk/client.py](oacp_sdk/client.py), [examples/quickstart_agent.py](examples/quickstart_agent.py)):** Installable async SDK for LangGraph, CrewAI, or custom Python agents.

## Quickstart (Docker Compose)

```bash
cp .env.example .env
docker compose up --build -d
```

## Install & Use the Python SDK (`oacp_sdk`)

```bash
pip install git+https://github.com/AkulaGowtham/open-agent-control-plane.git
```

```python
from oacp_sdk import ControlPlaneClient, PendingApprovalError

async with ControlPlaneClient("http://localhost:8000", bearer_token="<TOKEN>") as oacp:
    try:
        result = await oacp.execute_tool(
            agent_id="<AGENT_ID>",
            tenant_id="tenant-a",
            tool_name="sql_readonly_query",
            arguments={"sql": "SELECT id FROM accounts"},
            raise_on_pending=True,
        )
    except PendingApprovalError as pending:
        print("Paused for HITL approval:", pending.approval_id)
```

See [examples/quickstart_agent.py](examples/quickstart_agent.py) for a complete runnable flow.

## Local Development, OPA Policy Tests & `pytest`

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
opa test policies/ -v
ruff check .
pytest -v
```

## Contributing & Security
- See [CONTRIBUTING.md](CONTRIBUTING.md) for PR requirements (`ruff`, `opa test`, `pytest`).
- See [SECURITY.md](SECURITY.md) for responsible vulnerability disclosure.
- Licensed under the [Apache License 2.0](LICENSE).
