# Open Agent Control Plane

[![CI](https://github.com/AkulaGowtham/open-agent-control-plane/actions/workflows/ci.yml/badge.svg)](https://github.com/AkulaGowtham/open-agent-control-plane/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)

An open-source, multi-tenant **authorization, sandboxing, Human-in-the-Loop (HITL) approval, and tamper-evident audit control plane** for AI agents built with **FastAPI**, **PostgreSQL**, **Redis**, **Alembic**, and **Open Policy Agent (OPA / Rego)**.

---

## About & Why This Exists

AI agents are non-deterministic callers operating over high-blast-radius enterprise systems (databases, internal HTTP APIs, webhooks, release pipelines). Relying on system prompts ("only access your tenant," "never run `DROP TABLE`") is not a security boundary—prompt injection, hallucinated arguments, or multi-tenant bugs can leak customer data or trigger destructive actions.

**Open Agent Control Plane** decouples **what an agent requests** from **what the platform allows**, placing a fail-closed policy and sandboxing gateway in front of every tool execution.

### How It Helps Teams & Developers
- **AI / Agent Engineers (LangGraph, CrewAI, MCP, custom Python):** Drop-in governance gateway + `oacp_sdk` client so you don't have to rebuild tenant isolation, RBAC, HITL pause/approve flows, or tool validation in every agent repository.
- **Security & Platform Teams:** Declarative **OPA/Rego** policies (`policies/agent_authz.rego`) decoupled from app code, tested independently via `opa test`, and backed by fail-closed defaults.
- **Compliance & Operations Teams:** SHA-256 hash-chained audit trails (`/v1/audit-logs/verify`), tenant-scoped `Idempotency-Key` replay safety, Redis rate limiting, and Prometheus `/metrics`.

---

## Architecture

```mermaid
flowchart LR
    UI["Web Control Plane UI\nGET /"] --> API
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

---

## Key Engineering Highlights
- **Interactive Control Plane & Agent Testing UI (`GET /`, [index.html](app/static/index.html)):** Built-in web console to mint dev JWTs, register agents, execute tool calls with 1-click security presets, run a live 7-case agent security test suite, approve/reject HITL requests, and verify the SHA-256 audit chain.
- **Authentication & RBAC ([auth.py](app/auth.py)):** JWT Bearer (`PyJWT`) and SHA-256 hashed tenant-scoped API keys (`X-API-Key`) with `agent_runner`, `approver`, and `admin` roles, plus Redis-backed per-tenant rate limiting (`429 Retry-After`) with in-memory fallback.
- **Defense-in-Depth Policy Engine ([agent_authz.rego](policies/agent_authz.rego), [agent_authz_test.rego](policies/agent_authz_test.rego)):** Default-deny Rego policy enforcing `principal.tenant_id == request.tenant_id == agent.tenant_id`, `tool.is_enabled`, `allowed_tools`, and HITL escalation for high-risk tools, verified via native `opa test`.
- **Sandboxed Tool Validators & Adapters ([tool_executor.py](app/tool_executor.py)):** Dynamic DB-backed tool registry with `jsonschema` input validation, `asyncio.wait_for` timeouts, `sqlglot` read-only SQL enforcement (`LIMIT <= 100`, DDL/DML blocked, dry-run mode returning `execution_mode="validated_dry_run"`), SSRF IP/port/credential/response-size guards on `http_fetch`, AST-bounded `math_eval`, and explicitly tagged simulated adapters (`deploy_release`, `webhook_dispatch`, `read_metrics`). *(Note: current tool execution runs in-process with coroutine timeouts; worker-queue & container/microVM isolation is tracked for Phase 3.)*
- **Immutable Intent-Bound HITL Approvals ([opa_client.py](app/opa_client.py)):** High-risk requests bind `arguments_hash` (canonical JSON SHA-256), `policy_digest`, and `expires_at` TTL, and are atomically single-use claimed on retry so altered arguments, expired approvals, or replays are rejected.
- **Tamper-Evident Hash-Chained Audit Logs ([opa_client.py](app/opa_client.py)):** Per-tenant serialized `sequence` + SHA-256 hash chaining (`prev_hash` + `entry_hash` covering `arguments_hash`, `approval_id`, and `policy_digest`) verifiable via `GET /v1/audit-logs/verify`.

---

## Quickstart & Testing Your Agents

### 1. Run Full Stack with Docker Compose
```bash
cp .env.example .env
docker compose up --build -d
```
Then open **`http://localhost:8000/`** in your browser to use the **Interactive Control Plane & Agent Testing Console** (or `http://localhost:8000/docs` for OpenAPI).

### 2. Run the Automated Agent Security Eval Harness
Test your agent's policy boundaries, SQL/SSRF guards, cross-tenant isolation, HITL lifecycle, and audit hash chain in one command:
```bash
# In-process evaluation (no external containers required)
python benchmarks/agent_security_eval.py

# Or against a running server / Docker Compose stack
python benchmarks/agent_security_eval.py --base-url http://localhost:8000
```

### 3. Install & Use the Python SDK (`oacp_sdk`)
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

---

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
