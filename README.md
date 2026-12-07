# Open Agent Control Plane

A production-grade multi-tenant authorization, Human-in-the-Loop (HITL) approval, sandboxed tool execution, and tamper-evident audit control plane for AI agents built with **FastAPI**, **PostgreSQL**, **Redis**, **Alembic**, and **Open Policy Agent (OPA / Rego)**.

## Architecture

```mermaid
flowchart LR
    Caller["AI Agent / Operator"] -->|"JWT Bearer or X-API-Key\nPOST /v1/tools/execute"| API["FastAPI Gateway\n(Auth + RBAC + RateLimiter)"]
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
- **Migrations, Probes & CI ([alembic/](alembic), [ci.yml](.github/workflows/ci.yml)):** Async Alembic migrations, `/ready` dependency probe, `/metrics` Prometheus endpoint, and GitHub Actions CI running `ruff`, `opa test`, `alembic upgrade head`, and live PostgreSQL/OPA/Redis tests.

## Quickstart (Docker Compose)

```bash
cp .env.example .env
docker compose up --build -d
```

### Example API Flow

1. **Issue a bootstrap JWT (`admin`):**
   ```bash
   TOKEN=$(curl -s -X POST http://localhost:8000/v1/auth/token \
     -H "Content-Type: application/json" \
     -H "X-Bootstrap-Secret: dev-only-bootstrap-secret-change-in-prod" \
     -d '{"tenant_id":"tenant-a","subject":"sec-admin","role":"admin"}' | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
   ```

2. **Register an agent:**
   ```bash
   curl -s -X POST http://localhost:8000/v1/agents \
     -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"name":"ops-agent","tenant_id":"tenant-a","allowed_tools":["math_eval","sql_readonly_query","deploy_release"]}'
   ```

3. **Execute sandboxed tools & verify audit chain:**
   ```bash
   curl -s -X POST http://localhost:8000/v1/tools/execute \
     -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -H "Idempotency-Key: req-001" \
     -d '{"agent_id":"<AGENT_ID>","tenant_id":"tenant-a","tool_name":"sql_readonly_query","arguments":{"sql":"SELECT id FROM accounts"}}'

   curl -s http://localhost:8000/v1/audit-logs/verify -H "Authorization: Bearer $TOKEN"
   ```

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
