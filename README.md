# Open Agent Control Plane

A multi-tenant authorization, Human-in-the-Loop (HITL) approval, and immutable audit control plane for AI agents built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, and **Open Policy Agent (OPA / Rego)**.

## Architecture

```mermaid
flowchart LR
    Client["AI Agent / Caller"] -->|"POST /v1/tools/execute\n(X-Trace-ID, Idempotency-Key)"| API["FastAPI Control Plane"]
    API -->|"Load Agent & Idempotency"| DB[("PostgreSQL\nAgents / Approvals / AuditLogs")]
    API -->|"Evaluate input JSON"| OPA["OPA Sidecar\npolicies/agent_authz.rego"]
    OPA -->|"allow=true"| Exec["Tool Executor"]
    OPA -->|"require_approval=true"| HITL["202 pending_approval"]
    OPA -->|"allow=false"| Deny["403 Forbidden"]
    Operator["Human Reviewer"] -->|"POST /v1/approvals/{id}/approve"| API
    API -->|"Persist immutable decision"| DB
```

## Key Engineering Highlights
- **Default-Deny Policy Engine ([agent_authz.rego](policies/agent_authz.rego)):** Starts with `default allow := false`, enforces strict `tenant_id` isolation, verifies `input.tool.name in input.agent.allowed_tools`, and escalates `risk_level == "high"` calls unless approved.
- **Fail-Closed OPA Sidecar Client ([opa_client.py](app/opa_client.py)):** Unreachable or malformed OPA responses automatically resolve to deny.
- **Idempotency & Traceability:** Supports `Idempotency-Key` replay/conflict detection, `X-Trace-ID` propagation, structured JSON logging, and immutable PostgreSQL audit trails on every policy decision.
- **4-Tier Security QA Matrix ([test_control_plane.py](tests/test_control_plane.py)):** Covers Happy Path (`200`), Cross-Tenant Breach (`403`), Privilege Violation (`403`), HITL Lifecycle (`202` -> `approved` -> `200`), idempotency, and fail-closed OPA behavior.

## Quickstart (Docker Compose)

```bash
cp .env.example .env
docker compose up --build -d
```

### Example API Flow

1. **Register an agent:**
   ```bash
   curl -s -X POST http://localhost:8000/v1/agents \
     -H "Content-Type: application/json" \
     -d '{"name":"ops-agent","tenant_id":"tenant-a","allowed_tools":["read_metrics","deploy_release"]}'
   ```

2. **Execute a low-risk tool (`200 OK`):**
   ```bash
   curl -s -X POST http://localhost:8000/v1/tools/execute \
     -H "Content-Type: application/json" \
     -H "Idempotency-Key: req-001" \
     -d '{"agent_id":"<AGENT_ID>","tenant_id":"tenant-a","tool_name":"read_metrics","arguments":{"service":"api"}}'
   ```

3. **Trigger a high-risk HITL gate (`202 Accepted` -> Approve -> Retry `200 OK`):**
   ```bash
   curl -s -X POST http://localhost:8000/v1/tools/execute \
     -H "Content-Type: application/json" \
     -d '{"agent_id":"<AGENT_ID>","tenant_id":"tenant-a","tool_name":"deploy_release","arguments":{"version":"1.0.0"}}'

   curl -s -X POST http://localhost:8000/v1/approvals/<APPROVAL_ID>/approve \
     -H "Content-Type: application/json" \
     -d '{"tenant_id":"tenant-a","actor":"sec-lead","reason":"Approved release"}'

   curl -s -X POST http://localhost:8000/v1/tools/execute \
     -H "Content-Type: application/json" \
     -d '{"agent_id":"<AGENT_ID>","tenant_id":"tenant-a","tool_name":"deploy_release","arguments":{"version":"1.0.0"},"approval_id":"<APPROVAL_ID>"}'
   ```

4. **Inspect immutable audit logs:**
   ```bash
   curl -s "http://localhost:8000/v1/audit-logs?tenant_id=tenant-a"
   ```

## Local Development & Running `pytest`

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -v
```
