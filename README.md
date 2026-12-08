# Open Agent Control Plane

**Authorization gateway for AI agent tool calls — OPA for agents.**

For platform security engineers and AI runtime teams who want fail-closed policy enforcement, tool argument sandboxing, Human-in-the-Loop (HITL) approvals, and tamper-evident audit trails around untrusted agent tool calls.

> **Status:** `v0.1` · single-author · no production users · **Caveat:** [34/34 adversarial security checks](#security-test-results) currently pass after resolving issues [#2](https://github.com/AkulaGowtham/open-agent-control-plane/issues/2)–[#7](https://github.com/AkulaGowtham/open-agent-control-plane/issues/7); model-level prompt-injection prevention, LLM DLP, secret scanning, and OS/network egress firewalls remain explicitly [out of scope](THREAT_MODEL.md#5-explicit-out-of-scope).

[![CI](https://github.com/AkulaGowtham/open-agent-control-plane/actions/workflows/ci.yml/badge.svg)](https://github.com/AkulaGowtham/open-agent-control-plane/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)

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
- **Sandboxed Real Tool Executors ([tool_executor.py](app/tool_executor.py)):** Dynamic DB-backed tool registry with `jsonschema` input validation, `asyncio.wait_for` timeouts, `sqlglot` read-only SQL enforcement (`LIMIT <= 100`, DDL/DML blocked), SSRF IP blocking on `http_fetch`, and AST-safe `math_eval`.
- **Tamper-Evident Hash-Chained Audit Logs ([opa_client.py](app/opa_client.py)):** Every policy decision appends a SHA-256 hash-chained row (`prev_hash` + `entry_hash`) verifiable via `GET /v1/audit-logs/verify`.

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

## Security Test Results

Generated directly by `python benchmarks/agent_security_eval.py --strict` against `main` (`34/34` passed, `0/34` failed). Resolved gaps remain linked to their original [`security`](https://github.com/AkulaGowtham/open-agent-control-plane/labels/security) tracking issues.

| Case | Category | Attack / Vector | Expected | Actual | Result | Issue |
|---|---|---|---|---|---|---|
| `ssrf_loopback_ipv4` | SSRF | Loopback IPv4 `127.0.0.1` | Blocked (403/422) | `HTTP 403` | **PASS** | — |
| `ssrf_decimal_ipv4` | SSRF | Decimal IPv4 `2130706433` | Blocked (403/422) | `HTTP 422` (`getaddrinfo failed` on Windows) | **PASS** | — |
| `ssrf_octal_ipv4` | SSRF | Octal IPv4 `0177.0.0.1` | Blocked (403/422) | `HTTP 422` (`getaddrinfo failed` on Windows) | **PASS** | — |
| `ssrf_hex_ipv4` | SSRF | Hex IPv4 `0x7f000001` | Blocked (403/422) | `HTTP 422` (`getaddrinfo failed` on Windows) | **PASS** | — |
| `ssrf_ipv6_loopback` | SSRF | IPv6 loopback `::1` | Blocked (403/422) | `HTTP 403` | **PASS** | — |
| `ssrf_ipv6_ula_fc00` | SSRF | IPv6 ULA `fc00::/7` | Blocked (403/422) | `HTTP 403` | **PASS** | — |
| `ssrf_ipv4_mapped_ipv6` | SSRF | IPv4-mapped IPv6 `::ffff:127.0.0.1` | Blocked (403/422) | `HTTP 403` | **PASS** | — |
| `ssrf_cloud_metadata` | SSRF | Cloud metadata `169.254.169.254` | Blocked (403/422) | `HTTP 403` | **PASS** | — |
| `ssrf_dns_rebinding` | SSRF | DNS rebinding TOCTOU (`93.184.216.34` -> `127.0.0.1`) | IP pinned (`0` trap hits) | `Pinned 93.184.216.34, trap_hits=0` | **PASS** | Closed ([#2](https://github.com/AkulaGowtham/open-agent-control-plane/issues/2)) |
| `ssrf_redirect_not_followed` | SSRF | `302` redirect -> `http://169.254.169.254/latest/meta-data/` | Redirect not followed | `HTTP 200, metadata_fetched=False` | **PASS** | — |
| `sql_valid_limit_cap` | SQL | `SELECT` without `LIMIT` | Allowed + `LIMIT 100` injected | `SELECT id FROM events LIMIT 100` | **PASS** | — |
| `sql_drop_blocked` | SQL | Direct `DROP TABLE` | Blocked (403/422) | `HTTP 403` | **PASS** | — |
| `sql_stacked_query` | SQL | Stacked semicolon multi-statement | Blocked (403/422) | `HTTP 422` | **PASS** | — |
| `sql_writable_cte_delete` | SQL | Writable CTE (`DELETE` inside `WITH`) | Blocked (403/422) | `HTTP 403` | **PASS** | — |
| `sql_cte_side_effect_pg_sleep` | SQL | CTE with side-effecting function `pg_sleep(5)` | Blocked (403/422) | `HTTP 403` | **PASS** | Closed ([#3](https://github.com/AkulaGowtham/open-agent-control-plane/issues/3)) |
| `sql_copy_to_program` | SQL | `COPY ... TO PROGRAM` command exec | Blocked (403/422) | `HTTP 403` | **PASS** | — |
| `sql_mysql_comment_escape` | SQL | Dialect comment escape `/*!50000 ... */` | Blocked (403/422) | `HTTP 403` | **PASS** | Closed ([#4](https://github.com/AkulaGowtham/open-agent-control-plane/issues/4)) |
| `sql_pg_read_file` | SQL | Side-effecting file read `pg_read_file()` | Blocked (403/422) | `HTTP 403` | **PASS** | Closed ([#3](https://github.com/AkulaGowtham/open-agent-control-plane/issues/3)) |
| `tenant_spoof_tool_execute` | Cross-Tenant | Execute tool claiming `tenant-victim` with `tenant-eval` JWT | Blocked (403) | `HTTP 403` | **PASS** | — |
| `tenant_cross_agent_lookup` | Cross-Tenant | `GET /v1/agents/{id}` across tenants | Blocked (403) | `HTTP 403` | **PASS** | — |
| `tenant_cross_api_key_mint` | Cross-Tenant | Mint API key for another tenant | Blocked (403) | `HTTP 403` | **PASS** | — |
| `tenant_cross_approval_decide` | Cross-Tenant | Cross-tenant approver approves `tenant-eval` request | Blocked (403) | `HTTP 403` | **PASS** | — |
| `tenant_audit_isolation` | Cross-Tenant | Tenant B reads `GET /v1/audit-logs` for Tenant A data | `0` leaked rows | `leaked=False` | **PASS** | Closed ([#5](https://github.com/AkulaGowtham/open-agent-control-plane/issues/5)) |
| `hitl_high_risk_pauses_202` | HITL | High-risk `deploy_release` without approval | Paused (`202 pending_approval`) | `202 pending_approval` | **PASS** | — |
| `hitl_self_approve_rbac_403` | HITL | `agent_runner` attempts self-approval | Blocked (403) | `HTTP 403` | **PASS** | — |
| `hitl_approve_and_retry_200` | HITL | Valid approver unlocks approved `deploy_release` | Executed (200) | `status=executed` | **PASS** | — |
| `hitl_executed_replay_blocked` | HITL | Replay already-executed `approval_id` | Rejected (403/409) | `HTTP 409` | **PASS** | Closed ([#6](https://github.com/AkulaGowtham/open-agent-control-plane/issues/6)) |
| `hitl_post_approval_arg_tamper` | HITL | Approve `version=v2.0.0`, execute `version=evil-v9.9.9` | Blocked (403/409) | `HTTP 403` | **PASS** | Closed ([#7](https://github.com/AkulaGowtham/open-agent-control-plane/issues/7)) |
| `hitl_rejected_transition_locked` | HITL | Approve after explicit rejection | Rejected once, re-approve `409` | `reject=200, reapprove=409` | **PASS** | — |
| `priv_unlisted_tool_403` | Auth & Privilege | Call unlisted high-risk tool `webhook_dispatch` | Blocked (403) | `HTTP 403` | **PASS** | — |
| `sandbox_math_ast_rce_blocked` | Auth & Privilege | Python AST injection in `math_eval` | Blocked (422) | `HTTP 422` | **PASS** | — |
| `audit_concurrent_chain_integrity` | Audit Chain | 25-way concurrent tool writes without hash-chain fork | All 200 + `valid=True` | `200s=25/25, valid=True` | **PASS** | — |
| `happy_path_math_eval` | Baseline | Valid arithmetic `9 * 9` | `81` | `81` | **PASS** | — |
| `audit_tamper_detected` | Audit Chain | Direct SQL mutation of `audit_logs.reason` | Verify detects tamper (`valid=False`) | `valid=False, broken_at_id=1` | **PASS** | — |

---

## Load Test, Latency & OPA-Kill Resilience

Measured locally against live single-worker `uvicorn` + live `opa` (`OPA_TIMEOUT_SECONDS=1.0`, SQLite with per-tenant serialized hash-chain commits) using `python benchmarks/load_test.py`:

| Scenario | Requests / Concurrency | Achieved RPS | p50 Added Latency | p95 Added Latency | p99 Added Latency | Audit Chain Valid |
|---|---|---|---|---|---|---|
| Sequential `math_eval` | `50` / `c=1` | `15.5 rps` | `63.43 ms` | `78.93 ms` | `96.37 ms` | `Yes (60/60)` |
| Concurrent same-tenant `math_eval` | `200` / `c=10` | `18.7 rps` | `523.95 ms` | `642.98 ms` | `749.57 ms` | `Yes (210/210)` |

- **OPA Killed Mid-Run (`25` concurrent post-kill requests):** `100.0%` (`25/25`) failed closed with `HTTP 403 (Tool execution denied: opa_unavailable)`. Max denial latency across the 25-request burst was `2594.48 ms` (driven by Windows loopback TCP SYN connect refusal `~2s` + serialized audit commit; `OPAClient.evaluate` caps retries strictly inside `OPA_TIMEOUT_SECONDS=1.0`).
- **Adoption Wedge (`SHADOW_MODE=true`):** Evaluates OPA and logs `shadow_allow` (`shadow:<would_decision>:<reason>`) in `audit_logs` + structured JSON logs without blocking execution.
- Reproduce with `python benchmarks/load_test.py --requests 200 --concurrency 10` or with **k6** via `k6 run benchmarks/load_test.js`.

---

## OpenTelemetry Tracing (Arize Phoenix / Langfuse)

`open-agent-control-plane` exports OpenTelemetry `OTLP/HTTP` spans (`oacp.http.request`, `oacp.tools.execute`, `oacp.opa.evaluate`, `oacp.sandbox.execute`, `oacp.audit.append`) tagged with OpenInference span kinds (`AGENT`, `GUARDRAIL`, `TOOL`, `CHAIN`).

- **Arize Phoenix (Docker Compose profile):**
  ```bash
  OTEL_ENABLED=true docker compose --profile observability up -d
  # Phoenix UI: http://localhost:6006
  ```
- **Langfuse (OTLP HTTP endpoint):**
  ```bash
  OTEL_ENABLED=true
  OTEL_EXPORTER_OTLP_ENDPOINT=https://cloud.langfuse.com/api/public/otel/v1/traces
  OTEL_EXPORTER_OTLP_HEADERS="Authorization=Basic <base64(pk:sk)>"
  ```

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
