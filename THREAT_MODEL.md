# Threat Model — Open Agent Control Plane

> Status: `v0.1` · Reflects verified controls on `main` and explicitly documents known gaps and non-goals.

Open Agent Control Plane (`oacp`) sits on the execution path between AI agent runtimes and downstream tools. It treats **system prompts and agent tool arguments as untrusted input** and enforces fail-closed authorization, input validation, Human-in-the-Loop (HITL) gating, and tamper-evident audit logging.

---

## 1. Assets

| Asset | Location | Security Properties Required |
|---|---|---|
| **Tenant isolation boundaries** | PostgreSQL/SQLite (`agents`, `api_keys`, `approval_requests`, `audit_logs`, `idempotency_records`), Redis rate-limit keys | A credential scoped to `tenant-a` must never read, invoke, approve, or mutate resources owned by `tenant-b`. |
| **Auth credentials & signing secrets** | `JWT_SECRET_KEY`, `BOOTSTRAP_ADMIN_SECRET`, `api_keys.key_hash` (SHA-256) | JWTs are signed (`HS256`); raw `oacp_*` API keys are never persisted in plaintext; dev token minting cannot run when `ENV=production` + `ALLOW_DEV_JWT=true` (startup exits `1`). |
| **Agent capability bindings** | `agents.allowed_tools`, `agents.is_active`, `tool_definitions.is_enabled`, `risk_level` | Agents can execute only enabled tools explicitly bound to their record. |
| **Tamper-evident audit chain** | `audit_logs` (`prev_hash`, `entry_hash` SHA-256 chain) | Every allow, deny, pending approval, and HITL decision appends atomically per tenant without concurrent chain forks, enabling post-hoc verification via `GET /v1/audit-logs/verify`. |
| **Downstream systems** | Internal HTTP/metadata endpoints (`http_fetch`, `webhook_dispatch`), SQL backends (`sql_readonly_query`), high-risk triggers (`deploy_release`) | Protected from unauthorized access, private-IP SSRF, mutating SQL statements, and unapproved high-risk actions. |

---

## 2. Adversaries

1. **Compromised or Misbehaving Agent (`agent_runner`)**
   - Holds a valid tenant-scoped JWT or `X-API-Key` for its own tenant.
   - Attempts to call tools outside `allowed_tools`, call disabled tools, execute high-risk tools without approval, replay/tamper with HITL approvals, or abuse allowed tools with malicious arguments.
2. **Malicious Cross-Tenant Caller**
   - Holds valid credentials for `tenant-a`.
   - Attempts to invoke `tenant-b`'s `agent_id`, create API keys in `tenant-b`, list/verify `tenant-b`'s audit logs, or approve `tenant-b`'s pending HITL requests.
3. **Prompt-Injected Tool Output / Adversarial Payload**
   - Unsanitized external data (web page, ticket, document) hijacks an agent's next tool invocation, injecting encoded SSRF URLs (`2130706433`, `0177.0.0.1`, `169.254.169.254`, `::1`), mutating/side-effecting SQL (`DROP`, `COPY ... TO PROGRAM`, writable CTEs, dangerous functions), or arbitrary Python expressions into `math_eval`.
4. **Dishonest Insider or Post-Compromise DB Modifier**
   - Attempts to retroactively alter/forge `audit_logs` rows (`reason`, `decision`, `actor`) or exploit misconfigured production auth endpoints (`ALLOW_DEV_JWT=true` in `production`).

---

## 3. Trust Boundaries

```text
[ Untrusted Agent / Prompt-Injected Args ]
                   │
                   ▼  TB1: Gateway Ingress (JWT / X-API-Key, RateLimiter, ENV gate)
[ FastAPI Control Plane (app/routes.py, app/auth.py) ]
                   │
                   ▼  TB2: Fail-Closed Policy Decision (OPA / policies/agent_authz.rego)
[ Policy Decision: allow | require_approval | deny ]
        │                                 │
        ▼ (high risk + unapproved)        ▼ (allow=true)
  TB3: HITL Approval Boundary       TB4: Tool Executor Sandbox (app/tool_executor.py)
  (approver/admin RBAC,             (jsonschema, AST math_eval, sqlglot SELECT+LIMIT,
   tenant match)                     urlparse + getaddrinfo SSRF check, timeout)
                   │
                   ▼  TB5: Serialized Audit Append (app/opa_client.py -> PostgreSQL)
[ SHA-256 Hash-Chained Audit Log (pg_advisory_xact_lock / SQLite write lock) ]
```

- **TB1 — Ingress & Auth (`app/auth.py`, `app/config.py`):** Unauthenticated calls fail `401`. Cross-tenant `POST /v1/auth/api-keys` and `GET /v1/agents/{id}` fail `403`. `create_app()` calls `enforce_dev_jwt_gate()`, exiting with code `1` on `ENV=production` + `ALLOW_DEV_JWT=true`, while `POST /v1/auth/token` returns `403` whenever `ENV=production` or `ALLOW_DEV_JWT=false`.
- **TB2 — OPA Policy Evaluation (`app/opa_client.py`, `policies/agent_authz.rego`):** Default-deny (`default allow := false`). Any OPA timeout, HTTP error, or non-dict response resolves fail-closed (`allow=False`, `require_approval=False`). Enforces `agent.is_active`, `principal.tenant_id == request.tenant_id == agent.tenant_id`, `tool.is_enabled`, `tool.name in agent.allowed_tools`, and `risk_level == "high"` -> `require_approval`.
- **TB3 — HITL State Transitions (`decide_approval`):** `agent_runner` callers cannot self-approve (`require_roles("approver", "admin")`). Cross-tenant approval fails `403`. Non-pending transitions fail `409`.
- **TB4 — Sandboxed Tool Execution (`app/tool_executor.py`):**
  - `math_eval`: AST allowlist (`ast.Expression`, numeric constants, arithmetic binary/unary ops, bounded exponentiation).
  - `sql_readonly_query`: `sqlglot.parse` single-statement `exp.Select` check, walk check for mutating nodes (`Insert`, `Update`, `Delete`, `Drop`, `Alter`, `Create`, `Command`), automatic `LIMIT <= 100`. Note: `sql_readonly_query` in `DEFAULT_TOOLS` validates and returns `validated_sql` rather than connecting directly to an external production RDBMS unless wired by an integrator.
  - `http_fetch`: `http`/`https` scheme only, hostname denylist + `socket.getaddrinfo` check blocking private/loopback/link-local/multicast/reserved/unspecified IPs, with `follow_redirects=False`.
- **TB5 — Serialized Audit Persistence (`_serialized_audit_tx`):** Prevents hash-chain forks under concurrent writes by serializing `prev_hash` read + `entry_hash` write + commit per `tenant_id` (`pg_advisory_xact_lock(hashtext('audit_chain'), hashtext(tenant_id))` on PostgreSQL; loop-scoped `asyncio.Lock` on SQLite).

---

## 4. Resolved Boundary Hardening (Tracked via Issues #2–#7)

All 6 boundary gaps uncovered by the initial 34-case `benchmarks/agent_security_eval.py` run are now hardened on `main`:
- **DNS rebinding pinning ([#2](https://github.com/AkulaGowtham/open-agent-control-plane/issues/2)):** `resolve_and_pin_public_http_url()` resolves and validates the public IP once, then pins `httpx` to the verified IP with `Host` and TLS `sni_hostname`.
- **SQL UDF & dialect escapes ([#3](https://github.com/AkulaGowtham/open-agent-control-plane/issues/3), [#4](https://github.com/AkulaGowtham/open-agent-control-plane/issues/4)):** Explicit `postgres` `sqlglot` parse, `/*!...*/` and `INTO OUTFILE` rejection, `SELECT ... INTO` block, and AST walk blocking `pg_*`, `dblink*`, `lo_*`, `sys_*`, `sleep`, and `load_file`.
- **Cross-tenant audit log isolation ([#5](https://github.com/AkulaGowtham/open-agent-control-plane/issues/5)):** Denied tenant-mismatch audits always log under authenticated `principal.tenant_id`, never untrusted `payload.tenant_id`.
- **HITL replay & argument tampering ([#6](https://github.com/AkulaGowtham/open-agent-control-plane/issues/6), [#7](https://github.com/AkulaGowtham/open-agent-control-plane/issues/7)):** `ApprovalRequest.arguments_hash` binds approvals to canonical argument SHA-256, and terminal/non-approved replay returns `409 Conflict`.

---

## 5. Explicit Out-of-Scope

Open Agent Control Plane deliberately **does not** defend against:

1. **Model-level prompt injection prevention:** Does not inspect system/user prompts, tool response semantics, or LLM reasoning chains to detect jailbreaks before a tool call is formed.
2. **LLM output filtering / DLP:** Does not perform toxicity checks, PII redaction, or response moderation on text generated by an LLM.
3. **Secret scanning:** Does not scan prompts, logs, or outbound tool arguments/bodies for leaked API keys, tokens, or credentials.
4. **Network egress control beyond the SSRF guard:** Does not configure iptables, Kubernetes `NetworkPolicy`, VPC egress proxies, or TLS-inspecting firewalls. An integrator running `http_fetch` or custom tools in production must still enforce OS/network egress isolation.
5. **Compromised DB superuser with full table wipe + offline log suppression:** The SHA-256 chain detects in-place row tampering/deletion between retained rows, but a database superuser who deletes the tail or truncates `audit_logs` entirely must be detected by streaming audit records to an external append-only WORM sink.
6. **Sandboxed OS/container execution for arbitrary custom code:** Built-in tools run inside the FastAPI async worker (`asyncio.wait_for` timeout only); there is no VM, seccomp, or gVisor container per tool invocation.
