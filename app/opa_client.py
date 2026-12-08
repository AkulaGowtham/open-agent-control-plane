"""OPA policy client, tamper-evident audit chaining, and control-plane service."""

import asyncio
import hashlib
import json
import logging
import time
import weakref
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import HTTPException, status
from opentelemetry.trace import Span, Status, StatusCode
from prometheus_client import Counter, Histogram
from sqlalchemy import asc, desc, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import Principal, generate_api_key
from app.config import trace_id_ctx
from app.models import (
    Agent,
    ApiKey,
    ApprovalRequest,
    AuditLog,
    IdempotencyRecord,
    ToolDefinition,
)
from app.schemas import (
    AgentCreate,
    ApiKeyCreateRequest,
    ApprovalDecisionRequest,
    AuditVerifyResponse,
    ToolDefinitionUpsert,
    ToolExecuteRequest,
    ToolExecuteResponse,
)
from app.telemetry import get_tracer
from app.tool_executor import execute_sandboxed_tool, validate_tool_arguments

logger = logging.getLogger("control_plane")

POLICY_DECISIONS_TOTAL = Counter(
    "control_plane_policy_decisions_total",
    "Count of OPA authorization outcomes",
    labelnames=["decision", "risk_level"],
)
OPA_LATENCY_SECONDS = Histogram(
    "control_plane_opa_latency_seconds",
    "Latency of OPA policy evaluation calls",
)
_SQLITE_AUDIT_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[int, asyncio.Lock]] = (
    weakref.WeakKeyDictionary()
)


def _get_sqlite_lock(bind_id: int) -> asyncio.Lock:
    """Return a loop-scoped asyncio.Lock serializing SQLite writes per engine."""
    loop = asyncio.get_running_loop()
    locks = _SQLITE_AUDIT_LOCKS.setdefault(loop, {})
    lock = locks.get(bind_id)
    if lock is None:
        lock = asyncio.Lock()
        locks[bind_id] = lock
    return lock


@dataclass(frozen=True)
class OPADecision:
    """Normalized decision returned by the OPA policy engine."""

    allow: bool
    require_approval: bool
    reason: str


class OPAClient:
    """Async HTTP client for Open Policy Agent REST evaluation with retry & fail-closed behavior."""

    def __init__(self, opa_url: str, timeout_seconds: float = 3.0) -> None:
        self._base_url = opa_url.rstrip("/")
        self._endpoint = f"{self._base_url}/v1/data/agent/authz"
        self._timeout = timeout_seconds

    async def is_healthy(self) -> bool:
        """Return True if the OPA sidecar health endpoint responds 200 OK."""
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.get(f"{self._base_url}/health")
                return resp.status_code == 200
        except httpx.HTTPError:
            return False

    async def evaluate(self, payload: dict[str, Any]) -> OPADecision:
        """Evaluate an authorization input against policies/agent_authz.rego within the configured timeout budget."""
        deadline = time.monotonic() + self._timeout
        with OPA_LATENCY_SECONDS.time():
            for attempt in range(2):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return OPADecision(allow=False, require_approval=False, reason="opa_unavailable")
                try:
                    async with httpx.AsyncClient(timeout=remaining) as client:
                        response = await client.post(self._endpoint, json={"input": payload})
                        response.raise_for_status()
                        result = response.json().get("result")
                        if not isinstance(result, dict):
                            return OPADecision(allow=False, require_approval=False, reason="opa_empty_result")
                        return OPADecision(
                            allow=bool(result.get("allow", False)),
                            require_approval=bool(result.get("require_approval", False)),
                            reason=str(result.get("reason", "denied")),
                        )
                except (httpx.HTTPError, ValueError) as exc:
                    if attempt == 1 or time.monotonic() >= deadline:
                        logger.warning("OPA evaluation failed closed", extra={"extra_fields": {"error": str(exc)}})
                        return OPADecision(allow=False, require_approval=False, reason="opa_unavailable")
        return OPADecision(allow=False, require_approval=False, reason="opa_unavailable")


def compute_audit_hash(
    *,
    prev_hash: str,
    trace_id: str,
    agent_id: str,
    tenant_id: str,
    actor: str,
    tool_name: str,
    risk_level: str,
    decision: str,
    reason: str,
) -> str:
    """Compute SHA-256 hash linking an audit record to the prior record."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "trace_id": trace_id,
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "actor": actor,
            "tool_name": tool_name,
            "risk_level": risk_level,
            "decision": decision,
            "reason": reason,
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _hash_payload(payload: ToolExecuteRequest) -> str:
    serialized = json.dumps(payload.model_dump(mode="json"), sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _hash_arguments(arguments: dict[str, Any]) -> str:
    serialized = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class ControlPlaneService:
    """Business logic for auth keys, dynamic tools, agents, OPA evaluation, HITL, and audit trails."""

    def __init__(self, db: AsyncSession, opa_client: OPAClient, *, shadow_mode: bool = False) -> None:
        self.db = db
        self.opa_client = opa_client
        self.shadow_mode = shadow_mode

    async def create_api_key(self, payload: ApiKeyCreateRequest) -> tuple[ApiKey, str]:
        """Mint a new tenant-scoped API key (returns ORM model and one-time plaintext secret)."""
        raw, prefix, digest = generate_api_key()
        record = ApiKey(
            key_prefix=prefix,
            key_hash=digest,
            tenant_id=payload.tenant_id,
            subject=payload.subject,
            role=payload.role,
        )
        self.db.add(record)
        await self.db.commit()
        await self.db.refresh(record)
        return record, raw

    async def upsert_tool(self, payload: ToolDefinitionUpsert) -> ToolDefinition:
        """Create or update a dynamic tool policy definition."""
        existing = await self.db.get(ToolDefinition, payload.name)
        if existing is None:
            existing = ToolDefinition(**payload.model_dump())
            self.db.add(existing)
        else:
            for field, val in payload.model_dump().items():
                setattr(existing, field, val)
        await self.db.commit()
        await self.db.refresh(existing)
        return existing

    async def list_tools(self) -> list[ToolDefinition]:
        """List all registered tool definitions."""
        result = await self.db.scalars(select(ToolDefinition).order_by(asc(ToolDefinition.name)))
        return list(result.all())

    async def register_agent(self, payload: AgentCreate, principal: Principal) -> Agent:
        """Persist a new agent strictly scoped to the caller's tenant."""
        if payload.tenant_id != principal.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot register an agent in another tenant",
            )
        agent = Agent(
            name=payload.name,
            tenant_id=payload.tenant_id,
            allowed_tools=list(dict.fromkeys(payload.allowed_tools)),
        )
        self.db.add(agent)
        await self.db.commit()
        await self.db.refresh(agent)
        return agent

    async def get_agent(self, agent_id: str, principal: Principal) -> Agent:
        """Fetch an agent enforcing tenant isolation."""
        agent = await self.db.get(Agent, agent_id)
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
        if agent.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant agent access denied")
        return agent

    async def list_agents(self, tenant_id: str) -> list[Agent]:
        """List registered agents scoped to a tenant."""
        stmt = select(Agent).where(Agent.tenant_id == tenant_id).order_by(desc(Agent.created_at))
        return list((await self.db.scalars(stmt)).all())

    async def list_approvals(self, tenant_id: str, status_filter: str | None = None) -> list[ApprovalRequest]:
        """List HITL approval requests scoped to a tenant."""
        stmt = select(ApprovalRequest).where(ApprovalRequest.tenant_id == tenant_id)
        if status_filter:
            stmt = stmt.where(ApprovalRequest.status == status_filter)
        stmt = stmt.order_by(desc(ApprovalRequest.created_at)).limit(100)
        return list((await self.db.scalars(stmt)).all())

    async def _record_audit(
        self,
        *,
        trace_id: str,
        agent_id: str,
        tenant_id: str,
        actor: str,
        tool_name: str,
        risk_level: str,
        decision: str,
        reason: str,
    ) -> None:
        with get_tracer().start_as_current_span("oacp.audit.append") as audit_span:
            audit_span.set_attribute("openinference.span.kind", "CHAIN")
            audit_span.set_attribute("oacp.tenant_id", tenant_id)
            audit_span.set_attribute("oacp.agent_id", agent_id)
            audit_span.set_attribute("oacp.tool_name", tool_name)
            audit_span.set_attribute("oacp.decision", decision)
            audit_span.set_attribute("oacp.reason", reason)
            last_entry = await self.db.scalar(
                select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(desc(AuditLog.id)).limit(1)
            )
            prev_hash = last_entry.entry_hash if last_entry is not None else "GENESIS"
            entry_hash = compute_audit_hash(
                prev_hash=prev_hash,
                trace_id=trace_id,
                agent_id=agent_id,
                tenant_id=tenant_id,
                actor=actor,
                tool_name=tool_name,
                risk_level=risk_level,
                decision=decision,
                reason=reason,
            )
            self.db.add(
                AuditLog(
                    trace_id=trace_id,
                    agent_id=agent_id,
                    tenant_id=tenant_id,
                    actor=actor,
                    tool_name=tool_name,
                    risk_level=risk_level,
                    decision=decision,
                    reason=reason,
                    prev_hash=prev_hash,
                    entry_hash=entry_hash,
                )
            )
            await self.db.flush()
            audit_span.set_attribute("oacp.entry_hash_prefix", entry_hash[:12])
            POLICY_DECISIONS_TOTAL.labels(decision=decision, risk_level=risk_level).inc()

    @asynccontextmanager
    async def _serialized_audit_tx(self, tenant_id: str) -> AsyncIterator[None]:
        """Serialize prev_hash read -> entry_hash write -> commit per tenant to prevent chain forks."""
        bind = self.db.get_bind()
        dialect = bind.dialect.name
        if dialect == "postgresql":
            await self.db.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(CAST('audit_chain' AS TEXT)), hashtext(CAST(:tenant_id AS TEXT)))"),
                {"tenant_id": tenant_id},
            )
            yield
            return

        lock = _get_sqlite_lock(id(bind))
        async with lock:
            # Close any stale DEFERRED read transaction before reading the latest chain head.
            if self.db.in_transaction() and not self.db.new and not self.db.dirty and not self.db.deleted:
                await self.db.rollback()
            yield

    async def _save_idempotency(
        self,
        *,
        tenant_id: str,
        idempotency_key: str | None,
        request_hash: str,
        status_code: int,
        response_body: dict[str, Any],
    ) -> None:
        if not idempotency_key:
            return
        self.db.add(
            IdempotencyRecord(
                tenant_id=tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                status_code=status_code,
                response_body=response_body,
            )
        )

    async def execute_tool(
        self,
        payload: ToolExecuteRequest,
        principal: Principal,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Authenticate caller, validate args, evaluate OPA, enforce HITL, and execute tool."""
        with get_tracer().start_as_current_span("oacp.tools.execute") as span:
            span.set_attribute("openinference.span.kind", "AGENT")
            span.set_attribute("oacp.tenant_id", payload.tenant_id)
            span.set_attribute("oacp.agent_id", payload.agent_id)
            span.set_attribute("oacp.tool_name", payload.tool_name)
            span.set_attribute("oacp.shadow_mode", self.shadow_mode)
            try:
                return await self._execute_tool_impl(payload, principal, idempotency_key, span)
            except HTTPException as exc:
                span.set_attribute("http.status_code", exc.status_code)
                span.set_status(Status(StatusCode.ERROR, str(exc.detail)))
                raise

    async def _execute_tool_impl(
        self,
        payload: ToolExecuteRequest,
        principal: Principal,
        idempotency_key: str | None,
        span: Span,
    ) -> tuple[int, dict[str, Any]]:
        trace_id = trace_id_ctx.get()
        request_hash = _hash_payload(payload)

        if payload.tenant_id != principal.tenant_id:
            async with self._serialized_audit_tx(principal.tenant_id):
                await self._record_audit(
                    trace_id=trace_id,
                    agent_id=payload.agent_id,
                    tenant_id=principal.tenant_id,
                    actor=principal.subject,
                    tool_name=payload.tool_name,
                    risk_level="high",
                    decision="denied",
                    reason=f"principal_tenant_mismatch:{payload.tenant_id[:64]}",
                )
                await self.db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Tool execution denied: principal_tenant_mismatch",
            )

        if idempotency_key:
            existing = await self.db.scalar(
                select(IdempotencyRecord).where(
                    IdempotencyRecord.tenant_id == payload.tenant_id,
                    IdempotencyRecord.idempotency_key == idempotency_key,
                )
            )
            if existing is not None:
                if existing.request_hash != request_hash:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Idempotency-Key reused with different request payload",
                    )
                if existing.status_code >= 400:
                    raise HTTPException(status_code=existing.status_code, detail=existing.response_body["detail"])
                return existing.status_code, existing.response_body

        agent = await self.db.get(Agent, payload.agent_id)
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

        tool_def = await self.db.get(ToolDefinition, payload.tool_name)
        risk_level = tool_def.risk_level if tool_def is not None else "high"
        is_enabled = tool_def.is_enabled if tool_def is not None else True
        timeout_seconds = tool_def.timeout_seconds if tool_def is not None else 5

        validate_tool_arguments(tool_def, payload.arguments)

        approval: ApprovalRequest | None = None
        approval_status = "none"
        incoming_args_hash = _hash_arguments(payload.arguments)
        if payload.approval_id:
            approval = await self.db.get(ApprovalRequest, payload.approval_id)
            if approval is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
            if (
                approval.agent_id != payload.agent_id
                or approval.tenant_id != payload.tenant_id
                or approval.tool_name != payload.tool_name
            ):
                async with self._serialized_audit_tx(principal.tenant_id):
                    await self._record_audit(
                        trace_id=trace_id,
                        agent_id=payload.agent_id,
                        tenant_id=principal.tenant_id,
                        actor=principal.subject,
                        tool_name=payload.tool_name,
                        risk_level=risk_level,
                        decision="denied",
                        reason="approval_context_mismatch",
                    )
                    await self.db.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Approval request does not match agent, tenant, or tool",
                )
            expected_args_hash = approval.arguments_hash or _hash_arguments(approval.arguments)
            if incoming_args_hash != expected_args_hash:
                async with self._serialized_audit_tx(principal.tenant_id):
                    await self._record_audit(
                        trace_id=trace_id,
                        agent_id=payload.agent_id,
                        tenant_id=principal.tenant_id,
                        actor=principal.subject,
                        tool_name=payload.tool_name,
                        risk_level=risk_level,
                        decision="denied",
                        reason="approval_arguments_mismatch",
                    )
                    await self.db.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Approval request arguments do not match approved payload",
                )
            if approval.status != "approved":
                prior_status = approval.status
                async with self._serialized_audit_tx(principal.tenant_id):
                    await self._record_audit(
                        trace_id=trace_id,
                        agent_id=payload.agent_id,
                        tenant_id=principal.tenant_id,
                        actor=principal.subject,
                        tool_name=payload.tool_name,
                        risk_level=risk_level,
                        decision="denied",
                        reason=f"approval_not_executable:{prior_status}",
                    )
                    await self.db.commit()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Approval request is already '{prior_status}'",
                )
            approval_status = approval.status

        opa_input = {
            "principal": {
                "subject": principal.subject,
                "tenant_id": principal.tenant_id,
                "role": principal.role,
            },
            "agent": {
                "id": agent.id,
                "tenant_id": agent.tenant_id,
                "allowed_tools": agent.allowed_tools,
                "is_active": agent.is_active,
            },
            "request": {
                "tenant_id": payload.tenant_id,
                "arguments": payload.arguments,
            },
            "tool": {
                "name": payload.tool_name,
                "risk_level": risk_level,
                "is_enabled": is_enabled,
            },
            "approval": {
                "status": approval_status,
            },
        }
        with get_tracer().start_as_current_span("oacp.opa.evaluate") as opa_span:
            opa_span.set_attribute("openinference.span.kind", "GUARDRAIL")
            opa_span.set_attribute("oacp.tenant_id", payload.tenant_id)
            opa_span.set_attribute("oacp.tool_name", payload.tool_name)
            opa_span.set_attribute("oacp.risk_level", risk_level)
            opa_decision = await self.opa_client.evaluate(opa_input)
            opa_span.set_attribute("opa.allow", opa_decision.allow)
            opa_span.set_attribute("opa.require_approval", opa_decision.require_approval)
            opa_span.set_attribute("opa.reason", opa_decision.reason)
            if not opa_decision.allow and not opa_decision.require_approval:
                opa_span.set_status(Status(StatusCode.ERROR, opa_decision.reason))

        audit_decision = "allowed"
        audit_reason = opa_decision.reason
        if self.shadow_mode and (opa_decision.require_approval or not opa_decision.allow):
            would_decision = "pending_approval" if opa_decision.require_approval else "denied"
            logger.warning(
                "shadow_mode_would_deny",
                extra={
                    "extra_fields": {
                        "agent_id": payload.agent_id,
                        "tenant_id": payload.tenant_id,
                        "tool_name": payload.tool_name,
                        "would_decision": would_decision,
                        "reason": opa_decision.reason,
                    }
                },
            )
            audit_decision = "shadow_allow"
            audit_reason = f"shadow:{would_decision}:{opa_decision.reason}"
        else:
            if opa_decision.require_approval:
                async with self._serialized_audit_tx(payload.tenant_id):
                    pending = ApprovalRequest(
                        agent_id=payload.agent_id,
                        tenant_id=payload.tenant_id,
                        tool_name=payload.tool_name,
                        arguments=payload.arguments,
                        arguments_hash=incoming_args_hash,
                        risk_level=risk_level,
                        status="pending_approval",
                        reason=opa_decision.reason,
                    )
                    self.db.add(pending)
                    await self.db.flush()
                    await self._record_audit(
                        trace_id=trace_id,
                        agent_id=payload.agent_id,
                        tenant_id=payload.tenant_id,
                        actor=principal.subject,
                        tool_name=payload.tool_name,
                        risk_level=risk_level,
                        decision="pending_approval",
                        reason=opa_decision.reason,
                    )
                    body = ToolExecuteResponse(
                        status="pending_approval",
                        trace_id=trace_id,
                        decision="pending_approval",
                        reason=opa_decision.reason,
                        approval_id=pending.id,
                    ).model_dump()
                    await self._save_idempotency(
                        tenant_id=payload.tenant_id,
                        idempotency_key=idempotency_key,
                        request_hash=request_hash,
                        status_code=status.HTTP_202_ACCEPTED,
                        response_body=body,
                    )
                    await self.db.commit()
                return status.HTTP_202_ACCEPTED, body

            if not opa_decision.allow:
                async with self._serialized_audit_tx(payload.tenant_id):
                    await self._record_audit(
                        trace_id=trace_id,
                        agent_id=payload.agent_id,
                        tenant_id=payload.tenant_id,
                        actor=principal.subject,
                        tool_name=payload.tool_name,
                        risk_level=risk_level,
                        decision="denied",
                        reason=opa_decision.reason,
                    )
                    await self._save_idempotency(
                        tenant_id=payload.tenant_id,
                        idempotency_key=idempotency_key,
                        request_hash=request_hash,
                        status_code=status.HTTP_403_FORBIDDEN,
                        response_body={"detail": f"Tool execution denied: {opa_decision.reason}"},
                    )
                    await self.db.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Tool execution denied: {opa_decision.reason}",
                )

        with get_tracer().start_as_current_span("oacp.sandbox.execute") as tool_span:
            tool_span.set_attribute("openinference.span.kind", "TOOL")
            tool_span.set_attribute("tool.name", payload.tool_name)
            tool_span.set_attribute("oacp.timeout_seconds", timeout_seconds)
            output = await execute_sandboxed_tool(
                payload.tool_name, payload.arguments, timeout_seconds=timeout_seconds
            )
        span.set_attribute("oacp.decision", audit_decision)
        span.set_attribute("oacp.reason", audit_reason)
        span.set_attribute("oacp.risk_level", risk_level)
        async with self._serialized_audit_tx(payload.tenant_id):
            if payload.approval_id:
                current_approval = await self.db.get(ApprovalRequest, payload.approval_id)
                if current_approval is None or current_approval.status != "approved":
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Approval request is no longer in 'approved' state",
                    )
                current_approval.status = "executed"

            await self._record_audit(
                trace_id=trace_id,
                agent_id=payload.agent_id,
                tenant_id=payload.tenant_id,
                actor=principal.subject,
                tool_name=payload.tool_name,
                risk_level=risk_level,
                decision=audit_decision,
                reason=audit_reason,
            )
            body = ToolExecuteResponse(
                status="executed",
                trace_id=trace_id,
                decision=audit_decision,
                reason=audit_reason,
                approval_id=payload.approval_id,
                output=output,
            ).model_dump()
            await self._save_idempotency(
                tenant_id=payload.tenant_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                status_code=status.HTTP_200_OK,
                response_body=body,
            )
            await self.db.commit()
        return status.HTTP_200_OK, body

    async def decide_approval(
        self,
        approval_id: str,
        new_status: str,
        payload: ApprovalDecisionRequest,
        principal: Principal,
    ) -> ApprovalRequest:
        """Transition a pending HITL approval request enforcing tenant & approver RBAC."""
        if payload.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant approval forbidden")

        async with self._serialized_audit_tx(principal.tenant_id):
            approval = await self.db.get(ApprovalRequest, approval_id)
            if approval is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
            if approval.tenant_id != principal.tenant_id:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant approval forbidden")
            if approval.status != "pending_approval":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Approval request is already '{approval.status}'",
                )

            approval.status = new_status
            approval.approved_by = principal.subject
            approval.reason = payload.reason
            await self._record_audit(
                trace_id=trace_id_ctx.get(),
                agent_id=approval.agent_id,
                tenant_id=approval.tenant_id,
                actor=principal.subject,
                tool_name=approval.tool_name,
                risk_level=approval.risk_level,
                decision=new_status,
                reason=f"hitl_{new_status}_by_{principal.subject}",
            )
            await self.db.commit()
            await self.db.refresh(approval)
        return approval

    async def list_audit_logs(self, tenant_id: str, agent_id: str | None = None, limit: int = 50) -> list[AuditLog]:
        """Query immutable audit logs scoped to a tenant."""
        stmt = select(AuditLog).where(AuditLog.tenant_id == tenant_id)
        if agent_id:
            stmt = stmt.where(AuditLog.agent_id == agent_id)
        stmt = stmt.order_by(desc(AuditLog.id)).limit(min(limit, 200))
        result = await self.db.scalars(stmt)
        return list(result.all())

    async def verify_audit_chain(self, tenant_id: str) -> AuditVerifyResponse:
        """Verify cryptographic SHA-256 hash chaining across all audit rows for a tenant."""
        stmt = select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(asc(AuditLog.id))
        entries = list((await self.db.scalars(stmt)).all())
        expected_prev = "GENESIS"
        for entry in entries:
            if entry.prev_hash != expected_prev:
                return AuditVerifyResponse(
                    tenant_id=tenant_id, valid=False, checked_entries=len(entries), broken_at_id=entry.id
                )
            recomputed = compute_audit_hash(
                prev_hash=entry.prev_hash,
                trace_id=entry.trace_id,
                agent_id=entry.agent_id,
                tenant_id=entry.tenant_id,
                actor=entry.actor,
                tool_name=entry.tool_name,
                risk_level=entry.risk_level,
                decision=entry.decision,
                reason=entry.reason,
            )
            if entry.entry_hash != recomputed:
                return AuditVerifyResponse(
                    tenant_id=tenant_id, valid=False, checked_entries=len(entries), broken_at_id=entry.id
                )
            expected_prev = entry.entry_hash
        return AuditVerifyResponse(tenant_id=tenant_id, valid=True, checked_entries=len(entries))
