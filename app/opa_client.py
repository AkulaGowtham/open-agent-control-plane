"""OPA policy client, canonical approval binding, serialized audit chaining, and control-plane service."""

import asyncio
import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi import HTTPException, status
from prometheus_client import Counter, Histogram
from sqlalchemy import asc, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import Principal, generate_api_key
from app.config import get_settings, trace_id_ctx
from app.models import (
    Agent,
    ApiKey,
    ApprovalRequest,
    AuditChainHead,
    AuditLog,
    IdempotencyRecord,
    ToolDefinition,
    utc_now,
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
from app.tool_executor import (
    IMPLEMENTED_TOOLS,
    execute_tool_adapter,
    validate_tool_arguments,
)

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

_SQLITE_AUDIT_LOCKS: dict[str, asyncio.Lock] = {}


def _get_sqlite_audit_lock(tenant_id: str) -> asyncio.Lock:
    lock = _SQLITE_AUDIT_LOCKS.get(tenant_id)
    if lock is None:
        lock = asyncio.Lock()
        _SQLITE_AUDIT_LOCKS[tenant_id] = lock
    return lock


def canonical_json_hash(data: Any) -> str:
    """Compute deterministic SHA-256 digest over canonical JSON."""
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_policy_digest(policy_path: str | None = None) -> str:
    """Return SHA-256 digest of the active Rego policy file."""
    path = Path(policy_path or get_settings().policy_path)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[1] / path
    if not path.exists():
        return hashlib.sha256(b"missing-policy").hexdigest()
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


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
        """Evaluate an authorization input against policies/agent_authz.rego."""
        with OPA_LATENCY_SECONDS.time():
            for attempt in range(2):
                try:
                    async with httpx.AsyncClient(timeout=self._timeout) as client:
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
                    if attempt == 1:
                        logger.warning("OPA evaluation failed closed", extra={"extra_fields": {"error": str(exc)}})
                        return OPADecision(allow=False, require_approval=False, reason="opa_unavailable")
        return OPADecision(allow=False, require_approval=False, reason="opa_unavailable")


def compute_audit_hash(
    *,
    sequence: int,
    prev_hash: str,
    trace_id: str,
    agent_id: str,
    tenant_id: str,
    actor: str,
    tool_name: str,
    arguments_hash: str,
    approval_id: str | None,
    policy_digest: str,
    risk_level: str,
    decision: str,
    reason: str,
) -> str:
    """Compute SHA-256 hash linking an audit record to the prior record and full execution intent."""
    return canonical_json_hash(
        {
            "sequence": sequence,
            "prev_hash": prev_hash,
            "trace_id": trace_id,
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "actor": actor,
            "tool_name": tool_name,
            "arguments_hash": arguments_hash,
            "approval_id": approval_id,
            "policy_digest": policy_digest,
            "risk_level": risk_level,
            "decision": decision,
            "reason": reason,
        }
    )


class ControlPlaneService:
    """Business logic for auth keys, dynamic tools, agents, OPA evaluation, HITL, and audit trails."""

    def __init__(self, db: AsyncSession, opa_client: OPAClient) -> None:
        self.db = db
        self.opa_client = opa_client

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
        stmt = select(Agent).where(Agent.tenant_id == tenant_id).order_by(asc(Agent.created_at))
        return list((await self.db.scalars(stmt)).all())

    async def list_approvals(self, tenant_id: str, status_filter: str | None = None) -> list[ApprovalRequest]:
        """List HITL approval requests scoped to a tenant."""
        stmt = select(ApprovalRequest).where(ApprovalRequest.tenant_id == tenant_id)
        if status_filter:
            stmt = stmt.where(ApprovalRequest.status == status_filter)
        stmt = stmt.order_by(asc(ApprovalRequest.created_at)).limit(100)
        return list((await self.db.scalars(stmt)).all())

    async def _append_audit_row(
        self,
        *,
        trace_id: str,
        agent_id: str,
        tenant_id: str,
        actor: str,
        tool_name: str,
        arguments_hash: str,
        approval_id: str | None,
        policy_digest: str,
        risk_level: str,
        decision: str,
        reason: str,
    ) -> None:
        head = await self.db.scalar(
            select(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id).with_for_update()
        )
        if head is None:
            head = AuditChainHead(tenant_id=tenant_id, last_sequence=0, last_hash="GENESIS")
            self.db.add(head)
            await self.db.flush()

        next_seq = head.last_sequence + 1
        prev_hash = head.last_hash
        entry_hash = compute_audit_hash(
            sequence=next_seq,
            prev_hash=prev_hash,
            trace_id=trace_id,
            agent_id=agent_id,
            tenant_id=tenant_id,
            actor=actor,
            tool_name=tool_name,
            arguments_hash=arguments_hash,
            approval_id=approval_id,
            policy_digest=policy_digest,
            risk_level=risk_level,
            decision=decision,
            reason=reason,
        )
        self.db.add(
            AuditLog(
                sequence=next_seq,
                trace_id=trace_id,
                agent_id=agent_id,
                tenant_id=tenant_id,
                actor=actor,
                tool_name=tool_name,
                arguments_hash=arguments_hash,
                approval_id=approval_id,
                policy_digest=policy_digest,
                risk_level=risk_level,
                decision=decision,
                reason=reason,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
        )
        head.last_sequence = next_seq
        head.last_hash = entry_hash
        POLICY_DECISIONS_TOTAL.labels(decision=decision, risk_level=risk_level).inc()

    async def _record_audit(self, **kwargs: Any) -> None:
        """Append an audit log row serialized per tenant."""
        dialect = self.db.bind.dialect.name if self.db.bind is not None else "sqlite"
        if dialect == "sqlite":
            async with _get_sqlite_audit_lock(str(kwargs["tenant_id"])):
                await self._append_audit_row(**kwargs)
                await self.db.flush()
            return
        await self._append_audit_row(**kwargs)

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
        """Authenticate caller, validate args, bind immutable approval intent, evaluate OPA, and execute."""
        settings = get_settings()
        trace_id = trace_id_ctx.get()
        args_hash = canonical_json_hash(payload.arguments)
        policy_digest = get_policy_digest(settings.policy_path)
        request_hash = canonical_json_hash(payload.model_dump(mode="json"))

        if payload.tenant_id != principal.tenant_id:
            await self._record_audit(
                trace_id=trace_id,
                agent_id=payload.agent_id,
                tenant_id=payload.tenant_id,
                actor=principal.subject,
                tool_name=payload.tool_name,
                arguments_hash=args_hash,
                approval_id=payload.approval_id,
                policy_digest=policy_digest,
                risk_level="high",
                decision="denied",
                reason="principal_tenant_mismatch",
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
        if payload.approval_id:
            approval = await self.db.scalar(
                select(ApprovalRequest).where(ApprovalRequest.id == payload.approval_id).with_for_update()
            )
            if approval is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
            if (
                approval.agent_id != payload.agent_id
                or approval.tenant_id != payload.tenant_id
                or approval.tool_name != payload.tool_name
            ):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Approval request does not match agent, tenant, or tool",
                )
            if approval.arguments_hash != args_hash:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Approval arguments hash mismatch: approved intent cannot be mutated",
                )
            if approval.policy_digest != policy_digest:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Policy changed since approval was issued",
                )
            if _as_utc(approval.expires_at) <= utc_now():
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Approval request has expired")
            if approval.consumed_at is not None or approval.status == "executed":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT, detail="Approval request has already been consumed"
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
                "arguments_hash": args_hash,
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
        opa_decision = await self.opa_client.evaluate(opa_input)

        if not opa_decision.allow and not opa_decision.require_approval:
            await self._record_audit(
                trace_id=trace_id,
                agent_id=agent.id,
                tenant_id=payload.tenant_id,
                actor=principal.subject,
                tool_name=payload.tool_name,
                arguments_hash=args_hash,
                approval_id=payload.approval_id,
                policy_digest=policy_digest,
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

        if payload.tool_name not in IMPLEMENTED_TOOLS:
            await self._record_audit(
                trace_id=trace_id,
                agent_id=agent.id,
                tenant_id=payload.tenant_id,
                actor=principal.subject,
                tool_name=payload.tool_name,
                arguments_hash=args_hash,
                approval_id=payload.approval_id,
                policy_digest=policy_digest,
                risk_level=risk_level,
                decision="denied",
                reason="unimplemented_tool_adapter",
            )
            await self.db.commit()
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail=f"No execution adapter implemented for tool '{payload.tool_name}'",
            )

        if opa_decision.require_approval:
            pending = ApprovalRequest(
                agent_id=agent.id,
                tenant_id=payload.tenant_id,
                tool_name=payload.tool_name,
                tool_version="1.0.0",
                arguments=payload.arguments,
                arguments_hash=args_hash,
                policy_digest=policy_digest,
                risk_level=risk_level,
                status="pending_approval",
                reason=opa_decision.reason,
                expires_at=utc_now() + timedelta(seconds=settings.approval_ttl_seconds),
            )
            self.db.add(pending)
            await self.db.flush()
            await self._record_audit(
                trace_id=trace_id,
                agent_id=agent.id,
                tenant_id=payload.tenant_id,
                actor=principal.subject,
                tool_name=payload.tool_name,
                arguments_hash=args_hash,
                approval_id=pending.id,
                policy_digest=policy_digest,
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

        if approval is not None:
            claim_stmt = (
                update(ApprovalRequest)
                .where(
                    ApprovalRequest.id == approval.id,
                    ApprovalRequest.status == "approved",
                    ApprovalRequest.consumed_at.is_(None),
                )
                .values(status="executed", consumed_at=utc_now())
            )
            claim_res = await self.db.execute(claim_stmt)
            if claim_res.rowcount != 1:
                await self.db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT, detail="Approval request could not be atomically claimed"
                )

        output = await execute_tool_adapter(payload.tool_name, payload.arguments, timeout_seconds=timeout_seconds)

        await self._record_audit(
            trace_id=trace_id,
            agent_id=agent.id,
            tenant_id=payload.tenant_id,
            actor=principal.subject,
            tool_name=payload.tool_name,
            arguments_hash=args_hash,
            approval_id=approval.id if approval else None,
            policy_digest=policy_digest,
            risk_level=risk_level,
            decision="allowed",
            reason=opa_decision.reason,
        )
        body = ToolExecuteResponse(
            status="executed",
            trace_id=trace_id,
            decision="allowed",
            reason=opa_decision.reason,
            approval_id=approval.id if approval else None,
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
        """Atomically transition a pending HITL approval request enforcing tenant & approver RBAC."""
        approval = await self.db.scalar(
            select(ApprovalRequest).where(ApprovalRequest.id == approval_id).with_for_update()
        )
        if approval is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
        if approval.tenant_id != principal.tenant_id or payload.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant approval forbidden")
        if _as_utc(approval.expires_at) <= utc_now():
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Approval request has expired")

        upd = (
            update(ApprovalRequest)
            .where(ApprovalRequest.id == approval_id, ApprovalRequest.status == "pending_approval")
            .values(status=new_status, approved_by=principal.subject, reason=payload.reason)
        )
        res = await self.db.execute(upd)
        if res.rowcount != 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Approval request is already '{approval.status}'",
            )

        await self._record_audit(
            trace_id=trace_id_ctx.get(),
            agent_id=approval.agent_id,
            tenant_id=approval.tenant_id,
            actor=principal.subject,
            tool_name=approval.tool_name,
            arguments_hash=approval.arguments_hash,
            approval_id=approval.id,
            policy_digest=approval.policy_digest,
            risk_level=approval.risk_level,
            decision=new_status,
            reason=f"hitl_{new_status}_by_{principal.subject}",
        )
        await self.db.commit()
        refreshed = await self.db.get(ApprovalRequest, approval_id)
        if refreshed is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
        return refreshed

    async def list_audit_logs(self, tenant_id: str, agent_id: str | None = None, limit: int = 50) -> list[AuditLog]:
        """Query immutable audit logs scoped to a tenant."""
        stmt = select(AuditLog).where(AuditLog.tenant_id == tenant_id)
        if agent_id:
            stmt = stmt.where(AuditLog.agent_id == agent_id)
        stmt = stmt.order_by(AuditLog.sequence.desc()).limit(min(limit, 200))
        result = await self.db.scalars(stmt)
        return list(result.all())

    async def verify_audit_chain(self, tenant_id: str) -> AuditVerifyResponse:
        """Verify cryptographic SHA-256 hash chaining and sequence monotonicity for a tenant."""
        stmt = select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(asc(AuditLog.sequence))
        entries = list((await self.db.scalars(stmt)).all())
        expected_prev = "GENESIS"
        expected_seq = 1
        for entry in entries:
            if entry.sequence != expected_seq or entry.prev_hash != expected_prev:
                return AuditVerifyResponse(
                    tenant_id=tenant_id, valid=False, checked_entries=len(entries), broken_at_id=entry.id
                )
            recomputed = compute_audit_hash(
                sequence=entry.sequence,
                prev_hash=entry.prev_hash,
                trace_id=entry.trace_id,
                agent_id=entry.agent_id,
                tenant_id=entry.tenant_id,
                actor=entry.actor,
                tool_name=entry.tool_name,
                arguments_hash=entry.arguments_hash,
                approval_id=entry.approval_id,
                policy_digest=entry.policy_digest,
                risk_level=entry.risk_level,
                decision=entry.decision,
                reason=entry.reason,
            )
            if entry.entry_hash != recomputed:
                return AuditVerifyResponse(
                    tenant_id=tenant_id, valid=False, checked_entries=len(entries), broken_at_id=entry.id
                )
            expected_prev = entry.entry_hash
            expected_seq += 1
        return AuditVerifyResponse(tenant_id=tenant_id, valid=True, checked_entries=len(entries))
