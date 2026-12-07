"""OPA policy client and control-plane orchestration service."""

from dataclasses import dataclass
import hashlib
import json
import logging
from typing import Any

from fastapi import HTTPException, status
import httpx
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import trace_id_ctx
from app.models import Agent, ApprovalRequest, AuditLog, IdempotencyRecord
from app.schemas import AgentCreate, ApprovalDecisionRequest, ToolExecuteRequest, ToolExecuteResponse

logger = logging.getLogger("control_plane")

TOOL_RISK_CATALOG: dict[str, str] = {
    "read_metrics": "low",
    "search_docs": "low",
    "query_warehouse": "medium",
    "send_email": "high",
    "delete_records": "high",
    "deploy_release": "high",
}


@dataclass(frozen=True)
class OPADecision:
    """Normalized decision returned by the OPA policy engine."""

    allow: bool
    require_approval: bool
    reason: str


class OPAClient:
    """Async HTTP client for Open Policy Agent REST evaluation."""

    def __init__(self, opa_url: str, timeout_seconds: float = 3.0) -> None:
        self._endpoint = f"{opa_url.rstrip('/')}/v1/data/agent/authz"
        self._timeout = timeout_seconds

    async def evaluate(self, payload: dict[str, Any]) -> OPADecision:
        """Evaluate an authorization input against policies/agent_authz.rego.

        Fails closed if the OPA sidecar is unreachable or returns an invalid payload.
        """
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
            logger.warning("OPA evaluation failed closed", extra={"extra_fields": {"error": str(exc)}})
            return OPADecision(allow=False, require_approval=False, reason="opa_unavailable")


def get_tool_risk(tool_name: str) -> str:
    """Return tool risk level; unknown tools default to high risk."""
    return TOOL_RISK_CATALOG.get(tool_name, "high")


def _hash_payload(payload: ToolExecuteRequest) -> str:
    serialized = json.dumps(payload.model_dump(mode="json"), sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _execute_tool_handler(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Execute a permitted tool in a deterministic, side-effect-safe manner."""
    return {
        "tool": tool_name,
        "status": "completed",
        "echo_arguments": arguments,
    }


class ControlPlaneService:
    """Business logic for agent registry, OPA evaluation, HITL approvals, and audit trails."""

    def __init__(self, db: AsyncSession, opa_client: OPAClient) -> None:
        self.db = db
        self.opa_client = opa_client

    async def register_agent(self, payload: AgentCreate) -> Agent:
        """Persist a new tenant-scoped agent."""
        agent = Agent(
            name=payload.name,
            tenant_id=payload.tenant_id,
            allowed_tools=list(dict.fromkeys(payload.allowed_tools)),
        )
        self.db.add(agent)
        await self.db.commit()
        await self.db.refresh(agent)
        return agent

    async def get_agent(self, agent_id: str) -> Agent:
        """Fetch an agent by ID or raise 404."""
        agent = await self.db.get(Agent, agent_id)
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
        return agent

    async def _record_audit(
        self,
        *,
        trace_id: str,
        agent_id: str,
        tenant_id: str,
        tool_name: str,
        risk_level: str,
        decision: str,
        reason: str,
    ) -> None:
        self.db.add(
            AuditLog(
                trace_id=trace_id,
                agent_id=agent_id,
                tenant_id=tenant_id,
                tool_name=tool_name,
                risk_level=risk_level,
                decision=decision,
                reason=reason,
            )
        )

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
        self, payload: ToolExecuteRequest, idempotency_key: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        """Authorize via OPA, enforce HITL gates, persist audit log, and execute tool."""
        trace_id = trace_id_ctx.get()
        request_hash = _hash_payload(payload)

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

        agent = await self.get_agent(payload.agent_id)
        risk_level = get_tool_risk(payload.tool_name)

        approval: ApprovalRequest | None = None
        approval_status = "none"
        if payload.approval_id:
            approval = await self.db.get(ApprovalRequest, payload.approval_id)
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
            approval_status = approval.status

        opa_input = {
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
            },
            "approval": {
                "status": approval_status,
            },
        }
        opa_decision = await self.opa_client.evaluate(opa_input)

        if opa_decision.require_approval:
            pending = ApprovalRequest(
                agent_id=agent.id,
                tenant_id=payload.tenant_id,
                tool_name=payload.tool_name,
                arguments=payload.arguments,
                risk_level=risk_level,
                status="pending_approval",
                reason=opa_decision.reason,
            )
            self.db.add(pending)
            await self.db.flush()
            await self._record_audit(
                trace_id=trace_id,
                agent_id=agent.id,
                tenant_id=payload.tenant_id,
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
            await self._record_audit(
                trace_id=trace_id,
                agent_id=agent.id,
                tenant_id=payload.tenant_id,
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

        if approval is not None and approval.status == "approved":
            approval.status = "executed"

        await self._record_audit(
            trace_id=trace_id,
            agent_id=agent.id,
            tenant_id=payload.tenant_id,
            tool_name=payload.tool_name,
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
            output=_execute_tool_handler(payload.tool_name, payload.arguments),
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
        self, approval_id: str, new_status: str, payload: ApprovalDecisionRequest
    ) -> ApprovalRequest:
        """Transition a pending HITL approval request to approved or rejected."""
        approval = await self.db.get(ApprovalRequest, approval_id)
        if approval is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
        if approval.tenant_id != payload.tenant_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant approval forbidden")
        if approval.status != "pending_approval":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Approval request is already '{approval.status}'",
            )

        approval.status = new_status
        approval.approved_by = payload.actor
        approval.reason = payload.reason
        await self._record_audit(
            trace_id=trace_id_ctx.get(),
            agent_id=approval.agent_id,
            tenant_id=approval.tenant_id,
            tool_name=approval.tool_name,
            risk_level=approval.risk_level,
            decision=new_status,
            reason=f"hitl_{new_status}_by_{payload.actor}",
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
