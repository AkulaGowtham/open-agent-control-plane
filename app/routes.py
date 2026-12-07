"""Thin HTTP route handlers for the Open Agent Control Plane."""

from fastapi import APIRouter, Depends, Header, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.opa_client import ControlPlaneService, OPAClient
from app.schemas import (
    AgentCreate,
    AgentResponse,
    ApprovalDecisionRequest,
    ApprovalResponse,
    AuditLogResponse,
    HealthResponse,
    ToolExecuteRequest,
)

router = APIRouter()


async def get_db(request: Request):
    """Yield an async SQLAlchemy session from app state."""
    async with request.app.state.session_maker() as session:
        yield session


def get_opa_client(request: Request) -> OPAClient:
    """Return configured OPA client from app state."""
    return request.app.state.opa_client


def get_service(
    db: AsyncSession = Depends(get_db),
    opa_client: OPAClient = Depends(get_opa_client),
) -> ControlPlaneService:
    """Build per-request ControlPlaneService."""
    return ControlPlaneService(db=db, opa_client=opa_client)


@router.get("/health", response_model=HealthResponse, tags=["system"])
async def health() -> HealthResponse:
    """Liveness endpoint."""
    return HealthResponse(app=get_settings().app_name)


@router.post("/v1/agents", response_model=AgentResponse, status_code=status.HTTP_201_CREATED, tags=["agents"])
async def register_agent(
    payload: AgentCreate,
    service: ControlPlaneService = Depends(get_service),
) -> AgentResponse:
    """Register an agent with tenant binding and allowed tools."""
    agent = await service.register_agent(payload)
    return AgentResponse.model_validate(agent)


@router.get("/v1/agents/{agent_id}", response_model=AgentResponse, tags=["agents"])
async def get_agent(
    agent_id: str,
    service: ControlPlaneService = Depends(get_service),
) -> AgentResponse:
    """Retrieve a registered agent."""
    agent = await service.get_agent(agent_id)
    return AgentResponse.model_validate(agent)


@router.post("/v1/tools/execute", tags=["execution"])
async def execute_tool(
    payload: ToolExecuteRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    service: ControlPlaneService = Depends(get_service),
) -> JSONResponse:
    """Evaluate OPA authorization and execute or escalate tool invocation."""
    code, body = await service.execute_tool(payload, idempotency_key=idempotency_key)
    return JSONResponse(status_code=code, content=body)


@router.post("/v1/approvals/{approval_id}/approve", response_model=ApprovalResponse, tags=["approvals"])
async def approve_request(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    service: ControlPlaneService = Depends(get_service),
) -> ApprovalResponse:
    """Approve a pending high-risk tool execution request."""
    approval = await service.decide_approval(approval_id, "approved", payload)
    return ApprovalResponse.model_validate(approval)


@router.post("/v1/approvals/{approval_id}/reject", response_model=ApprovalResponse, tags=["approvals"])
async def reject_request(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    service: ControlPlaneService = Depends(get_service),
) -> ApprovalResponse:
    """Reject a pending high-risk tool execution request."""
    approval = await service.decide_approval(approval_id, "rejected", payload)
    return ApprovalResponse.model_validate(approval)


@router.get("/v1/audit-logs", response_model=list[AuditLogResponse], tags=["audit"])
async def list_audit_logs(
    tenant_id: str = Query(..., min_length=1),
    agent_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    service: ControlPlaneService = Depends(get_service),
) -> list[AuditLogResponse]:
    """Return immutable audit log entries scoped to a tenant."""
    logs = await service.list_audit_logs(tenant_id=tenant_id, agent_id=agent_id, limit=limit)
    return [AuditLogResponse.model_validate(entry) for entry in logs]
