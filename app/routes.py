"""Thin HTTP route handlers for the Open Agent Control Plane."""

from pathlib import Path
from typing import Annotated

import redis.asyncio as aioredis
from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import (
    Principal,
    create_access_token,
    get_current_principal,
    require_roles,
    verify_bootstrap_secret,
)
from app.config import get_settings, is_dev_jwt_enabled
from app.opa_client import ControlPlaneService, OPAClient
from app.schemas import (
    AgentCreate,
    AgentResponse,
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApprovalDecisionRequest,
    ApprovalResponse,
    AuditLogResponse,
    AuditVerifyResponse,
    HealthResponse,
    ReadinessResponse,
    TokenIssueRequest,
    TokenIssueResponse,
    ToolDefinitionResponse,
    ToolDefinitionUpsert,
    ToolExecuteRequest,
)

router = APIRouter()
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
REGO_POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "agent_authz.rego"


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
async def console_ui() -> HTMLResponse:
    """Serve the interactive Control Plane & Agent Testing Console."""
    return HTMLResponse(content=STATIC_INDEX.read_text(encoding="utf-8"))


async def get_db(request: Request):
    """Yield an async SQLAlchemy session from app state."""
    async with request.app.state.session_maker() as session:
        yield session


def get_opa_client(request: Request) -> OPAClient:
    """Return configured OPA client from app state."""
    return request.app.state.opa_client


def get_service(
    db: Annotated[AsyncSession, Depends(get_db)],
    opa_client: Annotated[OPAClient, Depends(get_opa_client)],
) -> ControlPlaneService:
    """Build per-request ControlPlaneService."""
    return ControlPlaneService(db=db, opa_client=opa_client, shadow_mode=get_settings().shadow_mode)


@router.get("/health", response_model=HealthResponse, tags=["system"])
async def health() -> HealthResponse:
    """Liveness endpoint."""
    return HealthResponse(app=get_settings().app_name)


@router.get("/ready", response_model=ReadinessResponse, tags=["system"])
async def readiness(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    opa_client: Annotated[OPAClient, Depends(get_opa_client)],
) -> JSONResponse:
    """Readiness probe verifying PostgreSQL/SQLite, OPA sidecar, and Redis connectivity."""
    db_status = "ok"
    try:
        await db.execute(text("SELECT 1"))
    except (SQLAlchemyError, OSError):
        db_status = "error"

    opa_status = "ok" if await opa_client.is_healthy() else "error"

    redis_client = getattr(request.app.state, "redis_client", None)
    if redis_client is None:
        redis_status = "disabled"
    else:
        try:
            await redis_client.ping()
            redis_status = "ok"
        except (aioredis.RedisError, OSError):
            redis_status = "error"

    all_ok = db_status == "ok" and opa_status == "ok" and redis_status in {"ok", "disabled"}
    body = ReadinessResponse(
        status="ready" if all_ok else "degraded",
        database=db_status,
        opa=opa_status,
        redis=redis_status,
        shadow_mode=get_settings().shadow_mode,
    ).model_dump()
    return JSONResponse(
        status_code=status.HTTP_200_OK if all_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=body,
    )


@router.get("/v1/policies/agent_authz", tags=["policy"])
async def inspect_agent_authz_policy() -> dict[str, object]:
    """Return active Rego policy source and shadow-mode status for the console inspector."""
    rego_source = REGO_POLICY_PATH.read_text(encoding="utf-8") if REGO_POLICY_PATH.exists() else ""
    return {
        "policy_name": "agent.authz",
        "shadow_mode": get_settings().shadow_mode,
        "rego": rego_source,
    }


@router.get("/metrics", tags=["system"])
async def metrics() -> Response:
    """Expose Prometheus metrics."""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@router.post("/v1/auth/token", response_model=TokenIssueResponse, tags=["auth"])
async def issue_token(
    payload: TokenIssueRequest,
    x_bootstrap_secret: Annotated[str | None, Header(alias="X-Bootstrap-Secret")] = None,
) -> TokenIssueResponse:
    """Issue a signed JWT bound to tenant_id and RBAC role (requires bootstrap admin secret)."""
    settings = get_settings()
    if not is_dev_jwt_enabled(settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dev JWT minting is disabled in production or when ALLOW_DEV_JWT=false",
        )
    verify_bootstrap_secret(x_bootstrap_secret, settings)
    token, expires_in = create_access_token(
        subject=payload.subject,
        tenant_id=payload.tenant_id,
        role=payload.role,
        settings=settings,
    )
    return TokenIssueResponse(
        access_token=token,
        expires_in_seconds=expires_in,
        tenant_id=payload.tenant_id,
        subject=payload.subject,
        role=payload.role,
    )


@router.post(
    "/v1/auth/api-keys",
    response_model=ApiKeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["auth"],
)
async def create_api_key(
    payload: ApiKeyCreateRequest,
    principal: Annotated[Principal, Depends(require_roles("admin"))],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> ApiKeyCreateResponse:
    """Mint a tenant-scoped API key (admin role required)."""
    if payload.tenant_id != principal.tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant key creation denied")
    record, raw_key = await service.create_api_key(payload)
    return ApiKeyCreateResponse(
        id=record.id,
        api_key=raw_key,
        key_prefix=record.key_prefix,
        tenant_id=record.tenant_id,
        subject=record.subject,
        role=record.role,
        created_at=record.created_at,
    )


@router.post("/v1/tools", response_model=ToolDefinitionResponse, tags=["tools"])
async def upsert_tool(
    payload: ToolDefinitionUpsert,
    _principal: Annotated[Principal, Depends(require_roles("admin"))],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> ToolDefinitionResponse:
    """Register or update a dynamic tool policy & JSON Schema (admin role required)."""
    tool = await service.upsert_tool(payload)
    return ToolDefinitionResponse.model_validate(tool)


@router.get("/v1/tools", response_model=list[ToolDefinitionResponse], tags=["tools"])
async def list_tools(
    _principal: Annotated[Principal, Depends(get_current_principal)],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> list[ToolDefinitionResponse]:
    """List available tool definitions."""
    return [ToolDefinitionResponse.model_validate(t) for t in await service.list_tools()]


@router.post("/v1/agents", response_model=AgentResponse, status_code=status.HTTP_201_CREATED, tags=["agents"])
async def register_agent(
    payload: AgentCreate,
    principal: Annotated[Principal, Depends(require_roles("admin", "agent_runner"))],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> AgentResponse:
    """Register an agent bound to the authenticated tenant."""
    agent = await service.register_agent(payload, principal=principal)
    return AgentResponse.model_validate(agent)


@router.get("/v1/agents", response_model=list[AgentResponse], tags=["agents"])
async def list_agents(
    principal: Annotated[Principal, Depends(get_current_principal)],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> list[AgentResponse]:
    """List registered agents scoped to the authenticated tenant."""
    agents = await service.list_agents(tenant_id=principal.tenant_id)
    return [AgentResponse.model_validate(a) for a in agents]


@router.get("/v1/agents/{agent_id}", response_model=AgentResponse, tags=["agents"])
async def get_agent(
    agent_id: str,
    principal: Annotated[Principal, Depends(get_current_principal)],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> AgentResponse:
    """Retrieve a registered agent within the caller's tenant."""
    agent = await service.get_agent(agent_id, principal=principal)
    return AgentResponse.model_validate(agent)


@router.post("/v1/tools/execute", tags=["execution"])
async def execute_tool(
    payload: ToolExecuteRequest,
    principal: Annotated[Principal, Depends(require_roles("admin", "agent_runner"))],
    service: Annotated[ControlPlaneService, Depends(get_service)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    """Evaluate OPA authorization, validate tool schema, and execute or escalate."""
    code, body = await service.execute_tool(payload, principal=principal, idempotency_key=idempotency_key)
    return JSONResponse(status_code=code, content=body)


@router.get("/v1/approvals", response_model=list[ApprovalResponse], tags=["approvals"])
async def list_approvals(
    principal: Annotated[Principal, Depends(get_current_principal)],
    service: Annotated[ControlPlaneService, Depends(get_service)],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
) -> list[ApprovalResponse]:
    """List HITL approval requests scoped to the authenticated tenant."""
    approvals = await service.list_approvals(tenant_id=principal.tenant_id, status_filter=status_filter)
    return [ApprovalResponse.model_validate(a) for a in approvals]


@router.post("/v1/approvals/{approval_id}/approve", response_model=ApprovalResponse, tags=["approvals"])
async def approve_request(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    principal: Annotated[Principal, Depends(require_roles("admin", "approver"))],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> ApprovalResponse:
    """Approve a pending high-risk tool execution request (approver/admin role required)."""
    approval = await service.decide_approval(approval_id, "approved", payload, principal=principal)
    return ApprovalResponse.model_validate(approval)


@router.post("/v1/approvals/{approval_id}/reject", response_model=ApprovalResponse, tags=["approvals"])
async def reject_request(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    principal: Annotated[Principal, Depends(require_roles("admin", "approver"))],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> ApprovalResponse:
    """Reject a pending high-risk tool execution request (approver/admin role required)."""
    approval = await service.decide_approval(approval_id, "rejected", payload, principal=principal)
    return ApprovalResponse.model_validate(approval)


@router.get("/v1/audit-logs", response_model=list[AuditLogResponse], tags=["audit"])
async def list_audit_logs(
    principal: Annotated[Principal, Depends(get_current_principal)],
    service: Annotated[ControlPlaneService, Depends(get_service)],
    agent_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditLogResponse]:
    """Return immutable audit log entries scoped strictly to the authenticated tenant."""
    logs = await service.list_audit_logs(tenant_id=principal.tenant_id, agent_id=agent_id, limit=limit)
    return [AuditLogResponse.model_validate(entry) for entry in logs]


@router.get("/v1/audit-logs/verify", response_model=AuditVerifyResponse, tags=["audit"])
async def verify_audit_logs(
    principal: Annotated[Principal, Depends(get_current_principal)],
    service: Annotated[ControlPlaneService, Depends(get_service)],
) -> AuditVerifyResponse:
    """Verify cryptographic hash-chain integrity of the tenant's audit log."""
    return await service.verify_audit_chain(tenant_id=principal.tenant_id)
