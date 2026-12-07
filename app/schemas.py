"""Pydantic v2 request and response schemas for the control plane API."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RoleName = Literal["agent_runner", "approver", "admin"]
RiskLevel = Literal["low", "medium", "high"]


class HealthResponse(BaseModel):
    """Liveness check response."""

    status: Literal["ok"] = "ok"
    app: str


class ReadinessResponse(BaseModel):
    """Readiness probe reporting live dependency checks."""

    status: Literal["ready", "degraded"]
    database: Literal["ok", "error"]
    opa: Literal["ok", "error"]
    redis: Literal["ok", "disabled", "error"]


class TokenIssueRequest(BaseModel):
    """Bootstrap token issuance request."""

    tenant_id: str = Field(..., min_length=1, max_length=64)
    subject: str = Field(..., min_length=1, max_length=120)
    role: RoleName = "agent_runner"


class TokenIssueResponse(BaseModel):
    """Signed JWT bearer token response."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in_seconds: int
    tenant_id: str
    subject: str
    role: RoleName


class ApiKeyCreateRequest(BaseModel):
    """Request to mint a tenant-scoped API key."""

    tenant_id: str = Field(..., min_length=1, max_length=64)
    subject: str = Field(..., min_length=1, max_length=120)
    role: RoleName = "agent_runner"


class ApiKeyCreateResponse(BaseModel):
    """API key creation response (plaintext secret shown once)."""

    id: str
    api_key: str
    key_prefix: str
    tenant_id: str
    subject: str
    role: RoleName
    created_at: datetime


class ToolDefinitionUpsert(BaseModel):
    """Create or update a registered tool policy & JSON Schema."""

    name: str = Field(..., min_length=1, max_length=120)
    risk_level: RiskLevel
    description: str = Field(default="", max_length=500)
    input_schema: dict[str, Any] = Field(default_factory=lambda: {"type": "object"})
    timeout_seconds: int = Field(default=5, ge=1, le=60)
    is_enabled: bool = True


class ToolDefinitionResponse(BaseModel):
    """Stored tool definition representation."""

    model_config = ConfigDict(from_attributes=True)

    name: str
    risk_level: str
    description: str
    input_schema: dict[str, Any]
    timeout_seconds: int
    is_enabled: bool
    created_at: datetime


class AgentCreate(BaseModel):
    """Payload to register a new agent."""

    name: str = Field(..., min_length=1, max_length=120)
    tenant_id: str = Field(..., min_length=1, max_length=64)
    allowed_tools: list[str] = Field(default_factory=list)


class AgentResponse(BaseModel):
    """Registered agent representation."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    tenant_id: str
    allowed_tools: list[str]
    is_active: bool
    created_at: datetime


class ToolExecuteRequest(BaseModel):
    """Payload to request a policy-enforced tool execution."""

    agent_id: str = Field(..., min_length=1, max_length=64)
    tenant_id: str = Field(..., min_length=1, max_length=64)
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = Field(default=None, max_length=64)


class ToolExecuteResponse(BaseModel):
    """Result of a tool execution or HITL escalation."""

    status: Literal["executed", "pending_approval"]
    trace_id: str
    decision: Literal["allowed", "pending_approval"]
    reason: str
    approval_id: str | None = None
    output: dict[str, Any] | None = None


class ApprovalDecisionRequest(BaseModel):
    """Human reviewer decision payload."""

    tenant_id: str = Field(..., min_length=1, max_length=64)
    reason: str = Field(default="Reviewed by operator", max_length=500)


class ApprovalResponse(BaseModel):
    """Approval request representation."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    agent_id: str
    tenant_id: str
    tool_name: str
    tool_version: str
    arguments: dict[str, Any]
    arguments_hash: str
    policy_digest: str
    risk_level: str
    status: str
    approved_by: str | None
    reason: str | None
    expires_at: datetime
    consumed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class AuditLogResponse(BaseModel):
    """Tamper-evident audit log entry representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    sequence: int
    trace_id: str
    agent_id: str
    tenant_id: str
    actor: str
    tool_name: str
    arguments_hash: str
    approval_id: str | None
    policy_digest: str
    risk_level: str
    decision: str
    reason: str
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditVerifyResponse(BaseModel):
    """Result of cryptographic audit chain verification for a tenant."""

    tenant_id: str
    valid: bool
    checked_entries: int
    broken_at_id: int | None = None
