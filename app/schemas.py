"""Pydantic v2 request and response schemas for the control plane API."""

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    """Health check response."""

    status: Literal["ok"] = "ok"
    app: str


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
    actor: str = Field(..., min_length=1, max_length=120)
    reason: str = Field(default="Reviewed by operator", max_length=500)


class ApprovalResponse(BaseModel):
    """Approval request representation."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    agent_id: str
    tenant_id: str
    tool_name: str
    arguments: dict[str, Any]
    risk_level: str
    status: str
    approved_by: str | None
    reason: str | None
    created_at: datetime
    updated_at: datetime


class AuditLogResponse(BaseModel):
    """Immutable audit log entry representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    trace_id: str
    agent_id: str
    tenant_id: str
    tool_name: str
    risk_level: str
    decision: str
    reason: str
    created_at: datetime
