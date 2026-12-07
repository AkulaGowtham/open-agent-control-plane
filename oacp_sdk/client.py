"""Async Python SDK for integrating AI agents with Open Agent Control Plane."""

from __future__ import annotations

from typing import Any, Self

import httpx


class ControlPlaneError(RuntimeError):
    """Base error raised by ControlPlaneClient."""


class ControlPlaneDeniedError(ControlPlaneError):
    """Raised when OPA or RBAC denies a tool execution request (403)."""


class PendingApprovalError(ControlPlaneError):
    """Raised when a high-risk tool call pauses at a HITL approval gate (202)."""

    def __init__(self, approval_id: str, reason: str) -> None:
        super().__init__(f"Approval required ({approval_id}): {reason}")
        self.approval_id = approval_id
        self.reason = reason


class ControlPlaneClient:
    """Typed async client for Open Agent Control Plane."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        *,
        bearer_token: str | None = None,
        api_key: str | None = None,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._bearer_token = bearer_token
        self._api_key = api_key
        self._client = httpx.AsyncClient(base_url=self._base_url, timeout=timeout, transport=transport)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    def set_bearer_token(self, token: str) -> None:
        """Update the active Bearer JWT."""
        self._bearer_token = token

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        if self._api_key:
            headers["X-API-Key"] = self._api_key
        if extra:
            headers.update(extra)
        return headers

    async def issue_token(
        self,
        *,
        tenant_id: str,
        subject: str,
        role: str = "agent_runner",
        bootstrap_secret: str,
    ) -> str:
        """Issue a JWT bearer token using the bootstrap admin secret."""
        resp = await self._client.post(
            "/v1/auth/token",
            json={"tenant_id": tenant_id, "subject": subject, "role": role},
            headers={"X-Bootstrap-Secret": bootstrap_secret},
        )
        resp.raise_for_status()
        token = str(resp.json()["access_token"])
        self._bearer_token = token
        return token

    async def register_agent(self, *, name: str, tenant_id: str, allowed_tools: list[str]) -> dict[str, Any]:
        """Register a tenant-scoped agent."""
        resp = await self._client.post(
            "/v1/agents",
            json={"name": name, "tenant_id": tenant_id, "allowed_tools": allowed_tools},
            headers=self._headers(),
        )
        resp.raise_for_status()
        return resp.json()

    async def execute_tool(
        self,
        *,
        agent_id: str,
        tenant_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        approval_id: str | None = None,
        idempotency_key: str | None = None,
        raise_on_pending: bool = False,
    ) -> dict[str, Any]:
        """Execute a policy-enforced tool call."""
        extra = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        resp = await self._client.post(
            "/v1/tools/execute",
            json={
                "agent_id": agent_id,
                "tenant_id": tenant_id,
                "tool_name": tool_name,
                "arguments": arguments,
                "approval_id": approval_id,
            },
            headers=self._headers(extra),
        )
        if resp.status_code == 403:
            raise ControlPlaneDeniedError(resp.json().get("detail", "Tool execution denied"))
        if resp.status_code == 202:
            body = resp.json()
            if raise_on_pending:
                raise PendingApprovalError(str(body["approval_id"]), str(body["reason"]))
            return body
        resp.raise_for_status()
        return resp.json()

    async def approve_request(
        self,
        *,
        approval_id: str,
        tenant_id: str,
        reason: str = "Approved via SDK",
    ) -> dict[str, Any]:
        """Approve a pending high-risk tool request."""
        resp = await self._client.post(
            f"/v1/approvals/{approval_id}/approve",
            json={"tenant_id": tenant_id, "reason": reason},
            headers=self._headers(),
        )
        if resp.status_code == 403:
            raise ControlPlaneDeniedError(resp.json().get("detail", "Approval denied"))
        resp.raise_for_status()
        return resp.json()

    async def verify_audit_chain(self) -> dict[str, Any]:
        """Verify SHA-256 hash-chain integrity for the authenticated tenant."""
        resp = await self._client.get("/v1/audit-logs/verify", headers=self._headers())
        resp.raise_for_status()
        return resp.json()
