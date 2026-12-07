"""Quickstart example showing an AI agent calling tools safely via oacp_sdk."""

import asyncio
import os

from oacp_sdk import ControlPlaneClient, PendingApprovalError


async def main() -> None:
    base_url = os.getenv("OACP_BASE_URL", "http://localhost:8000")
    bootstrap_secret = os.getenv("BOOTSTRAP_ADMIN_SECRET", "dev-only-bootstrap-secret-change-in-prod")
    tenant_id = "tenant-demo"

    async with ControlPlaneClient(base_url=base_url) as admin_client:
        await admin_client.issue_token(
            tenant_id=tenant_id,
            subject="platform-admin",
            role="admin",
            bootstrap_secret=bootstrap_secret,
        )
        agent = await admin_client.register_agent(
            name="release-assistant",
            tenant_id=tenant_id,
            allowed_tools=["math_eval", "sql_readonly_query", "deploy_release"],
        )
        agent_id = agent["id"]

        # 1. Low-risk tool runs immediately
        math_res = await admin_client.execute_tool(
            agent_id=agent_id,
            tenant_id=tenant_id,
            tool_name="math_eval",
            arguments={"expression": "21 * 2"},
            idempotency_key="demo-math-1",
        )
        print("Low-risk math_eval:", math_res["output"])

        # 2. High-risk tool pauses at HITL gate, gets approved, and retries cleanly
        try:
            await admin_client.execute_tool(
                agent_id=agent_id,
                tenant_id=tenant_id,
                tool_name="deploy_release",
                arguments={"version": "v1.0.0"},
                raise_on_pending=True,
            )
        except PendingApprovalError as pending:
            print("Paused at HITL gate:", pending.approval_id)
            await admin_client.approve_request(
                approval_id=pending.approval_id,
                tenant_id=tenant_id,
                reason="Verified in staging",
            )
            final = await admin_client.execute_tool(
                agent_id=agent_id,
                tenant_id=tenant_id,
                tool_name="deploy_release",
                arguments={"version": "v1.0.0"},
                approval_id=pending.approval_id,
            )
            print("Executed after approval:", final["status"])

        # 3. Verify cryptographic audit chain
        audit_check = await admin_client.verify_audit_chain()
        print("Audit chain valid:", audit_check)


if __name__ == "__main__":
    asyncio.run(main())
