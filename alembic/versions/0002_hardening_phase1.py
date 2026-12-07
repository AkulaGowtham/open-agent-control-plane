"""Add Phase 1 approval-intent binding, audit chain serialization, and extended audit evidence.

Revision ID: 0002_hardening_phase1
Revises: 0001_initial
Create Date: 2026-12-07
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0002_hardening_phase1"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("approval_requests") as batch_op:
        batch_op.add_column(sa.Column("tool_version", sa.String(length=32), nullable=False, server_default="1.0.0"))
        batch_op.add_column(sa.Column("arguments_hash", sa.String(length=64), nullable=False, server_default=""))
        batch_op.add_column(sa.Column("policy_digest", sa.String(length=64), nullable=False, server_default=""))
        batch_op.add_column(
            sa.Column(
                "expires_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("CURRENT_TIMESTAMP"),
            )
        )
        batch_op.add_column(sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "audit_chain_heads",
        sa.Column("tenant_id", sa.String(length=64), primary_key=True),
        sa.Column("last_sequence", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_hash", sa.String(length=64), nullable=False, server_default="GENESIS"),
    )

    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.add_column(sa.Column("sequence", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("arguments_hash", sa.String(length=64), nullable=False, server_default=""))
        batch_op.add_column(sa.Column("approval_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("policy_digest", sa.String(length=64), nullable=False, server_default=""))
        batch_op.create_unique_constraint("uq_audit_tenant_seq", ["tenant_id", "sequence"])


def downgrade() -> None:
    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.drop_constraint("uq_audit_tenant_seq", type_="unique")
        batch_op.drop_column("policy_digest")
        batch_op.drop_column("approval_id")
        batch_op.drop_column("arguments_hash")
        batch_op.drop_column("sequence")

    op.drop_table("audit_chain_heads")

    with op.batch_alter_table("approval_requests") as batch_op:
        batch_op.drop_column("consumed_at")
        batch_op.drop_column("expires_at")
        batch_op.drop_column("policy_digest")
        batch_op.drop_column("arguments_hash")
        batch_op.drop_column("tool_version")
