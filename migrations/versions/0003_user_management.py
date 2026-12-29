"""User management (Milestone 2).

  1. users.password_hash becomes nullable: an invited user has no password yet
  2. organization_memberships gains is_active (deactivate in one organization) and updated_at
  3. password_setup_tokens: one-time links to choose a password, stored as SHA-256 hashes

The downgrade deletes rows the old schema cannot represent safely: users without a password,
and deactivated memberships (0002 has no is_active, so those people would get access back).

Revision ID: 0003
Revises: 0002
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("users", "password_hash", existing_type=sa.Text(), nullable=True)

    # server defaults fill the existing rows: every current member stays active
    op.add_column(
        "organization_memberships",
        sa.Column("is_active", sa.Boolean(), server_default=sa.true(), nullable=False),
    )
    op.add_column(
        "organization_memberships",
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    )

    op.create_table(
        "password_setup_tokens",
        sa.Column("id", sa.Uuid(as_uuid=False), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=False), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("purpose", sa.String(10), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=False), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("purpose IN ('invite', 'reset')", name="valid_setup_purpose"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="password_setup_tokens_token_hash_key"),
    )
    op.create_index("ix_password_setup_tokens_user_id", "password_setup_tokens", ["user_id"])


def downgrade() -> None:
    op.drop_table("password_setup_tokens")
    op.execute("DELETE FROM users WHERE password_hash IS NULL")  # memberships go too (ON DELETE CASCADE)
    op.alter_column("users", "password_hash", existing_type=sa.Text(), nullable=False)
    op.execute("DELETE FROM organization_memberships WHERE NOT is_active")
    op.drop_column("organization_memberships", "updated_at")
    op.drop_column("organization_memberships", "is_active")
