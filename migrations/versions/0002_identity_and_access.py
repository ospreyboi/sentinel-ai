"""Identity & access foundation (Milestone 1).

Order matters (expand -> backfill -> constrain), so existing data never breaks:
  1. organizations table, backfilled from every tenant_id already in the data
  2. old `users` (monitored employees + demo API-key analysts) renamed to `employees`;
     API-key analysts removed, api_key_hash and role columns dropped
  3. new `users`, `organization_memberships`, `user_sessions` for people who sign in
  4. audit_logs gains actor_user_id + request_id, plus indexes for login throttling
  5. only now: tenant_id foreign keys to organizations.slug on every data table

Revision ID: 0002
Revises: 0001
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_TABLES = ["employees", "endpoints", "security_events", "incidents", "investigations", "audit_logs"]


def upgrade() -> None:
    # 1. organizations + backfill from existing tenant ids ------------------------------
    op.create_table(
        "organizations",
        sa.Column("id", sa.Uuid(as_uuid=False), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("name", sa.String(150), nullable=False),
        sa.Column("slug", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("slug", name="organizations_slug_key"),
    )
    op.execute("""
        INSERT INTO organizations (name, slug)
        SELECT initcap(tenant_id), tenant_id FROM (
            SELECT tenant_id FROM users UNION SELECT tenant_id FROM endpoints
            UNION SELECT tenant_id FROM security_events UNION SELECT tenant_id FROM incidents
            UNION SELECT tenant_id FROM investigations UNION SELECT tenant_id FROM audit_logs
        ) t
        ON CONFLICT (slug) DO NOTHING
    """)

    # 2. users (employees) -> employees --------------------------------------------------
    op.rename_table("users", "employees")
    op.execute("ALTER INDEX users_pkey RENAME TO employees_pkey")
    op.execute("ALTER INDEX ix_users_tenant_id RENAME TO ix_employees_tenant_id")
    op.execute("DELETE FROM employees WHERE role <> 'employee'")  # old API-key analysts
    op.drop_column("employees", "api_key_hash")
    op.drop_column("employees", "role")

    # 3. people who sign in ---------------------------------------------------------------
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(as_uuid=False), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("full_name", sa.String(120), nullable=True),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("uq_users_email_lower", "users", [sa.text("lower(email)")], unique=True)

    op.create_table(
        "organization_memberships",
        sa.Column("id", sa.Uuid(as_uuid=False), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.Uuid(as_uuid=False), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=False), nullable=False),
        sa.Column("role", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name="valid_membership_role"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "user_id", name="unique_org_user"),
    )
    op.create_index("ix_organization_memberships_user_id", "organization_memberships", ["user_id"])

    op.create_table(
        "user_sessions",
        sa.Column("id", sa.Uuid(as_uuid=False), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=False), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("csrf_token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(300), nullable=True),
        sa.CheckConstraint("expires_at > created_at", name="valid_session_expiry"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="user_sessions_token_hash_key"),
    )
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])
    op.create_index("ix_user_sessions_expires_at", "user_sessions", ["expires_at"])

    # 4. audit log: who (signed-in user) and which request ---------------------------------
    op.add_column("audit_logs", sa.Column("actor_user_id", sa.Uuid(as_uuid=False), nullable=True))
    op.add_column("audit_logs", sa.Column("request_id", sa.String(64), nullable=True))
    op.create_foreign_key("audit_logs_actor_user_id_fkey", "audit_logs", "users", ["actor_user_id"], ["id"])
    op.create_index("ix_audit_tenant_created", "audit_logs", ["tenant_id", "created_at"])
    op.create_index("ix_audit_action_created", "audit_logs", ["action", "created_at"])

    # 5. constrain: every tenant_id must name a real organization ---------------------------
    for table in TENANT_TABLES:
        op.create_foreign_key(f"{table}_tenant_id_fkey", table, "organizations", ["tenant_id"], ["slug"])


def downgrade() -> None:
    for table in TENANT_TABLES:
        op.drop_constraint(f"{table}_tenant_id_fkey", table, type_="foreignkey")
    op.drop_index("ix_audit_action_created", table_name="audit_logs")
    op.drop_index("ix_audit_tenant_created", table_name="audit_logs")
    op.drop_constraint("audit_logs_actor_user_id_fkey", "audit_logs", type_="foreignkey")
    op.drop_column("audit_logs", "request_id")
    op.drop_column("audit_logs", "actor_user_id")
    op.drop_table("user_sessions")
    op.drop_table("organization_memberships")
    op.drop_index("uq_users_email_lower", table_name="users")
    op.drop_table("users")
    op.add_column("employees", sa.Column("role", sa.String(30), server_default="employee", nullable=False))
    op.add_column("employees", sa.Column("api_key_hash", sa.String(64), nullable=True))
    op.create_unique_constraint("users_api_key_hash_key", "employees", ["api_key_hash"])
    op.execute("ALTER INDEX ix_employees_tenant_id RENAME TO ix_users_tenant_id")
    op.execute("ALTER INDEX employees_pkey RENAME TO users_pkey")
    op.rename_table("employees", "users")
    op.drop_table("organizations")
