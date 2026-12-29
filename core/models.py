"""SQLAlchemy ORM models. Structured security data lives in normal SQL tables;
only policy-document chunks carry vector embeddings (pgvector).

Schema changes go through Alembic migrations (migrations/versions/), never create_all.

Tenancy: every data table has tenant_id = organizations.slug (e.g. "acme"). Queries must take
the tenant from the authenticated principal (backend/auth.py), never from the request body.
"""

import uuid
from datetime import datetime

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from core.config import get_settings

# JSONB on Postgres, plain JSON elsewhere (keeps unit tests DB-agnostic).
JSONType = JSON().with_variant(JSONB(), "postgresql")


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


# --------------------------------------------------------------------------- identity & access
class Organization(Base):
    """A customer/tenant. Its slug is the tenant_id stored on every data row."""

    __tablename__ = "organizations"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(150))
    slug: Mapped[str] = mapped_column(String(50), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class User(Base):
    """A person who signs in to SentinelAI (analyst, admin, viewer). Not an employee being watched."""

    __tablename__ = "users"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255))  # stored lower-case
    full_name: Mapped[str | None] = mapped_column(String(120))
    # Argon2id, never returned by the API. NULL = invited, has not chosen a password yet
    password_hash: Mapped[str | None] = mapped_column(Text)
    # Global switch for every organization. Admins use OrganizationMembership.is_active instead
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    __table_args__ = (Index("uq_users_email_lower", func.lower(email), unique=True),)


ROLES = ("admin", "analyst", "viewer")


class OrganizationMembership(Base):
    """Which organization a user belongs to, and their role there (one user, many orgs)."""

    __tablename__ = "organization_memberships"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(20))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)  # False = deactivated in this org only
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    __table_args__ = (
        CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name="valid_membership_role"),
        UniqueConstraint("organization_id", "user_id", name="unique_org_user"),
    )


class UserSession(Base):
    """A signed-in browser. Only SHA-256 hashes of the session and CSRF tokens are stored."""

    __tablename__ = "user_sessions"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(300))
    __table_args__ = (CheckConstraint("expires_at > created_at", name="valid_session_expiry"),)


class PasswordSetupToken(Base):
    """A one-time link to choose a password. Only the SHA-256 hash of the token is stored."""

    __tablename__ = "password_setup_tokens"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    purpose: Mapped[str] = mapped_column(String(10))  # invite = first password, reset = replace it
    created_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (CheckConstraint("purpose IN ('invite', 'reset')", name="valid_setup_purpose"),)


# --------------------------------------------------------------------------- monitored environment
class Employee(Base):
    """A person whose activity is monitored (an investigation subject, e.g. U1042)."""

    __tablename__ = "employees"
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.slug"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(200))
    department: Mapped[str] = mapped_column(String(80))
    home_location: Mapped[str | None] = mapped_column(String(80))


class Endpoint(Base):
    __tablename__ = "endpoints"
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.slug"), index=True)
    hostname: Mapped[str] = mapped_column(String(120))
    owner_user_id: Mapped[str | None] = mapped_column(String(50))
    os: Mapped[str] = mapped_column(String(50))
    network_segment: Mapped[str] = mapped_column(String(50))
    criticality: Mapped[str] = mapped_column(String(20), default="standard")


class SecurityEvent(Base):
    """Normalised event (ECS-inspired). source = auth | firewall | endpoint."""

    __tablename__ = "security_events"
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.slug"))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    source: Mapped[str] = mapped_column(String(20))
    event_type: Mapped[str] = mapped_column(String(50))
    user_id: Mapped[str | None] = mapped_column(String(50))
    source_ip: Mapped[str | None] = mapped_column(String(64))
    dest_ip: Mapped[str | None] = mapped_column(String(64))
    dest_port: Mapped[int | None] = mapped_column(Integer)
    endpoint_id: Mapped[str | None] = mapped_column(String(50))
    location: Mapped[str | None] = mapped_column(String(80))
    device: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str | None] = mapped_column(String(120))  # web events: comma-separated rules
    severity: Mapped[str | None] = mapped_column(String(20))
    message: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        Index("ix_events_tenant_user_ts", "tenant_id", "user_id", "timestamp"),
        Index("ix_events_tenant_ip_ts", "tenant_id", "source_ip", "timestamp"),
        Index("ix_events_tenant_endpoint_ts", "tenant_id", "endpoint_id", "timestamp"),
    )


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc: Mapped[str] = mapped_column(String(255), unique=True)
    ioc_type: Mapped[str] = mapped_column(String(20))  # ip | domain | hash
    reputation: Mapped[str] = mapped_column(String(20))  # benign | suspicious | malicious
    risk_score: Mapped[int] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(80), default="local-synthetic-feed")


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.slug"))
    source_alert_id: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20))
    confidence: Mapped[float | None] = mapped_column(Float)
    risk_score: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(30))  # draft | confirmed | dismissed | closed
    affected_user_id: Mapped[str | None] = mapped_column(String(50))
    created_by: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    # Idempotency: one incident per alert per tenant, however often a tool call is retried.
    __table_args__ = (
        UniqueConstraint("tenant_id", "source_alert_id", name="uq_incident_alert"),
        Index("ix_incidents_tenant_status", "tenant_id", "status"),
    )


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"))
    event_id: Mapped[str] = mapped_column(String(64))
    __table_args__ = (UniqueConstraint("incident_id", "event_id"),)


class Investigation(Base):
    """One AI investigation run. Its id doubles as the LangGraph thread_id."""

    __tablename__ = "investigations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.slug"))
    alert_id: Mapped[str] = mapped_column(String(64))
    alert: Mapped[dict] = mapped_column(JSONType)
    status: Mapped[str] = mapped_column(String(30), default="queued")
    severity: Mapped[str | None] = mapped_column(String(20))
    risk_score: Mapped[int | None] = mapped_column(Integer)
    confidence: Mapped[float | None] = mapped_column(Float)
    incident_id: Mapped[str | None] = mapped_column(String(36))
    result: Mapped[dict | None] = mapped_column(JSONType)
    error: Mapped[str | None] = mapped_column(Text)
    submitted_by: Mapped[str | None] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    __table_args__ = (UniqueConstraint("tenant_id", "alert_id", name="uq_investigation_alert"),)


class AnalystApproval(Base):
    __tablename__ = "analyst_approvals"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id"))
    incident_id: Mapped[str | None] = mapped_column(String(36))
    analyst_id: Mapped[str] = mapped_column(String(50))
    analyst_role: Mapped[str] = mapped_column(String(30))
    decision: Mapped[str] = mapped_column(String(20))  # approve | reject
    comments: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AuditLog(Base):
    """Append-only: a trigger (migration 0001) makes the database reject UPDATE and DELETE."""

    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.slug"))
    actor: Mapped[str] = mapped_column(String(80))
    actor_role: Mapped[str | None] = mapped_column(String(30))
    action: Mapped[str] = mapped_column(String(80))
    target: Mapped[str | None] = mapped_column(String(120))
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    latency_ms: Mapped[float | None] = mapped_column(Float)
    details: Mapped[dict | None] = mapped_column(JSONType)
    actor_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))  # signed-in user, if any
    request_id: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (
        Index("ix_audit_tenant_created", "tenant_id", "created_at"),
        Index("ix_audit_action_created", "action", "created_at"),  # login throttling lookups
    )


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)  # slug, e.g. "account-compromise"
    title: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(20))
    path: Mapped[str] = mapped_column(String(255))
    content_sha256: Mapped[str] = mapped_column(String(64))


class DocumentChunk(Base):
    __tablename__ = "document_chunks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    document_id: Mapped[str] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"))
    section: Mapped[str] = mapped_column(String(200))
    chunk_index: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text)
    embedding = mapped_column(Vector(get_settings().embedding_dim))
