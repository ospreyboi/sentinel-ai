"""SQLAlchemy ORM models. Structured security data lives in normal SQL tables;
only policy-document chunks carry vector embeddings (pgvector)."""

import uuid
from datetime import datetime

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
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


class User(Base):
    """Employees (investigation subjects) and SOC analysts (system users)."""

    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(50), index=True)
    name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(200))
    department: Mapped[str] = mapped_column(String(80))
    role: Mapped[str] = mapped_column(String(30), default="employee")
    home_location: Mapped[str | None] = mapped_column(String(80))
    api_key_hash: Mapped[str | None] = mapped_column(String(64), unique=True)


class Endpoint(Base):
    __tablename__ = "endpoints"
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(50), index=True)
    hostname: Mapped[str] = mapped_column(String(120))
    owner_user_id: Mapped[str | None] = mapped_column(String(50))
    os: Mapped[str] = mapped_column(String(50))
    network_segment: Mapped[str] = mapped_column(String(50))
    criticality: Mapped[str] = mapped_column(String(20), default="standard")


class SecurityEvent(Base):
    """Normalised event (ECS-inspired). source = auth | firewall | endpoint."""

    __tablename__ = "security_events"
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(50))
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
    tenant_id: Mapped[str] = mapped_column(String(50))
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
    tenant_id: Mapped[str] = mapped_column(String(50))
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
    """Append-only (a DB trigger blocks UPDATE/DELETE, see database.init_db)."""

    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    tenant_id: Mapped[str] = mapped_column(String(50))
    actor: Mapped[str] = mapped_column(String(80))
    actor_role: Mapped[str | None] = mapped_column(String(30))
    action: Mapped[str] = mapped_column(String(80))
    target: Mapped[str | None] = mapped_column(String(120))
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    latency_ms: Mapped[float | None] = mapped_column(Float)
    details: Mapped[dict | None] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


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
