"""Reset and load the demo dataset: monitored employees, endpoints, threat intel, ~2k baseline
events, the 8 canonical scenarios, and the policy knowledge base.

Run:  python -m scripts.seed            (add --keep to skip truncation)

Requires the schema to be migrated first (python -m scripts.migrate).

Never truncated here: organizations, login users, memberships, sessions and audit logs.
Demo sign-in accounts (admin/analyst/viewer @demo.sentinel) are created only when
DEMO_MODE=true, so a production deployment never gets a known password.
"""

import argparse
import logging

from sqlalchemy import func, select, text

from backend.auth.password import hash_password
from core.analytics import parse_ts
from core.config import get_settings
from core.database import assert_schema_current, engine, session_scope
from core.models import (
    Employee,
    Endpoint,
    Organization,
    OrganizationMembership,
    SecurityEvent,
    ThreatIndicator,
    User,
)
from data.synthetic import (
    THREAT_INTEL,
    build_baseline_events,
    build_endpoints,
    build_users,
    canonical_scenarios,
)
from rag.ingestion import ingest_directory

TABLES = [
    "incident_events",
    "analyst_approvals",
    "incidents",
    "investigations",
    "security_events",
    "threat_indicators",
    "endpoints",
    "employees",
]

DEMO_ACCOUNTS = [  # (email, full name, role)
    ("admin@demo.sentinel", "Anita Rao", "admin"),
    ("analyst@demo.sentinel", "Priya Shah", "analyst"),
    ("viewer@demo.sentinel", "Rahul Mehta", "viewer"),
]


def ensure_organization(slug: str, name: str) -> None:
    with session_scope() as s:
        if s.scalar(select(Organization).where(Organization.slug == slug)) is None:
            s.add(Organization(slug=slug, name=name))


def ensure_demo_users(slug: str) -> int:
    """Idempotent. Returns how many accounts were created."""
    pw = get_settings().demo_password
    created = 0
    with session_scope() as s:
        org = s.scalar(select(Organization).where(Organization.slug == slug))
        for email, name, role in DEMO_ACCOUNTS:
            if s.scalar(select(User).where(func.lower(User.email) == email)):
                continue
            u = User(email=email, full_name=name, password_hash=hash_password(pw), is_active=True)
            s.add(u)
            s.flush()
            s.add(OrganizationMembership(organization_id=org.id, user_id=u.id, role=role))
            created += 1
    return created


def seed(truncate: bool = True) -> None:
    settings = get_settings()
    tenant = settings.tenant_id
    assert_schema_current()
    ensure_organization(tenant, tenant.title() + " Corp" if tenant == "acme" else tenant.title())
    if truncate:
        with engine.begin() as conn:  # TRUNCATE bypasses the row-level audit trigger by design
            conn.execute(text(f"TRUNCATE {', '.join(TABLES)} RESTART IDENTITY CASCADE"))
    events = build_baseline_events()
    for sc in canonical_scenarios():
        events.extend(sc.events)
    with session_scope() as s:
        s.add_all([Employee(tenant_id=tenant, **u) for u in build_users()])
        s.add_all([Endpoint(tenant_id=tenant, **e) for e in build_endpoints()])
        s.add_all([ThreatIndicator(**ti) for ti in THREAT_INTEL])
        s.add_all(
            [SecurityEvent(tenant_id=tenant, **{**e, "timestamp": parse_ts(e["timestamp"])}) for e in events]
        )
    print(f"seeded {len(events)} events, {len(build_users())} employees")
    if settings.demo_mode:
        print(f"demo sign-in accounts created: {ensure_demo_users(tenant)} (DEMO_MODE=true)")
    print(f"ingested {ingest_directory()} policy chunks")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    p = argparse.ArgumentParser()
    p.add_argument("--keep", action="store_true", help="do not truncate existing data")
    seed(truncate=not p.parse_args().keep)
