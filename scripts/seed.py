"""Reset and load the demo dataset: users, analysts, endpoints, threat intel, ~2k baseline
events, the 8 canonical scenarios, and the policy knowledge base.

Run:  python -m scripts.seed            (add --keep to skip truncation)
"""

import argparse
import logging

from sqlalchemy import text

from core.analytics import parse_ts
from core.config import get_settings
from core.database import engine, init_db, session_scope
from core.models import Endpoint, SecurityEvent, ThreatIndicator, User
from core.security import hash_api_key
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
    "users",
]


def analysts() -> list[User]:
    s, t = get_settings(), get_settings().tenant_id
    return [
        User(
            id="A001",
            tenant_id=t,
            name="Priya (L1 Analyst)",
            email="a001@acme.example",
            department="SOC",
            role="soc_l1",
            api_key_hash=hash_api_key(s.demo_key_l1),
        ),
        User(
            id="A002",
            tenant_id=t,
            name="Rahul (L2 Analyst)",
            email="a002@acme.example",
            department="SOC",
            role="soc_l2",
            api_key_hash=hash_api_key(s.demo_key_l2),
        ),
        User(
            id="A003",
            tenant_id=t,
            name="Anita (SOC Manager)",
            email="a003@acme.example",
            department="SOC",
            role="soc_manager",
            api_key_hash=hash_api_key(s.demo_key_manager),
        ),
    ]


def seed(truncate: bool = True) -> None:
    tenant = get_settings().tenant_id
    init_db()
    if truncate:
        with engine.begin() as conn:  # TRUNCATE bypasses the row-level audit trigger by design
            conn.execute(text(f"TRUNCATE {', '.join(TABLES)} RESTART IDENTITY CASCADE"))
    events = build_baseline_events()
    for sc in canonical_scenarios():
        events.extend(sc.events)
    with session_scope() as s:
        s.add_all([User(tenant_id=tenant, **u) for u in build_users()] + analysts())
        s.add_all([Endpoint(tenant_id=tenant, **e) for e in build_endpoints()])
        s.add_all([ThreatIndicator(**ti) for ti in THREAT_INTEL])
        s.add_all(
            [SecurityEvent(tenant_id=tenant, **{**e, "timestamp": parse_ts(e["timestamp"])}) for e in events]
        )
    print(f"seeded {len(events)} events, {len(build_users())} employees, 3 analysts")
    print(f"ingested {ingest_directory()} policy chunks")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    p = argparse.ArgumentParser()
    p.add_argument("--keep", action="store_true", help="do not truncate existing data")
    seed(truncate=not p.parse_args().keep)
