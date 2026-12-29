"""Server-side role checks and organization isolation on the existing SOC endpoints."""

import pytest

from core.database import session_scope
from core.models import Investigation
from tests.db import login, make_user, unsafe_headers

ALERT = {"alert_id": "T-1", "alert_type": "impossible_travel", "user_id": "U1042",
         "timestamp": "2026-12-01T10:00:00Z"}  # fmt: skip


def _investigation(tenant: str, severity: str = "high", status: str = "awaiting_approval") -> str:
    with session_scope() as s:
        inv = Investigation(tenant_id=tenant, alert_id=f"{tenant}-{severity}-{status}", alert=ALERT,
                            status=status, severity=severity, submitted_by="test")  # fmt: skip
        s.add(inv)
        s.flush()
        return inv.id


@pytest.mark.parametrize(
    "role,method,path,expected",
    [
        ("viewer", "GET", "/api/investigations", 200),
        ("viewer", "GET", "/api/stats", 200),
        ("viewer", "GET", "/api/audit", 403),
        ("viewer", "POST", "/api/alerts", 403),
        ("analyst", "POST", "/api/alerts", 202),
        ("analyst", "GET", "/api/audit", 403),
        ("admin", "GET", "/api/audit", 200),
        ("admin", "POST", "/api/alerts", 202),
    ],
)
def test_role_matrix(client, unique_email, role, method, path, expected):
    email = unique_email(role)
    make_user(email, role)
    csrf = login(client, email)
    kw = {"json": ALERT, "headers": unsafe_headers(csrf)} if method == "POST" else {}
    assert client.request(method, path, **kw).status_code == expected


def test_unauthenticated_is_401_everywhere(client):
    for path in ("/api/investigations", "/api/incidents", "/api/stats", "/api/audit", "/api/approvals"):
        assert client.get(path).status_code == 401, path


def test_analyst_cannot_decide_high_severity(client, unique_email):
    inv = _investigation("acme", "high")
    email = unique_email("an")
    make_user(email, "analyst")
    csrf = login(client, email)
    r = client.post(
        f"/api/investigations/{inv}/decision", json={"decision": "approve"}, headers=unsafe_headers(csrf)
    )
    assert r.status_code == 403


def test_analyst_can_decide_medium(client, unique_email):
    inv = _investigation("acme", "medium")
    email = unique_email("an")
    make_user(email, "analyst")
    csrf = login(client, email)
    r = client.post(
        f"/api/investigations/{inv}/decision", json={"decision": "reject"}, headers=unsafe_headers(csrf)
    )
    assert r.status_code == 200


def test_admin_can_decide_critical(client, unique_email):
    inv = _investigation("acme", "critical")
    email = unique_email("ad")
    make_user(email, "admin")
    csrf = login(client, email)
    r = client.post(
        f"/api/investigations/{inv}/decision", json={"decision": "approve"}, headers=unsafe_headers(csrf)
    )
    assert r.status_code == 200


def test_other_organization_is_invisible(client, unique_email):
    """globex admin must not see, read or decide acme's investigation: 404, not 403."""
    acme_inv = _investigation("acme", "low")
    email = unique_email("globex")
    make_user(email, "admin", org="globex")
    own = _investigation("globex", "low", status="completed")
    csrf = login(client, email)
    ids = [r["investigation_id"] for r in client.get("/api/investigations").json()]
    assert own in ids and acme_inv not in ids
    assert client.get(f"/api/investigations/{acme_inv}").status_code == 404
    r = client.post(f"/api/investigations/{acme_inv}/decision", json={"decision": "approve"},
                    headers=unsafe_headers(csrf))  # fmt: skip
    assert r.status_code == 404
    targets = {a.get("target") for a in client.get("/api/audit").json()}
    assert acme_inv not in targets  # acme's audit trail is not visible either


def test_client_cannot_choose_another_organization(client, unique_email):
    email = unique_email("hop")
    make_user(email, "admin")  # acme only
    login(client, email)
    assert client.get("/api/investigations", headers={"X-Organization": "globex"}).status_code == 403
    assert client.get("/api/investigations?tenant_id=globex").status_code == 200  # ignored, still acme


def test_new_alert_is_stored_under_the_callers_organization(client, unique_email):
    email = unique_email("gx")
    make_user(email, "analyst", org="globex")
    csrf = login(client, email)
    inv_id = client.post(
        "/api/alerts", json=ALERT | {"tenant_id": "acme"}, headers=unsafe_headers(csrf)
    ).json()["investigation_id"]
    with session_scope() as s:
        assert s.get(Investigation, inv_id).tenant_id == "globex"
