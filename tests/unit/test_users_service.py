"""Pure helpers of the user service: no database."""

import pytest

from backend.users.service import (
    InvalidUser,
    UserConflict,
    _check_role,
    _normalise_email,
    ensure_not_last_admin,
    escape_like,
    member_status,
    setup_url,
)
from core.config import get_settings


@pytest.mark.parametrize(
    "user_active,membership_active,has_password,expected",
    [
        (True, True, True, "active"),
        (True, True, False, "invited"),
        (True, False, True, "deactivated"),
        (True, False, False, "deactivated"),
        (False, True, True, "deactivated"),
    ],
)
def test_member_status(user_active, membership_active, has_password, expected):
    assert member_status(user_active, membership_active, has_password) == expected


def test_search_wildcards_are_escaped():
    assert escape_like("50%_a\\b") == "50\\%\\_a\\\\b"


def test_setup_url_uses_console_url_then_first_origin(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "frontend_origin", "https://a.example, https://b.example")
    monkeypatch.setattr(s, "console_url", "")  # CONSOLE_URL= in .env
    assert setup_url("tok") == "https://a.example/#/setup?token=tok"
    monkeypatch.setattr(s, "console_url", "https://console.example/")
    assert setup_url("tok") == "https://console.example/#/setup?token=tok"


def test_email_is_normalised_and_checked():
    assert _normalise_email("  Priya@Acme.IO ") == "priya@acme.io"
    with pytest.raises(InvalidUser):
        _normalise_email("not-an-email")


def test_unknown_role_is_refused():
    _check_role("analyst")
    with pytest.raises(InvalidUser):
        _check_role("superadmin")


def test_last_admin_guard():
    ensure_not_last_admin({"a", "b"}, "a")
    ensure_not_last_admin({"a"}, "someone-else")
    with pytest.raises(UserConflict):
        ensure_not_last_admin({"a"}, "a")
