"""User administration from the command line (there is deliberately no sign-up endpoint).

    python -m scripts.users create-admin              # first administrator (interactive)
    python -m scripts.users list                      # who can sign in, and their roles

In Docker:  docker compose run --rm migrate python -m scripts.users create-admin

create-admin rules (Milestone 1 blueprint, section 10):
  * prompts for the password without echoing it (or reads SENTINEL_ADMIN_PASSWORD for automation)
  * Argon2id hash, email normalised to lower case
  * organization + user + admin membership + audit record in ONE transaction
  * refuses if the organization already has an active admin: later admins are added by an
    authenticated admin (Milestone 2), never by an unrestricted bootstrap
"""

import argparse
import getpass
import os
import sys

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import func, select

from backend.auth.password import WeakPassword, hash_password
from core.audit import write_audit
from core.config import get_settings
from core.database import session_scope
from core.models import Organization, OrganizationMembership, User


def _read_password() -> str:
    env = os.environ.get("SENTINEL_ADMIN_PASSWORD")
    if env:
        return env
    first = getpass.getpass("Password (12+ chars, upper, lower, digit): ")
    if getpass.getpass("Repeat password: ") != first:
        sys.exit("Passwords do not match.")
    return first


def create_admin(email: str, full_name: str | None, org_slug: str, org_name: str, password: str) -> str:
    """Returns the new user's id. Raises SystemExit with a clear message on any refusal."""
    try:
        email = validate_email(email, check_deliverability=False).normalized.lower()
    except EmailNotValidError as exc:
        sys.exit(f"Invalid email: {exc}")
    try:
        password_hash = hash_password(password)
    except WeakPassword as exc:
        sys.exit(f"Weak password: {exc}")

    with session_scope() as db:  # one transaction: all of it, or none of it
        org = db.scalar(select(Organization).where(Organization.slug == org_slug))
        if org is None:
            org = Organization(slug=org_slug, name=org_name)
            db.add(org)
            db.flush()
        existing_admin = db.scalar(
            select(func.count())
            .select_from(OrganizationMembership)
            .join(User, User.id == OrganizationMembership.user_id)
            .where(
                OrganizationMembership.organization_id == org.id,
                OrganizationMembership.role == "admin",
                User.is_active.is_(True),
            )
        )
        if existing_admin:
            sys.exit(
                f"'{org_slug}' already has an active admin. Add more admins from the console (Milestone 2)."
            )
        if db.scalar(select(User).where(func.lower(User.email) == email)):
            sys.exit(f"A user with email {email} already exists.")
        user = User(email=email, full_name=full_name, password_hash=password_hash, is_active=True)
        db.add(user)
        db.flush()
        db.add(OrganizationMembership(organization_id=org.id, user_id=user.id, role="admin"))
        write_audit(actor="cli:create-admin", actor_role=None, action="user.bootstrap_admin",
                    target=user.id, details={"organization": org_slug}, tenant_id=org_slug,
                    actor_user_id=user.id, session=db)  # fmt: skip
        return user.id


def list_users() -> None:
    with session_scope() as db:
        rows = db.execute(
            select(User.email, User.is_active, Organization.slug, OrganizationMembership.role)
            .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
            .join(Organization, Organization.id == OrganizationMembership.organization_id)
            .order_by(Organization.slug, User.email)
        ).all()
    if not rows:
        print("No users yet. Run: python -m scripts.users create-admin")
    for email, active, org, role in rows:
        print(f"{org:<12} {role:<8} {'active' if active else 'INACTIVE':<9} {email}")


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m scripts.users")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-admin", help="create the first administrator")
    c.add_argument("--email")
    c.add_argument("--name", default=None)
    c.add_argument("--org-slug", default=get_settings().tenant_id)
    c.add_argument("--org-name", default=None)
    sub.add_parser("list", help="list users and roles")
    a = p.parse_args()

    if a.cmd == "list":
        return list_users()
    email = a.email or input("Admin email: ").strip()
    user_id = create_admin(email, a.name, a.org_slug, a.org_name or a.org_slug.title(), _read_password())
    print(f"Created admin {email} (id {user_id}) in organization '{a.org_slug}'. You can now sign in.")


if __name__ == "__main__":
    main()
