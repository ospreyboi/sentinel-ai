"""Analyst authentication (API key -> user) and role dependencies.

Demo-grade: hashed static API keys in the users table. Production upgrade: OIDC (Keycloak /
Auth0) with the role carried as a token claim; the dependencies below stay the same.
"""

from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select

from core.config import get_settings
from core.database import session_scope
from core.models import User
from core.security import ANALYST_ROLES, can, hash_api_key


@dataclass(frozen=True)
class Analyst:
    id: str
    name: str
    role: str


def current_analyst(x_api_key: str = Header(default="", alias="X-API-Key")) -> Analyst:
    if not x_api_key:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing X-API-Key")
    with session_scope() as s:
        u = s.scalar(
            select(User).where(
                User.api_key_hash == hash_api_key(x_api_key), User.tenant_id == get_settings().tenant_id
            )
        )
        if u is None or u.role not in ANALYST_ROLES:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid API key")
        return Analyst(id=u.id, name=u.name, role=u.role)


def require(permission: str):
    def dep(analyst: Analyst = Depends(current_analyst)) -> Analyst:
        if not can(analyst.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"role '{analyst.role}' lacks '{permission}'")
        return analyst

    return dep
