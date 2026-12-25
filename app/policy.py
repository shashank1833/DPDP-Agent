"""Centralised organisation and role authorization policy. Deny by default."""

from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .db import Membership, Organisation, Scan, User

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": frozenset({
        "scan:list",
        "scan:read",
        "scan:create",
        "scan:review",
        "scan:delete",
        "member:read",
        "member:manage",
        "audit:read",
        "repo:read",
        "repo:manage",
    }),
    "reviewer": frozenset({
        "scan:list",
        "scan:read",
        "scan:review",
        "member:read",
        "repo:read",
    }),
}


def has_permission(role: str | None, permission: str) -> bool:
    """Deny by default for missing or unknown roles."""
    if not role:
        return False
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def get_personal_org(db: DbSession, user: User) -> Organisation | None:
    return db.scalar(
        select(Organisation).where(Organisation.personal_owner_user_id == user.id)
    )


def get_membership(db: DbSession, user: User, org_id: int) -> Membership | None:
    return db.scalar(
        select(Membership).where(
            Membership.org_id == org_id,
            Membership.user_id == user.id,
        )
    )


def require_org_permission(
    db: DbSession,
    user: User,
    org_id: int,
    permission: str,
) -> tuple[Organisation, Membership]:
    """Return 404 to non-members and 403 to members lacking the requested permission."""
    org = db.get(Organisation, org_id)
    if org is None:
        raise HTTPException(404, "Organisation not found.")
    membership = get_membership(db, user, org_id)
    if membership is None:
        raise HTTPException(404, "Organisation not found.")
    if not has_permission(membership.role, permission):
        raise HTTPException(403, "You do not have permission to perform this action.")
    return org, membership


def resolve_target_org(
    db: DbSession,
    user: User,
    org_id: int | None,
    permission: str,
) -> tuple[Organisation, Membership]:
    """Resolve an explicit org_id, defaulting explicitly to the user's personal organisation."""
    if org_id is not None:
        return require_org_permission(db, user, org_id, permission)
    personal = get_personal_org(db, user)
    if personal is None:
        raise HTTPException(404, "Personal organisation not found.")
    return require_org_permission(db, user, personal.id, permission)


def scoped_scans_query(
    db: DbSession,
    user: User,
    permission: str,
    org_id: int | None = None,
):
    org, _ = resolve_target_org(db, user, org_id, permission)
    return (
        select(Scan)
        .where(Scan.org_id == org.id)
        .order_by(Scan.created_at.desc())
    )


def get_authorized_scan(
    db: DbSession,
    user: User,
    scan_id: int,
    permission: str,
) -> tuple[Scan, Membership]:
    """Return 404 to non-members and missing scans; 403 to members lacking permission."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    membership = get_membership(db, user, scan.org_id)
    if membership is None:
        raise HTTPException(404, "Scan not found.")
    if not has_permission(membership.role, permission):
        raise HTTPException(403, "You do not have permission to perform this action.")
    return scan, membership
