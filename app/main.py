"""Authenticated local API for source scans and human review records."""

from __future__ import annotations

import hashlib
import hmac
import io
import ipaddress
import asyncio
import os
import stat
import json
import uuid
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import case, delete, func, select, update
from sqlalchemy.dialects.mysql import insert as mysql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session as DbSession

from .db import (
    AuditLog,
    AuthThrottle,
    GitHubInstallation,
    GitHubOAuthState,
    Membership,
    Organisation,
    Outbox,
    Repository,
    Scan,
    Session,
    User,
    WebhookDelivery,
    make_engine,
    make_session_factory,
    verify_schema_at_head,
)
from .github_client import (
    GitHubAccessError,
    GitHubConfigError,
    GitHubUnavailableError,
    create_installation_token,
    exchange_oauth_code,
    get_authenticated_user,
    get_user_org_membership,
    list_user_installation_repositories,
    list_user_installations,
    load_github_config,
    resolve_branch_commit_sha,
    verify_webhook_signature,
)
from .policy import (
    get_authorized_scan,
    get_personal_org,
    require_org_permission,
    resolve_target_org,
    scoped_scans_query,
)
from .scanner import scan_directory
from .security import hash_password, new_session_token, token_digest, verify_password

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_EXTRACTED_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_FILES = 3000
SESSION_HOURS = 12
SESSION_COOKIE_NAME = "dpdp_session"
CSRF_COOKIE_NAME = "dpdp_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
SKIPPED_FINDINGS_RULE = "scanner_skipped_findings"
NOTICE_RULES = frozenset({"scanner_skipped_findings", "scanner_skipped_symlinks"})
AUTH_AUDIT_ACTIONS = ("auth.login.succeeded", "auth.login.failed", "auth.logout")
MAX_WEBHOOK_BYTES = 1 * 1024 * 1024
OAUTH_STATE_TTL = timedelta(minutes=10)
DUMMY_PASSWORD_HASH = hash_password("constant-time-login-check-placeholder")
AUTH_WINDOW = timedelta(minutes=15)
AUTH_ATTEMPT_LIMIT = 5
AUTH_BLOCK = timedelta(minutes=15)


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=128)


class ReviewUpdate(BaseModel):
    finding_id: str = Field(min_length=1, max_length=1200)
    status: Literal["needs_review", "confirmed", "not_applicable"]
    note: str = Field(default="", max_length=1000)


class OrganisationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)


class MemberAdd(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    role: Literal["owner", "reviewer"]


class GitHubInstallationConnect(BaseModel):
    installation_id: int = Field(gt=0)
    code: str = Field(min_length=1, max_length=500)
    state: str = Field(min_length=16, max_length=256)


class GitHubRepoConnect(BaseModel):
    installation_id: int = Field(gt=0)
    github_repo_id: int = Field(gt=0)
    code: str = Field(min_length=1, max_length=500)
    state: str = Field(min_length=16, max_length=256)


class GitHubOAuthExchange(BaseModel):
    code: str = Field(min_length=1, max_length=500)
    state: str = Field(min_length=16, max_length=256)


class GitHubAvailableReposRequest(BaseModel):
    installation_id: int = Field(gt=0)
    code: str = Field(min_length=1, max_length=500)
    state: str = Field(min_length=16, max_length=256)


class RepoScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    branch: str | None = Field(default=None, min_length=1, max_length=200)


def get_db() -> DbSession:
    raise RuntimeError("get_db must be provided by the app dependency override")


def _cookie_secure() -> bool:
    return os.getenv("DPDP_COOKIE_SECURE", "true").strip().lower() not in {"0", "false", "no"}


def _set_auth_cookies(response: Response, session_token: str, csrf_token: str) -> None:
    secure = _cookie_secure()
    max_age = SESSION_HOURS * 3600
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
        max_age=max_age,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
        max_age=max_age,
    )


def _clear_auth_cookies(response: Response) -> None:
    secure = _cookie_secure()
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/", samesite="lax", secure=secure, httponly=True)
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/", samesite="lax", secure=secure, httponly=False)


def current_session(request: Request, db: DbSession = Depends(get_db)) -> Session:
    token = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
    if not token or len(token) > 128:
        raise HTTPException(401, "Sign in to continue.")
    session = db.get(Session, token_digest(token))
    now = datetime.now(timezone.utc)
    if not session or _as_utc(session.expires_at) <= now:
        if session:
            db.delete(session)
            db.commit()
        raise HTTPException(401, "Session is invalid or expired.")
    return session


def current_user(session: Session = Depends(current_session), db: DbSession = Depends(get_db)) -> User:
    user = db.get(User, session.user_id)
    if not user:
        raise HTTPException(401, "Session is invalid or expired.")
    return user


def require_csrf(
    request: Request,
    x_csrf_token: Annotated[str | None, Header(alias=CSRF_HEADER_NAME)] = None,
    session: Session = Depends(current_session),
) -> Session:
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME, "").strip()
    header_token = (x_csrf_token or "").strip()
    if (
        not cookie_token
        or not header_token
        or not session.csrf_token_hash
        or len(header_token) > 128
        or not hmac.compare_digest(cookie_token, header_token)
        or not hmac.compare_digest(token_digest(header_token), session.csrf_token_hash)
    ):
        raise HTTPException(403, "CSRF token is missing or invalid.")
    return session


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _record_audit(
    db: DbSession,
    *,
    action: str,
    org_id: int | None = None,
    actor_user_id: int | None = None,
    target_type: str | None = None,
    target_id: int | None = None,
    details: dict[str, object] | None = None,
) -> None:
    """Append an audit entry in the caller's transaction. Never pass secrets, filenames, or text."""
    db.add(
        AuditLog(
            org_id=org_id,
            actor_user_id=actor_user_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=dict(details) if details else {},
        )
    )


def _user_data(db: DbSession, user: User) -> dict[str, object]:
    personal_org = get_personal_org(db, user)
    return {
        "id": user.id,
        "email": user.email,
        "created_at": user.created_at,
        "personal_org_id": personal_org.id if personal_org else None,
    }


def _throttle_keys(action: str, email: str, client_ip: str) -> list[str]:
    # Persist only digests, not account identifiers or addresses.
    import hashlib

    values = (f"{action}:account:{email}", f"{action}:ip:{client_ip}")
    return [hashlib.sha256(value.encode("utf-8")).hexdigest() for value in values]


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    configured = [value.strip() for value in os.getenv("DPDP_TRUSTED_PROXY_IPS", "").split(",") if value.strip()]
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    trusted_networks = []
    for value in configured:
        try:
            trusted_networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    if not any(peer_ip in network for network in trusted_networks):
        return peer

    # Only trust this header from an explicitly configured immediate proxy.
    # Walk right-to-left, skipping trusted proxies in a forwarded chain.
    forwarded = request.headers.get("x-forwarded-for", "")
    for value in reversed([part.strip() for part in forwarded.split(",") if part.strip()]):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return peer
        if not any(address in network for network in trusted_networks):
            return str(address)
    return peer


def _reserve_auth_attempt(db: DbSession, keys: list[str]) -> int | None:
    for attempt in range(5):
        try:
            return _reserve_auth_attempt_once(db, keys)
        except OperationalError as exc:
            db.rollback()
            error_text = str(exc).lower()
            retryable = any(marker in error_text for marker in ("deadlock", "lock wait timeout", "database is locked"))
            if not retryable or attempt == 4:
                raise
            import time
            time.sleep(0.01 * (2 ** attempt))
    raise RuntimeError("Authentication reservation retry loop exhausted")


def _reserve_auth_attempt_once(db: DbSession, keys: list[str]) -> int | None:
    """Atomically reserve both account and IP capacity before expensive work.

    Returns remaining Retry-After seconds when denied, otherwise None.
    """
    now = datetime.now(timezone.utc)
    keys = sorted(set(keys))
    dialect = db.get_bind().dialect.name
    values = [
        {"scope_key": key, "attempts": 0, "window_started_at": now, "block_level": 0}
        for key in keys
    ]
    if dialect == "sqlite":
        db.execute(sqlite_insert(AuthThrottle).values(values).on_conflict_do_nothing(
            index_elements=[AuthThrottle.scope_key]
        ))
    elif dialect == "mysql":
        # INSERT IGNORE can take shared duplicate-key locks and deadlock when
        # parallel requests upgrade them to write locks. Use a no-op upsert in
        # deterministic key order so each transaction owns its reservations.
        for value in values:
            statement = mysql_insert(AuthThrottle).values(value)
            db.execute(statement.on_duplicate_key_update(scope_key=statement.inserted.scope_key))
    else:
        raise RuntimeError(f"Unsupported database for auth throttling: {dialect}")

    window_cutoff = now - AUTH_WINDOW
    quiet_cutoff = now - timedelta(hours=24)
    expired_block = AuthThrottle.blocked_until.is_not(None) & (AuthThrottle.blocked_until <= now)
    window_expired = AuthThrottle.window_started_at <= window_cutoff
    reset_counter = window_expired | expired_block
    next_level = case(
        (AuthThrottle.window_started_at <= quiet_cutoff, 0),
        (expired_block, case((AuthThrottle.block_level < 6, AuthThrottle.block_level + 1), else_=6)),
        else_=AuthThrottle.block_level,
    )
    try:
        for key in keys:
            result = db.execute(
                update(AuthThrottle)
                .where(
                    AuthThrottle.scope_key == key,
                    (AuthThrottle.blocked_until.is_(None) | expired_block),
                    (AuthThrottle.attempts < AUTH_ATTEMPT_LIMIT) | window_expired | expired_block,
                )
                # MySQL evaluates SET assignments left-to-right, so calculate
                # block level before changing the fields its CASE expression reads.
                .ordered_values(
                    (AuthThrottle.block_level, next_level),
                    (AuthThrottle.attempts, case((reset_counter, 1), else_=AuthThrottle.attempts + 1)),
                    (AuthThrottle.window_started_at,
                     case((reset_counter, now), else_=AuthThrottle.window_started_at)),
                    (AuthThrottle.blocked_until, None),
                )
            )
            if result.rowcount != 1:
                db.rollback()
                return _retry_after(db, keys, now)

        rows = db.scalars(select(AuthThrottle).where(AuthThrottle.scope_key.in_(keys))).all()
        for row in rows:
            if row.attempts >= AUTH_ATTEMPT_LIMIT:
                row.blocked_until = now + AUTH_BLOCK * (2 ** row.block_level)
        db.commit()
        return None
    except Exception:
        db.rollback()
        raise


def _purge_stale_auth_throttles(db: DbSession, now: datetime) -> None:
    db.execute(delete(AuthThrottle).where(
        AuthThrottle.window_started_at < now - timedelta(hours=24),
    ).execution_options(synchronize_session=False))
    db.commit()


def _retry_after(db: DbSession, keys: list[str], now: datetime) -> int:
    blocks = db.scalars(select(AuthThrottle.blocked_until).where(
        AuthThrottle.scope_key.in_(keys), AuthThrottle.blocked_until.is_not(None)
    )).all()
    remaining = [max(1, int((_as_utc(until) - now).total_seconds() + 0.999))
                 for until in blocks if _as_utc(until) > now]
    return max(remaining, default=1)


def _clear_auth_throttle(db: DbSession, keys: list[str]) -> None:
    db.execute(update(AuthThrottle).where(AuthThrottle.scope_key.in_(keys)).values(
        attempts=0, block_level=0, blocked_until=None, window_started_at=datetime.now(timezone.utc),
    ))
    db.commit()


def _return_ip_reservation(db: DbSession, ip_key: str) -> None:
    db.execute(update(AuthThrottle).where(
        AuthThrottle.scope_key == ip_key, AuthThrottle.attempts > 0,
    ).values(
        attempts=AuthThrottle.attempts - 1,
        blocked_until=case((AuthThrottle.attempts <= AUTH_ATTEMPT_LIMIT, None),
                           else_=AuthThrottle.blocked_until),
    ))
    db.commit()


def _split_findings_and_notices(raw_findings: list[dict]) -> tuple[list[dict], list[dict]]:
    findings: list[dict] = []
    notices: list[dict] = []
    for item in raw_findings:
        if isinstance(item, dict) and item.get("rule") in NOTICE_RULES:
            notices.append(item)
        else:
            findings.append(item)
    return findings, notices


def _scan_data(scan: Scan) -> dict[str, object]:
    findings, notices = _split_findings_and_notices(scan.findings or [])
    scanner_waiting = bool(scan.status == "queued" and scan.error)
    return {
        "id": scan.id,
        "org_id": scan.org_id,
        "repository_id": scan.repository_id,
        "commit_sha": scan.commit_sha,
        "filename": scan.filename,
        "created_at": scan.created_at,
        "status": scan.status,
        "scanner_waiting": scanner_waiting,
        "status_message": scan.error if scanner_waiting else None,
        "error": None if scanner_waiting else scan.error,
        "finding_count": len(findings),
        "notice_count": len(notices),
        "findings": findings,
        "notices": notices,
        "notice": "Heuristic scan only. Review each result with a developer and qualified privacy counsel.",
    }


def create_app(database_url: str | None = None, scan_spool_dir: str | Path | None = None) -> FastAPI:
    selected_url = database_url or os.getenv("DPDP_DATABASE_URL", "sqlite:///./data/dpdp_agent.db")
    if selected_url.startswith("sqlite:///./"):
        Path(selected_url.removeprefix("sqlite:///./")).parent.mkdir(parents=True, exist_ok=True)
    engine = make_engine(selected_url)
    factory = make_session_factory(engine)
    spool_dir = Path(scan_spool_dir or os.getenv("DPDP_SCAN_SPOOL", "./data/scan_jobs")).resolve()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        # Refuse to start on an unmigrated or outdated schema; operators run `alembic upgrade head`.
        verify_schema_at_head(engine)
        spool_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(spool_dir, 0o700)
        application.state.scan_spool_dir = spool_dir

        def purge_stale_rows() -> None:
            with factory() as db:
                try:
                    _purge_stale_auth_throttles(db, datetime.now(timezone.utc))
                except OperationalError:
                    db.rollback()

        purge_stale_rows()

        async def periodic_auth_cleanup() -> None:
            while True:
                await asyncio.sleep(3600)
                try:
                    purge_stale_rows()
                except OperationalError:
                    # A concurrent API instance may be writing; retry next hour.
                    pass

        cleanup_task = asyncio.create_task(periodic_auth_cleanup())
        yield
        cleanup_task.cancel()
        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass
        engine.dispose()

    application = FastAPI(title="DPDP Agent Local Pilot", version="0.2.0", lifespan=lifespan)
    application.state.session_factory = factory

    def database_session():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    application.dependency_overrides[get_db] = database_session

    @application.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "local-source-scan"}

    @application.post("/api/auth/register")
    def register(credentials: Credentials, request: Request, response: Response,
                 db: DbSession = Depends(get_db)) -> dict[str, object]:
        email = credentials.email.strip().lower()
        keys = _throttle_keys("register", email, _client_ip(request))
        retry_after = _reserve_auth_attempt(db, keys)
        if retry_after is not None:
            raise HTTPException(429, "Unable to process this request right now. Try again later.",
                                headers={"Retry-After": str(retry_after)})
        if "@" not in email or email.startswith("@") or email.endswith("@") or " " in email:
            raise HTTPException(422, "Enter a valid email address.")
        if db.scalar(select(User).where(User.email == email)):
            raise HTTPException(409, "An account already exists for that email.")
        user = User(email=email, password_hash=hash_password(credentials.password))
        db.add(user)
        try:
            db.flush()
            personal_org = Organisation(
                name=f"Personal workspace ({email})"[:200],
                personal_owner_user_id=user.id,
            )
            db.add(personal_org)
            db.flush()
            db.add(Membership(org_id=personal_org.id, user_id=user.id, role="owner"))
            _record_audit(
                db,
                action="org.created",
                org_id=personal_org.id,
                actor_user_id=user.id,
                target_type="organisation",
                target_id=personal_org.id,
            )
            token = new_session_token()
            csrf_token = new_session_token()
            db.add(Session(
                token_hash=token_digest(token),
                user_id=user.id,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS),
                csrf_token_hash=token_digest(csrf_token),
            ))
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "An account already exists for that email.")
        db.refresh(user)
        _set_auth_cookies(response, token, csrf_token)
        return {"user": _user_data(db, user)}

    @application.post("/api/auth/login")
    def login(credentials: Credentials, request: Request, response: Response,
              db: DbSession = Depends(get_db)) -> dict[str, object]:
        email = credentials.email.strip().lower()
        keys = _throttle_keys("login", email, _client_ip(request))
        retry_after = _reserve_auth_attempt(db, keys)
        if retry_after is not None:
            raise HTTPException(429, "Email or password is incorrect.",
                                headers={"Retry-After": str(retry_after)})
        user = db.scalar(select(User).where(User.email == email))
        password_ok = verify_password(credentials.password, user.password_hash if user else DUMMY_PASSWORD_HASH)
        if not user or not password_ok:
            personal_org = get_personal_org(db, user) if user else None
            _record_audit(
                db,
                action="auth.login.failed",
                org_id=personal_org.id if personal_org else None,
                actor_user_id=user.id if user else None,
                details={"reason": "invalid_credentials"},
            )
            db.commit()
            raise HTTPException(401, "Email or password is incorrect.")
        # Return this successful request's IP reservation; reset only its account.
        _clear_auth_throttle(db, keys[:1])
        _return_ip_reservation(db, keys[1])
        token = new_session_token()
        csrf_token = new_session_token()
        personal_org = get_personal_org(db, user)
        db.add(Session(
            token_hash=token_digest(token),
            user_id=user.id,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS),
            csrf_token_hash=token_digest(csrf_token),
        ))
        _record_audit(
            db,
            action="auth.login.succeeded",
            org_id=personal_org.id if personal_org else None,
            actor_user_id=user.id,
        )
        db.commit()
        _set_auth_cookies(response, token, csrf_token)
        return {"user": _user_data(db, user)}

    @application.post("/api/auth/logout")
    def logout(response: Response, session: Session = Depends(require_csrf),
               db: DbSession = Depends(get_db)) -> dict[str, str]:
        user = db.get(User, session.user_id)
        personal_org = get_personal_org(db, user) if user else None
        _record_audit(
            db,
            action="auth.logout",
            org_id=personal_org.id if personal_org else None,
            actor_user_id=session.user_id,
        )
        db.delete(session)
        db.commit()
        _clear_auth_cookies(response)
        return {"status": "signed out"}

    @application.get("/api/auth/me")
    def me(user: User = Depends(current_user), db: DbSession = Depends(get_db)) -> dict[str, object]:
        return _user_data(db, user)

    @application.get("/api/organisations")
    def list_organisations(
        user: User = Depends(current_user),
        db: DbSession = Depends(get_db),
    ) -> list[dict[str, object]]:
        rows = db.execute(
            select(Organisation, Membership.role)
            .join(Membership, Membership.org_id == Organisation.id)
            .where(Membership.user_id == user.id)
            .order_by(Organisation.id)
        ).all()
        return [
            {
                "id": org.id,
                "name": org.name,
                "role": role,
                "is_personal": org.personal_owner_user_id == user.id,
                "created_at": org.created_at,
            }
            for org, role in rows
        ]

    @application.post("/api/organisations", status_code=201)
    def create_organisation(
        payload: OrganisationCreate,
        user: User = Depends(current_user),
        _csrf: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> dict[str, object]:
        name = payload.name.strip()
        if len(name) < 2:
            raise HTTPException(422, "Organisation name must be at least 2 characters.")
        org = Organisation(name=name, personal_owner_user_id=None)
        db.add(org)
        db.flush()
        db.add(Membership(org_id=org.id, user_id=user.id, role="owner"))
        _record_audit(
            db,
            action="org.created",
            org_id=org.id,
            actor_user_id=user.id,
            target_type="organisation",
            target_id=org.id,
        )
        db.commit()
        db.refresh(org)
        return {
            "id": org.id,
            "name": org.name,
            "role": "owner",
            "is_personal": False,
            "created_at": org.created_at,
        }

    @application.get("/api/organisations/{org_id}/members")
    def list_members(
        org_id: int,
        user: User = Depends(current_user),
        db: DbSession = Depends(get_db),
    ) -> list[dict[str, object]]:
        org, _ = require_org_permission(db, user, org_id, "member:read")
        rows = db.execute(
            select(Membership, User.email)
            .join(User, User.id == Membership.user_id)
            .where(Membership.org_id == org_id)
            .order_by(Membership.id)
        ).all()
        return [
            {
                "user_id": membership.user_id,
                "email": email,
                "role": membership.role,
                "is_personal_owner": org.personal_owner_user_id == membership.user_id,
                "created_at": membership.created_at,
            }
            for membership, email in rows
        ]

    @application.post("/api/organisations/{org_id}/members", status_code=201)
    def add_member(
        org_id: int,
        payload: MemberAdd,
        request: Request,
        user: User = Depends(current_user),
        _csrf: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> dict[str, object]:
        org, _ = require_org_permission(db, user, org_id, "member:manage")
        # Rate-limit adding members by org+actor and actor IP using the persistent throttle.
        keys = _throttle_keys("member_add", f"{org.id}:{user.id}", _client_ip(request))
        retry_after = _reserve_auth_attempt(db, keys)
        if retry_after is not None:
            raise HTTPException(
                429,
                "Too many member additions. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )
        email = payload.email.strip().lower()
        target_user = db.scalar(select(User).where(User.email == email))
        if target_user is None:
            raise HTTPException(404, "No account found for that email.")
        existing = db.scalar(
            select(Membership).where(
                Membership.org_id == org.id,
                Membership.user_id == target_user.id,
            )
        )
        if existing is not None:
            raise HTTPException(409, "User is already a member of this organisation.")
        membership = Membership(org_id=org.id, user_id=target_user.id, role=payload.role)
        db.add(membership)
        _record_audit(
            db,
            action="org.member.added",
            org_id=org.id,
            actor_user_id=user.id,
            target_type="user",
            target_id=target_user.id,
            details={"role": payload.role},
        )
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "User is already a member of this organisation.")
        db.refresh(membership)
        return {
            "user_id": target_user.id,
            "email": target_user.email,
            "role": membership.role,
            "created_at": membership.created_at,
        }

    @application.delete("/api/organisations/{org_id}/members/{member_user_id}", status_code=204)
    def remove_member(
        org_id: int,
        member_user_id: int,
        user: User = Depends(current_user),
        _csrf: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> Response:
        require_org_permission(db, user, org_id, "member:manage")
        # Serialize concurrent owner removals on the same organisation row before counting owners.
        dialect = db.get_bind().dialect.name
        if dialect == "sqlite":
            # Acquires a SQLite write lock before reading the owner count.
            db.execute(
                update(Organisation)
                .where(Organisation.id == org_id)
                .values(name=Organisation.name)
            )
        else:
            db.scalar(
                select(Organisation)
                .where(Organisation.id == org_id)
                .with_for_update()
            )
        # Re-verify caller is still an owner after acquiring the org lock.
        caller = db.scalar(
            select(Membership).where(Membership.org_id == org_id, Membership.user_id == user.id)
        )
        if caller is None:
            db.rollback()
            raise HTTPException(404, "Organisation not found.")
        if caller.role != "owner":
            db.rollback()
            raise HTTPException(403, "You do not have permission to perform this action.")

        org = db.get(Organisation, org_id)
        if org is not None and org.personal_owner_user_id == member_user_id:
            db.rollback()
            raise HTTPException(409, "Cannot remove the original owner of a personal organisation.")
        target = db.scalar(
            select(Membership).where(
                Membership.org_id == org_id,
                Membership.user_id == member_user_id,
            )
        )
        if target is None:
            db.rollback()
            raise HTTPException(404, "Member not found.")
        if target.role == "owner":
            owner_count = db.scalar(
                select(func.count(Membership.id)).where(
                    Membership.org_id == org_id,
                    Membership.role == "owner",
                )
            )
            if (owner_count or 0) <= 1:
                db.rollback()
                raise HTTPException(409, "Cannot remove the last owner of an organisation.")
        _record_audit(
            db,
            action="org.member.removed",
            org_id=org_id,
            actor_user_id=user.id,
            target_type="user",
            target_id=member_user_id,
            details={"role": target.role},
        )
        db.delete(target)
        db.commit()
        return Response(status_code=204)

    @application.get("/api/organisations/{org_id}/audit-log")
    def list_audit_log(
        org_id: int,
        limit: int = 50,
        cursor: int | None = None,
        user: User = Depends(current_user),
        db: DbSession = Depends(get_db),
    ) -> dict[str, object]:
        org, _ = require_org_permission(db, user, org_id, "audit:read")
        page_size = max(1, min(limit, 100))
        query = select(AuditLog).where(AuditLog.org_id == org.id)
        # Login and logout events in a personal org are visible only to its original owner.
        if org.personal_owner_user_id is not None and user.id != org.personal_owner_user_id:
            query = query.where(AuditLog.action.not_in(AUTH_AUDIT_ACTIONS))
        if cursor is not None:
            query = query.where(AuditLog.id < cursor)
        rows = db.scalars(query.order_by(AuditLog.id.desc()).limit(page_size + 1)).all()
        has_more = len(rows) > page_size
        items = rows[:page_size]
        return {
            "items": [
                {
                    "id": item.id,
                    "org_id": item.org_id,
                    "actor_user_id": item.actor_user_id,
                    "action": item.action,
                    "target_type": item.target_type,
                    "target_id": item.target_id,
                    "details": item.details,
                    "created_at": item.created_at,
                }
                for item in items
            ],
            "next_cursor": items[-1].id if has_more and items else None,
            "has_more": has_more,
        }

    @application.post("/api/scans")
    async def create_scan(file: UploadFile = File(...),
                          org_id: Annotated[int | None, Form()] = None,
                          user: User = Depends(current_user),
                          _csrf: Session = Depends(require_csrf),
                          db: DbSession = Depends(get_db)) -> Response:
        target_org, _ = resolve_target_org(db, user, org_id, "scan:create")
        filename = (file.filename or "").replace("\\", "/").split("/")[-1]
        if not filename or PurePosixPath(filename).suffix.lower() != ".zip":
            raise HTTPException(400, "Upload a ZIP archive of source code.")
        payload = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(payload) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "ZIP is larger than the 10 MB upload limit.")
        payload_stream = io.BytesIO(payload)
        if not zipfile.is_zipfile(payload_stream):
            raise HTTPException(400, "The uploaded file is not a valid ZIP archive.")
        try:
            with zipfile.ZipFile(payload_stream) as archive:
                members = archive.infolist()
                if len(members) > MAX_ARCHIVE_FILES:
                    raise HTTPException(413, f"ZIP contains more than {MAX_ARCHIVE_FILES} entries.")
                expanded = 0
                for item in members:
                    relative = PurePosixPath(item.filename.replace("\\", "/"))
                    mode = item.external_attr >> 16
                    if item.is_dir():
                        continue
                    if (relative.is_absolute() or ".." in relative.parts or not relative.parts or
                            any(part.endswith(":") for part in relative.parts) or stat.S_ISLNK(mode)):
                        raise HTTPException(400, "ZIP contains an unsafe file path or link.")
                    expanded += item.file_size
                    if expanded > MAX_EXTRACTED_BYTES:
                        raise HTTPException(413, "Expanded ZIP is larger than the 50 MB scan limit.")
        except zipfile.BadZipFile:
            raise HTTPException(400, "Could not read the ZIP archive.")
        # Store the private upload under a random name; the worker deletes it after processing.
        upload_id = uuid.uuid4().hex
        upload_path = spool_dir / f"{upload_id}.zip"
        upload_path.write_bytes(payload)
        os.chmod(upload_path, 0o644)
        try:
            record = Scan(
                user_id=user.id,
                org_id=target_org.id,
                filename=filename[:255],
                status="queued",
                findings=[],
            )
            db.add(record)
            db.flush()
            db.add(Outbox(
                event_type="scan.requested",
                scan_id=record.id,
                user_id=user.id,
                org_id=target_org.id,
                upload_id=upload_id,
                payload={
                    "scan_id": record.id,
                    "user_id": user.id,
                    "org_id": target_org.id,
                    "upload_id": upload_id,
                },
            ))
            _record_audit(
                db,
                action="scan.uploaded",
                org_id=target_org.id,
                actor_user_id=user.id,
                target_type="scan",
                target_id=record.id,
            )
            db.commit()
        except Exception:
            try:
                db.rollback()
            except Exception:
                # A failure raised after the database committed can leave this
                # Session in a committed state; verify from a fresh Session below.
                pass
            scan_id = getattr(record, "id", None)
            persisted = False
            if scan_id is not None:
                try:
                    with factory() as verify_db:
                        persisted = verify_db.get(Scan, scan_id) is not None
                except Exception:
                    # The commit outcome is uncertain. Preserve the upload for recovery.
                    persisted = True
            if not persisted:
                upload_path.unlink(missing_ok=True)
            raise
        # Refresh is deliberately outside the cleanup block: a refresh failure after a
        # successful commit must not remove the upload referenced by the outbox event.
        db.refresh(record)
        return JSONResponse(jsonable_encoder(_scan_data(record)), status_code=202)

    @application.get("/api/scans")
    def list_scans(
        org_id: int | None = None,
        user: User = Depends(current_user),
        db: DbSession = Depends(get_db),
    ) -> list[dict[str, object]]:
        records = db.scalars(scoped_scans_query(db, user, "scan:list", org_id=org_id)).all()
        items: list[dict[str, object]] = []
        for item in records:
            findings, notices = _split_findings_and_notices(item.findings or [])
            scanner_waiting = bool(item.status == "queued" and item.error)
            items.append({
                "id": item.id,
                "org_id": item.org_id,
                "filename": item.filename,
                "created_at": item.created_at,
                "status": item.status,
                "scanner_waiting": scanner_waiting,
                "status_message": item.error if scanner_waiting else None,
                "finding_count": len(findings),
                "notice_count": len(notices),
            })
        return items

    @application.get("/api/scans/{scan_id}")
    def get_scan(scan_id: int, user: User = Depends(current_user),
                 db: DbSession = Depends(get_db)) -> dict[str, object]:
        record, _ = get_authorized_scan(db, user, scan_id, "scan:read")
        return _scan_data(record)

    @application.delete("/api/scans/{scan_id}", status_code=204)
    def delete_scan(scan_id: int, user: User = Depends(current_user),
                    _csrf: Session = Depends(require_csrf),
                    db: DbSession = Depends(get_db)) -> Response:
        record, _ = get_authorized_scan(db, user, scan_id, "scan:delete")
        now = datetime.now(timezone.utc)
        events = db.scalars(
            select(Outbox).where(Outbox.scan_id == record.id, Outbox.org_id == record.org_id)
        ).all()
        upload_ids = {event.upload_id for event in events if event.upload_id}
        db.execute(
            update(Outbox)
            .where(Outbox.scan_id == record.id, Outbox.org_id == record.org_id)
            .values(status="cancelled", processed_at=now, finished_at=now, claim_token=None, lease_expires_at=None)
        )
        _record_audit(
            db,
            action="scan.deleted",
            org_id=record.org_id,
            actor_user_id=user.id,
            target_type="scan",
            target_id=record.id,
        )
        db.delete(record)
        db.commit()
        for upload_id in upload_ids:
            if len(upload_id) == 32 and all(ch in "0123456789abcdef" for ch in upload_id):
                try:
                    (spool_dir / f"{upload_id}.zip").unlink(missing_ok=True)
                except OSError:
                    # The worker's cancelled-event cleanup retries if a file is still open.
                    pass
        return Response(status_code=204)

    @application.patch("/api/scans/{scan_id}/findings")
    def review_finding(scan_id: int, update: ReviewUpdate,
                       user: User = Depends(current_user),
                       _csrf: Session = Depends(require_csrf),
                       db: DbSession = Depends(get_db)) -> dict[str, object]:
        record, _ = get_authorized_scan(db, user, scan_id, "scan:review")
        findings = [dict(finding) for finding in record.findings]
        finding = next(
            (item for item in findings
             if item["id"] == update.finding_id and item.get("rule") not in NOTICE_RULES),
            None,
        )
        if finding is None:
            raise HTTPException(404, "Finding not found.")
        finding["status"] = update.status
        finding["review_note"] = update.note.strip()
        record.findings = findings
        _record_audit(
            db,
            action="scan.finding.reviewed",
            org_id=record.org_id,
            actor_user_id=user.id,
            target_type="scan",
            target_id=record.id,
            details={"finding_rule": finding.get("rule"), "status": update.status},
        )
        db.commit()
        db.refresh(record)
        return _scan_data(record)

    @application.post("/api/scans/{scan_id}/report")
    def download_report(
        scan_id: int,
        user: User = Depends(current_user),
        _csrf: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> Response:
        record, _ = get_authorized_scan(db, user, scan_id, "scan:read")
        if record.status != "complete":
            raise HTTPException(409, "Report is only available for completed scans.")
        data = _scan_data(record)
        _record_audit(
            db,
            action="scan.report.downloaded",
            org_id=record.org_id,
            actor_user_id=user.id,
            target_type="scan",
            target_id=record.id,
        )
        db.commit()
        report = {
            "scan_id": data["id"],
            "filename": data["filename"],
            "status": data["status"],
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "finding_count": data["finding_count"],
            "notice_count": data["notice_count"],
            "findings": data["findings"],
            "notices": data["notices"],
            "disclaimer": (
                "DPDP Fixer gives practical help, not legal advice. "
                f"It does not certify compliance. {data['notice']}"
            ),
        }
        return JSONResponse(
            content=jsonable_encoder(report),
            headers={"Content-Disposition": f'attachment; filename="dpdp-scan-{record.id}-report.json"'},
        )

    def _consume_oauth_state(
        db: DbSession,
        *,
        raw_state: str,
        org_id: int,
        user_id: int,
        session_token_hash: str,
    ) -> None:
        now = datetime.now(timezone.utc)
        state_hash = token_digest(raw_state)
        result = db.execute(
            update(GitHubOAuthState)
            .where(
                GitHubOAuthState.state_hash == state_hash,
                GitHubOAuthState.org_id == org_id,
                GitHubOAuthState.user_id == user_id,
                GitHubOAuthState.session_token_hash == session_token_hash,
                GitHubOAuthState.used_at.is_(None),
                GitHubOAuthState.expires_at > now,
            )
            .values(used_at=now)
        )
        if result.rowcount != 1:
            db.rollback()
            raise HTTPException(400, "Invalid, expired, or already-used OAuth state.")
        db.commit()

    def _cancel_repo_scans(db: DbSession, repo_ids: list[int], reason: str) -> None:
        if not repo_ids:
            return
        now = datetime.now(timezone.utc)
        scan_ids = list(
            db.scalars(
                select(Scan.id).where(
                    Scan.repository_id.in_(repo_ids),
                    Scan.status.in_(("queued", "fetching", "scanning")),
                )
            ).all()
        )
        if not scan_ids:
            return
        db.execute(
            update(Scan)
            .where(Scan.id.in_(scan_ids))
            .values(status="failed", error=reason)
        )
        db.execute(
            update(Outbox)
            .where(Outbox.scan_id.in_(scan_ids), Outbox.status.in_(("pending", "processing")))
            .values(status="cancelled", processed_at=now, finished_at=now, claim_token=None, lease_expires_at=None)
        )

    def _is_installation_admin(
        user_token: str,
        installation: dict,
        cfg,
        *,
        gh_user: dict | None = None,
        skip_org_errors: bool = False,
    ) -> bool:
        account = installation.get("account") or {}
        account_type = account.get("type")
        account_id = account.get("id")
        account_login = str(account.get("login") or "")
        if account_type == "User":
            if gh_user is None:
                gh_user = get_authenticated_user(user_token, cfg)
            return isinstance(account_id, int) and gh_user.get("id") == account_id
        if account_type == "Organization":
            if not account_login:
                return False
            try:
                membership = get_user_org_membership(user_token, account_login, cfg)
            except GitHubAccessError:
                if skip_org_errors:
                    return False
                raise
            return membership.get("state") == "active" and membership.get("role") == "admin"
        return False

    @application.get("/api/github/config")
    def get_github_app_config(
        _user: User = Depends(current_user),
    ) -> dict[str, object]:
        cfg = load_github_config()
        from urllib.parse import quote

        install_url = f"https://github.com/apps/{quote(cfg.app_slug, safe='')}/installations/new" if cfg.app_slug else None
        return {
            "app_slug": cfg.app_slug or None,
            "install_url": install_url,
            "configured": bool(cfg.client_id and cfg.app_slug),
        }

    @application.post("/api/organisations/{org_id}/github/oauth/start")
    def start_github_oauth(
        org_id: int,
        user: User = Depends(current_user),
        session: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> dict[str, str]:
        require_org_permission(db, user, org_id, "repo:manage")
        cfg = load_github_config()
        raw_state = new_session_token()
        db.add(
            GitHubOAuthState(
                state_hash=token_digest(raw_state),
                org_id=org_id,
                user_id=user.id,
                session_token_hash=session.token_hash,
                expires_at=datetime.now(timezone.utc) + OAUTH_STATE_TTL,
            )
        )
        db.commit()
        params = urlencode({
            "client_id": cfg.client_id,
            "redirect_uri": cfg.oauth_redirect_uri,
            "state": raw_state,
        })
        return {"state": raw_state, "authorize_url": f"{cfg.oauth_authorize_url}?{params}"}

    @application.post("/api/organisations/{org_id}/github/available-installations")
    def list_available_installations(
        org_id: int,
        payload: GitHubOAuthExchange,
        user: User = Depends(current_user),
        session: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> list[dict[str, object]]:
        org, _ = require_org_permission(db, user, org_id, "repo:manage")
        _consume_oauth_state(
            db,
            raw_state=payload.state,
            org_id=org.id,
            user_id=user.id,
            session_token_hash=session.token_hash,
        )
        cfg = load_github_config()
        try:
            user_token = exchange_oauth_code(payload.code, cfg)
            installations = list_user_installations(user_token, cfg)
            gh_user = get_authenticated_user(user_token, cfg)
        except (GitHubConfigError, GitHubUnavailableError) as exc:
            raise HTTPException(503, str(exc))
        except GitHubAccessError as exc:
            raise HTTPException(403, str(exc))

        connected_ids = set(
            db.scalars(select(GitHubInstallation.installation_id)).all()
        )
        results: list[dict[str, object]] = []
        for item in installations:
            inst_id = item.get("id")
            if not isinstance(inst_id, int):
                continue
            try:
                is_admin = _is_installation_admin(
                    user_token,
                    item,
                    cfg,
                    gh_user=gh_user,
                    skip_org_errors=True,
                )
            except (GitHubConfigError, GitHubUnavailableError) as exc:
                raise HTTPException(503, str(exc))
            if not is_admin:
                continue
            account = item.get("account") or {}
            results.append({
                "id": inst_id,
                "account_login": str(account.get("login") or "unknown")[:200],
                "account_type": str(account.get("type") or "unknown"),
                "already_connected": inst_id in connected_ids,
            })
        return results

    @application.get("/api/organisations/{org_id}/github/installations")
    def list_github_installations(
        org_id: int,
        user: User = Depends(current_user),
        db: DbSession = Depends(get_db),
    ) -> list[dict[str, object]]:
        require_org_permission(db, user, org_id, "repo:read")
        rows = db.scalars(
            select(GitHubInstallation)
            .where(GitHubInstallation.org_id == org_id)
            .order_by(GitHubInstallation.id)
        ).all()
        return [
            {
                "id": row.id,
                "org_id": row.org_id,
                "installation_id": row.installation_id,
                "account_login": row.account_login,
                "status": row.status,
                "created_at": row.created_at,
            }
            for row in rows
        ]

    @application.post("/api/organisations/{org_id}/github/installations", status_code=201)
    def connect_github_installation(
        org_id: int,
        payload: GitHubInstallationConnect,
        user: User = Depends(current_user),
        session: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> dict[str, object]:
        org, _ = require_org_permission(db, user, org_id, "repo:manage")
        _consume_oauth_state(
            db,
            raw_state=payload.state,
            org_id=org.id,
            user_id=user.id,
            session_token_hash=session.token_hash,
        )
        cfg = load_github_config()
        try:
            user_token = exchange_oauth_code(payload.code, cfg)
            installations = list_user_installations(user_token, cfg)
        except GitHubConfigError as exc:
            raise HTTPException(503, str(exc))
        except GitHubUnavailableError as exc:
            raise HTTPException(503, str(exc))
        except GitHubAccessError as exc:
            raise HTTPException(403, str(exc))

        matched = next((item for item in installations if item.get("id") == payload.installation_id), None)
        if matched is None:
            raise HTTPException(403, "You do not have access to that GitHub App installation.")

        account = matched.get("account") or {}
        account_type = account.get("type")
        account_login = str(account.get("login") or "unknown")[:200]
        try:
            if account_type not in ("User", "Organization"):
                raise HTTPException(403, "Unsupported GitHub account type for this installation.")
            if not _is_installation_admin(user_token, matched, cfg):
                if account_type == "User":
                    raise HTTPException(403, "Only the owner of this personal GitHub account may connect it.")
                raise HTTPException(403, "Only an active GitHub organisation admin may connect this installation.")
        except (GitHubConfigError, GitHubUnavailableError) as exc:
            raise HTTPException(503, str(exc))
        except GitHubAccessError as exc:
            raise HTTPException(403, str(exc))

        existing = db.scalar(
            select(GitHubInstallation).where(GitHubInstallation.installation_id == payload.installation_id)
        )
        if existing is not None:
            raise HTTPException(409, "That GitHub App installation is already connected.")

        record = GitHubInstallation(
            org_id=org.id,
            installation_id=payload.installation_id,
            account_login=account_login,
            status="active",
            created_by_user_id=user.id,
        )
        db.add(record)
        db.flush()
        _record_audit(
            db,
            action="github.installation.connected",
            org_id=org.id,
            actor_user_id=user.id,
            target_type="github_installation",
            target_id=record.id,
        )
        db.commit()
        db.refresh(record)
        return {
            "id": record.id,
            "org_id": record.org_id,
            "installation_id": record.installation_id,
            "account_login": record.account_login,
            "status": record.status,
        }

    @application.delete("/api/organisations/{org_id}/github/installations/{installation_row_id}", status_code=204)
    def disconnect_github_installation(
        org_id: int,
        installation_row_id: int,
        user: User = Depends(current_user),
        _csrf: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> Response:
        org, _ = require_org_permission(db, user, org_id, "repo:manage")
        installation = db.scalar(
            select(GitHubInstallation).where(
                GitHubInstallation.id == installation_row_id,
                GitHubInstallation.org_id == org.id,
            )
        )
        if installation is None:
            raise HTTPException(404, "GitHub installation not found.")
        repo_ids = list(
            db.scalars(
                select(Repository.id).where(Repository.installation_row_id == installation.id)
            ).all()
        )
        _cancel_repo_scans(db, repo_ids, "GitHub App installation was disconnected.")
        if repo_ids:
            db.execute(delete(Repository).where(Repository.id.in_(repo_ids)))
        _record_audit(
            db,
            action="github.installation.disconnected",
            org_id=org.id,
            actor_user_id=user.id,
            target_type="github_installation",
            target_id=installation.id,
        )
        db.delete(installation)
        db.commit()
        return Response(status_code=204)

    @application.post("/api/organisations/{org_id}/github/available-repositories")
    def list_available_repositories(
        org_id: int,
        payload: GitHubAvailableReposRequest,
        user: User = Depends(current_user),
        session: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> list[dict[str, object]]:
        org, _ = require_org_permission(db, user, org_id, "repo:manage")
        installation = db.scalar(
            select(GitHubInstallation).where(
                GitHubInstallation.org_id == org.id,
                GitHubInstallation.installation_id == payload.installation_id,
                GitHubInstallation.status == "active",
            )
        )
        if installation is None:
            raise HTTPException(404, "GitHub installation not found for this organisation.")

        _consume_oauth_state(
            db,
            raw_state=payload.state,
            org_id=org.id,
            user_id=user.id,
            session_token_hash=session.token_hash,
        )
        cfg = load_github_config()
        try:
            user_token = exchange_oauth_code(payload.code, cfg)
            accessible = list_user_installation_repositories(user_token, payload.installation_id, cfg)
        except (GitHubConfigError, GitHubUnavailableError) as exc:
            raise HTTPException(503, str(exc))
        except GitHubAccessError as exc:
            raise HTTPException(403, str(exc))

        connected_ids = set(
            db.scalars(
                select(Repository.github_repo_id).where(Repository.org_id == org.id)
            ).all()
        )
        return [
            {
                "id": repo["id"],
                "full_name": str(repo.get("full_name") or "")[:300],
                "default_branch": str(repo.get("default_branch") or "main")[:200],
                "private": bool(repo.get("private", False)),
                "already_connected": repo["id"] in connected_ids,
            }
            for repo in accessible
            if isinstance(repo.get("id"), int)
        ]

    @application.get("/api/organisations/{org_id}/repositories")
    def list_repositories(
        org_id: int,
        user: User = Depends(current_user),
        db: DbSession = Depends(get_db),
    ) -> list[dict[str, object]]:
        require_org_permission(db, user, org_id, "repo:read")
        repos = db.scalars(
            select(Repository).where(Repository.org_id == org_id).order_by(Repository.id)
        ).all()
        return [
            {
                "id": repo.id,
                "org_id": repo.org_id,
                "github_repo_id": repo.github_repo_id,
                "full_name": repo.full_name,
                "default_branch": repo.default_branch,
                "created_at": repo.created_at,
            }
            for repo in repos
        ]

    @application.post("/api/organisations/{org_id}/repositories", status_code=201)
    def connect_repository(
        org_id: int,
        payload: GitHubRepoConnect,
        user: User = Depends(current_user),
        session: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> dict[str, object]:
        org, _ = require_org_permission(db, user, org_id, "repo:manage")
        installation = db.scalar(
            select(GitHubInstallation).where(
                GitHubInstallation.org_id == org.id,
                GitHubInstallation.installation_id == payload.installation_id,
                GitHubInstallation.status == "active",
            )
        )
        if installation is None:
            raise HTTPException(404, "GitHub installation not found for this organisation.")

        _consume_oauth_state(
            db,
            raw_state=payload.state,
            org_id=org.id,
            user_id=user.id,
            session_token_hash=session.token_hash,
        )
        cfg = load_github_config()
        try:
            user_token = exchange_oauth_code(payload.code, cfg)
            accessible = list_user_installation_repositories(user_token, payload.installation_id, cfg)
        except (GitHubConfigError, GitHubUnavailableError) as exc:
            raise HTTPException(503, str(exc))
        except GitHubAccessError as exc:
            raise HTTPException(403, str(exc))

        matched = next((repo for repo in accessible if repo.get("id") == payload.github_repo_id), None)
        if matched is None:
            raise HTTPException(403, "You do not have access to that repository in this installation.")

        existing = db.scalar(
            select(Repository).where(
                Repository.org_id == org.id,
                Repository.github_repo_id == payload.github_repo_id,
            )
        )
        if existing is not None:
            raise HTTPException(409, "Repository is already connected to this organisation.")

        repo = Repository(
            org_id=org.id,
            installation_row_id=installation.id,
            github_repo_id=payload.github_repo_id,
            full_name=str(matched.get("full_name") or "")[:300],
            default_branch=str(matched.get("default_branch") or "main")[:200],
        )
        db.add(repo)
        db.flush()
        _record_audit(
            db,
            action="github.repository.connected",
            org_id=org.id,
            actor_user_id=user.id,
            target_type="repository",
            target_id=repo.id,
        )
        db.commit()
        db.refresh(repo)
        return {
            "id": repo.id,
            "org_id": repo.org_id,
            "github_repo_id": repo.github_repo_id,
            "full_name": repo.full_name,
            "default_branch": repo.default_branch,
            "created_at": repo.created_at,
        }

    @application.post("/api/repositories/{repo_id}/scans", status_code=202)
    def create_repository_scan(
        repo_id: int,
        payload: RepoScanCreate | None = None,
        user: User = Depends(current_user),
        _csrf: Session = Depends(require_csrf),
        db: DbSession = Depends(get_db),
    ) -> Response:
        repo = db.get(Repository, repo_id)
        if repo is None:
            raise HTTPException(404, "Repository not found.")
        require_org_permission(db, user, repo.org_id, "scan:create")
        installation = db.get(GitHubInstallation, repo.installation_row_id)
        if installation is None or installation.status != "active":
            raise HTTPException(409, "GitHub installation is inactive or removed.")

        branch = (payload.branch.strip() if payload and payload.branch else repo.default_branch)
        cfg = load_github_config()
        try:
            installation_token = create_installation_token(installation.installation_id, cfg)
            commit_sha = resolve_branch_commit_sha(installation_token, repo.full_name, branch, cfg)
        except (GitHubConfigError, GitHubUnavailableError) as exc:
            raise HTTPException(503, str(exc))
        except GitHubAccessError as exc:
            raise HTTPException(403, str(exc))

        upload_id = uuid.uuid4().hex
        record = Scan(
            user_id=user.id,
            org_id=repo.org_id,
            repository_id=repo.id,
            commit_sha=commit_sha,
            filename=f"{repo.full_name}@{commit_sha[:7]}.zip"[:255],
            status="queued",
            findings=[],
        )
        db.add(record)
        db.flush()
        db.add(
            Outbox(
                event_type="repo_scan.requested",
                scan_id=record.id,
                user_id=user.id,
                org_id=repo.org_id,
                upload_id=upload_id,
                payload={
                    "scan_id": record.id,
                    "user_id": user.id,
                    "org_id": repo.org_id,
                    "upload_id": upload_id,
                    "source_type": "github",
                    "installation_id": installation.installation_id,
                    "full_name": repo.full_name,
                    "commit_sha": commit_sha,
                },
            )
        )
        _record_audit(
            db,
            action="scan.uploaded",
            org_id=repo.org_id,
            actor_user_id=user.id,
            target_type="scan",
            target_id=record.id,
            details={"source_type": "github"},
        )
        db.commit()
        db.refresh(record)
        return JSONResponse(jsonable_encoder(_scan_data(record)), status_code=202)

    @application.post("/api/webhooks/github")
    async def github_webhook(
        request: Request,
        x_github_event: Annotated[str | None, Header(alias="X-GitHub-Event")] = None,
        x_github_delivery: Annotated[str | None, Header(alias="X-GitHub-Delivery")] = None,
        x_hub_signature_256: Annotated[str | None, Header(alias="X-Hub-Signature-256")] = None,
        db: DbSession = Depends(get_db),
    ) -> dict[str, str]:
        raw_body = bytearray()
        async for chunk in request.stream():
            raw_body.extend(chunk)
            if len(raw_body) > MAX_WEBHOOK_BYTES:
                raise HTTPException(413, "Webhook payload exceeds the 1 MB limit.")
        raw_bytes = bytes(raw_body)

        cfg = load_github_config()
        if not verify_webhook_signature(raw_bytes, x_hub_signature_256, cfg.webhook_secret):
            raise HTTPException(401, "Invalid webhook signature.")
        if not x_github_delivery or not x_github_event:
            raise HTTPException(400, "Missing GitHub webhook headers.")

        try:
            body = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(400, "Invalid JSON webhook payload.")

        # Record delivery ID in the same transaction as the webhook side effects.
        db.add(WebhookDelivery(delivery_id=x_github_delivery[:128], event_type=x_github_event[:64]))
        try:
            action = body.get("action")
            inst_id = (body.get("installation") or {}).get("id")
            if x_github_event == "installation" and isinstance(inst_id, int):
                inst = db.scalar(
                    select(GitHubInstallation).where(GitHubInstallation.installation_id == inst_id)
                )
                if inst is not None and action in ("deleted", "suspend"):
                    inst.status = "deleted" if action == "deleted" else "suspended"
                    repo_ids = list(
                        db.scalars(
                            select(Repository.id).where(Repository.installation_row_id == inst.id)
                        ).all()
                    )
                    reason = (
                        "GitHub App installation was removed."
                        if action == "deleted"
                        else "GitHub App installation was suspended."
                    )
                    _cancel_repo_scans(db, repo_ids, reason)
                    _record_audit(
                        db,
                        action="github.installation.deleted" if action == "deleted" else "github.installation.suspended",
                        org_id=inst.org_id,
                        target_type="github_installation",
                        target_id=inst.id,
                    )
                elif inst is not None and action == "unsuspend" and inst.status == "suspended":
                    inst.status = "active"
                    _record_audit(
                        db,
                        action="github.installation.unsuspended",
                        org_id=inst.org_id,
                        target_type="github_installation",
                        target_id=inst.id,
                    )
            elif x_github_event == "installation_repositories" and action == "removed" and isinstance(inst_id, int):
                inst = db.scalar(
                    select(GitHubInstallation).where(GitHubInstallation.installation_id == inst_id)
                )
                removed_gh_ids = [
                    item.get("id") for item in (body.get("repositories_removed") or []) if isinstance(item.get("id"), int)
                ]
                if inst is not None and removed_gh_ids:
                    repo_ids = list(
                        db.scalars(
                            select(Repository.id).where(
                                Repository.installation_row_id == inst.id,
                                Repository.github_repo_id.in_(removed_gh_ids),
                            )
                        ).all()
                    )
                    _cancel_repo_scans(db, repo_ids, "Repository access was removed from the GitHub App installation.")
                    if repo_ids:
                        for repo_id in repo_ids:
                            _record_audit(
                                db,
                                action="github.repository.removed",
                                org_id=inst.org_id,
                                target_type="repository",
                                target_id=repo_id,
                            )
                        db.execute(delete(Repository).where(Repository.id.in_(repo_ids)))
            db.commit()
        except IntegrityError:
            db.rollback()
            return {"status": "duplicate"}
        return {"status": "accepted"}

    return application


app = create_app()
