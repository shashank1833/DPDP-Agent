"""Authenticated local API for source scans and human review records."""

from __future__ import annotations

import io
import os
import stat
import uuid
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from .db import AuthThrottle, Base, Outbox, Scan, Session, User, make_engine, make_session_factory, upgrade_outbox_schema, upgrade_scan_ids
from .scanner import scan_directory
from .security import hash_password, new_session_token, token_digest, verify_password

STATIC_DIR = Path(__file__).parent / "static"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_EXTRACTED_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_FILES = 3000
SESSION_HOURS = 12
DUMMY_PASSWORD_HASH = hash_password("constant-time-login-check-placeholder")
AUTH_WINDOW = timedelta(minutes=15)
AUTH_ATTEMPT_LIMIT = 5
AUTH_BLOCK = timedelta(minutes=15)


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=128)


class ReviewUpdate(BaseModel):
    finding_id: str = Field(min_length=1, max_length=500)
    status: Literal["needs_review", "confirmed", "not_applicable"]
    note: str = Field(default="", max_length=1000)


def get_db() -> DbSession:
    raise RuntimeError("get_db must be provided by the app dependency override")


def current_user(
    authorization: Annotated[str | None, Header()] = None,
    db: DbSession = Depends(get_db),
) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Sign in to continue.")
    token = authorization[7:].strip()
    if not token or len(token) > 128:
        raise HTTPException(401, "Session is invalid or expired.")
    session = db.get(Session, token_digest(token))
    now = datetime.now(timezone.utc)
    if not session or _as_utc(session.expires_at) <= now:
        if session:
            db.delete(session)
            db.commit()
        raise HTTPException(401, "Session is invalid or expired.")
    user = db.get(User, session.user_id)
    if not user:
        raise HTTPException(401, "Session is invalid or expired.")
    return user


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _user_data(user: User) -> dict[str, object]:
    return {"id": user.id, "email": user.email, "created_at": user.created_at}


def _throttle_keys(action: str, email: str, client_ip: str) -> list[str]:
    # Persist only digests, not account identifiers or addresses.
    import hashlib

    values = (f"{action}:account:{email}", f"{action}:ip:{client_ip}")
    return [hashlib.sha256(value.encode("utf-8")).hexdigest() for value in values]


def _check_auth_throttle(db: DbSession, keys: list[str]) -> bool:
    """Apply a 15 minute window, then exponential blocks after repeated lockouts."""
    now = datetime.now(timezone.utc)
    rows = {row.scope_key: row for row in db.scalars(
        select(AuthThrottle).where(AuthThrottle.scope_key.in_(keys)).with_for_update()
    ).all()}
    return not any(row.blocked_until and _as_utc(row.blocked_until) > now for row in rows.values())


def _record_auth_attempt(db: DbSession, keys: list[str]) -> None:
    now = datetime.now(timezone.utc)
    rows = {row.scope_key: row for row in db.scalars(
        select(AuthThrottle).where(AuthThrottle.scope_key.in_(keys)).with_for_update()
    ).all()}
    for key in keys:
        row = rows.get(key)
        if row is None:
            row = AuthThrottle(scope_key=key, attempts=0, window_started_at=now, block_level=0)
            db.add(row)
            rows[key] = row
        if row.blocked_until and _as_utc(row.blocked_until) <= now:
            row.block_level = min(row.block_level + 1, 6)
            row.blocked_until = None
            row.attempts = 0
        if now - _as_utc(row.window_started_at) >= AUTH_WINDOW:
            row.attempts = 0
            row.window_started_at = now
        row.attempts += 1
        if row.attempts >= AUTH_ATTEMPT_LIMIT:
            row.blocked_until = now + AUTH_BLOCK * (2 ** row.block_level)
    db.commit()


def _clear_auth_throttle(db: DbSession, keys: list[str]) -> None:
    db.execute(delete(AuthThrottle).where(AuthThrottle.scope_key.in_(keys)))
    db.commit()


def _scan_data(scan: Scan) -> dict[str, object]:
    return {
        "id": scan.id,
        "filename": scan.filename,
        "created_at": scan.created_at,
        "status": scan.status,
        "error": scan.error,
        "finding_count": len(scan.findings),
        "findings": scan.findings,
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
        Base.metadata.create_all(engine)
        upgrade_scan_ids(engine)
        upgrade_outbox_schema(engine)
        spool_dir.mkdir(parents=True, exist_ok=True)
        application.state.scan_spool_dir = spool_dir
        yield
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

    @application.get("/")
    def home() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @application.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "local-source-scan"}

    @application.post("/api/auth/register")
    def register(credentials: Credentials, request: Request, db: DbSession = Depends(get_db)) -> dict[str, object]:
        email = credentials.email.strip().lower()
        keys = _throttle_keys("register", email, request.client.host if request.client else "unknown")
        if not _check_auth_throttle(db, keys):
            raise HTTPException(429, "Unable to process this request right now. Try again later.",
                                headers={"Retry-After": str(int(AUTH_BLOCK.total_seconds()))})
        _record_auth_attempt(db, keys)
        if "@" not in email or email.startswith("@") or email.endswith("@") or " " in email:
            raise HTTPException(422, "Enter a valid email address.")
        if db.scalar(select(User).where(User.email == email)):
            raise HTTPException(409, "An account already exists for that email.")
        user = User(email=email, password_hash=hash_password(credentials.password))
        db.add(user)
        try:
            db.flush()
            token = new_session_token()
            db.add(Session(token_hash=token_digest(token), user_id=user.id,
                           expires_at=datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)))
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "An account already exists for that email.")
        db.refresh(user)
        return {"access_token": token, "user": _user_data(user)}

    @application.post("/api/auth/login")
    def login(credentials: Credentials, request: Request, db: DbSession = Depends(get_db)) -> dict[str, object]:
        email = credentials.email.strip().lower()
        keys = _throttle_keys("login", email, request.client.host if request.client else "unknown")
        if not _check_auth_throttle(db, keys):
            raise HTTPException(429, "Email or password is incorrect.",
                                headers={"Retry-After": str(int(AUTH_BLOCK.total_seconds()))})
        user = db.scalar(select(User).where(User.email == email))
        password_ok = verify_password(credentials.password, user.password_hash if user else DUMMY_PASSWORD_HASH)
        if not user or not password_ok:
            # Apply the failure independently to account and source address.
            _record_auth_attempt(db, keys)
            raise HTTPException(401, "Email or password is incorrect.")
        # A successful login should reset this account's failures, but must not
        # let a valid account erase the source IP's failures against other users.
        _clear_auth_throttle(db, keys[:1])
        token = new_session_token()
        db.add(Session(token_hash=token_digest(token), user_id=user.id,
                       expires_at=datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)))
        db.commit()
        return {"access_token": token, "user": _user_data(user)}

    @application.post("/api/auth/logout")
    def logout(user: User = Depends(current_user), authorization: Annotated[str, Header()] = "",
               db: DbSession = Depends(get_db)) -> dict[str, str]:
        token = authorization[7:].strip()
        session = db.get(Session, token_digest(token))
        if session and session.user_id == user.id:
            db.delete(session)
            db.commit()
        return {"status": "signed out"}

    @application.get("/api/auth/me")
    def me(user: User = Depends(current_user)) -> dict[str, object]:
        return _user_data(user)

    @application.post("/api/scans")
    async def create_scan(file: UploadFile = File(...), user: User = Depends(current_user),
                          db: DbSession = Depends(get_db)) -> Response:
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
        try:
            record = Scan(user_id=user.id, filename=filename[:255], status="queued", findings=[])
            db.add(record)
            db.flush()
            db.add(Outbox(
                event_type="scan.requested",
                scan_id=record.id,
                user_id=user.id,
                upload_id=upload_id,
                payload={"scan_id": record.id, "user_id": user.id, "upload_id": upload_id},
            ))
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
    def list_scans(user: User = Depends(current_user), db: DbSession = Depends(get_db)) -> list[dict[str, object]]:
        records = db.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.created_at.desc())).all()
        return [{"id": item.id, "filename": item.filename, "created_at": item.created_at,
                 "status": item.status,
                 "finding_count": len(item.findings)} for item in records]

    def owned_scan(scan_id: int, user: User, db: DbSession) -> Scan:
        record = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
        if not record:
            raise HTTPException(404, "Scan not found.")
        return record

    @application.get("/api/scans/{scan_id}")
    def get_scan(scan_id: int, user: User = Depends(current_user),
                 db: DbSession = Depends(get_db)) -> dict[str, object]:
        return _scan_data(owned_scan(scan_id, user, db))

    @application.delete("/api/scans/{scan_id}", status_code=204)
    def delete_scan(scan_id: int, user: User = Depends(current_user),
                    db: DbSession = Depends(get_db)) -> Response:
        record = owned_scan(scan_id, user, db)
        now = datetime.now(timezone.utc)
        events = db.scalars(select(Outbox).where(Outbox.scan_id == record.id, Outbox.user_id == user.id)).all()
        upload_ids = {event.upload_id for event in events if event.upload_id}
        db.execute(
            update(Outbox)
            .where(Outbox.scan_id == record.id, Outbox.user_id == user.id)
            .values(status="cancelled", processed_at=now, finished_at=now, claim_token=None, lease_expires_at=None)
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
                       user: User = Depends(current_user), db: DbSession = Depends(get_db)) -> dict[str, object]:
        record = owned_scan(scan_id, user, db)
        findings = [dict(finding) for finding in record.findings]
        finding = next((item for item in findings if item["id"] == update.finding_id), None)
        if finding is None:
            raise HTTPException(404, "Finding not found.")
        finding["status"] = update.status
        finding["review_note"] = update.note.strip()
        record.findings = findings
        db.commit()
        db.refresh(record)
        return _scan_data(record)

    return application


app = create_app()
