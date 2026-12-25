"""Outbox worker for scans executed inside isolated Docker sandbox containers."""

from __future__ import annotations

import argparse
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import and_, case, or_, select, update
from sqlalchemy.orm import sessionmaker

from .db import Outbox, Scan, make_engine, make_session_factory, verify_schema_at_head
from .github_client import (
    GitHubAccessError,
    GitHubArchiveTooLargeError,
    GitHubConfigError,
    GitHubUnavailableError,
    create_installation_token,
    download_repository_zipball,
    load_github_config,
)
from .sandbox import (
    PermanentScanError,
    SandboxAbortedError,
    SandboxUnavailableError,
    cleanup_stale_containers,
    load_sandbox_config,
    run_sandbox_scan,
)

MAX_ATTEMPTS = 4  # initial attempt plus up to three retries
LEASE_SECONDS = float(os.getenv("DPDP_WORKER_LEASE_SECONDS", "30"))
HEARTBEAT_SECONDS = float(os.getenv("DPDP_WORKER_HEARTBEAT_SECONDS", "10"))
RETRY_BACKOFF_SECONDS = (1, 5, 15)
SANDBOX_UNAVAILABLE_BACKOFF_SECONDS = (5, 15, 60, 300)
DEAD_UPLOAD_RETENTION = timedelta(days=7)
ORPHAN_UPLOAD_RETENTION = timedelta(hours=24)
_unavailable_streaks: dict[int, int] = {}
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Claim:
    event_id: int
    event_type: str
    payload: dict
    token: str
    attempt: int
    scan_id: int | None
    user_id: int | None
    upload_id: str | None
    exhausted: bool = False


def _claim_conditions(claim: Claim):
    return (
        Outbox.id == claim.event_id,
        Outbox.status == "processing",
        Outbox.claim_token == claim.token,
        Outbox.scan_id == claim.scan_id,
        Outbox.user_id == claim.user_id,
        Outbox.upload_id == claim.upload_id,
        Outbox.lease_expires_at > _utcnow(),
    )


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _claim_one(factory: sessionmaker) -> Claim | None:
    """Atomically claim one available event and commit before doing scan work."""
    now = _utcnow()
    token = uuid.uuid4().hex
    engine = factory.kw.get("bind")
    dialect = engine.dialect.name if engine is not None else "unknown"
    if dialect == "mysql" and engine.dialect.server_version_info is None:
        # Initialize the dialect's server version before choosing the locking strategy.
        with engine.connect():
            pass
    server_version = engine.dialect.server_version_info if engine is not None else None
    mysql8 = dialect == "mysql" and server_version is not None and tuple(server_version[:2]) >= (8, 0)
    eligible = and_(
        Outbox.status.in_(("pending", "processing")),
        Outbox.available_at <= now,
        or_(Outbox.lease_expires_at.is_(None), Outbox.lease_expires_at <= now),
        Outbox.finished_at.is_(None),
    )

    with factory() as db:
        query = select(Outbox).where(eligible).order_by(Outbox.id).limit(1)
        event = db.scalar(query.with_for_update(skip_locked=True) if mysql8 else query)
        if event is None:
            return None

        binding = {
            "event_id": event.id,
            "event_type": event.event_type,
            "payload": dict(event.payload),
            "scan_id": event.scan_id,
            "user_id": event.user_id,
            "upload_id": event.upload_id,
        }
        if event.attempts >= MAX_ATTEMPTS:
            result = db.execute(
                update(Outbox)
                .where(Outbox.id == event.id, eligible, Outbox.attempts >= MAX_ATTEMPTS)
                .values(status="dead", processed_at=now, finished_at=now,
                        claim_token=None, lease_expires_at=None)
                .execution_options(synchronize_session=False)
            )
            if result.rowcount != 1:
                db.rollback()
                return None
            if binding["scan_id"] is not None and binding["user_id"] is not None:
                db.execute(
                    update(Scan)
                    .where(Scan.id == binding["scan_id"], Scan.user_id == binding["user_id"])
                    .values(status="failed", error="Scan worker lease expired after the retry limit.")
                )
            db.commit()
            return Claim(binding["event_id"], binding["event_type"], binding["payload"], "",
                         event.attempts, binding["scan_id"], binding["user_id"], binding["upload_id"], True)

        result = db.execute(
            update(Outbox)
            .where(Outbox.id == event.id, eligible, Outbox.attempts < MAX_ATTEMPTS)
            .values(status="processing", claim_token=token,
                    lease_expires_at=now + timedelta(seconds=LEASE_SECONDS), attempts=Outbox.attempts + 1)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount != 1:
            db.rollback()
            return None
        claim = Claim(binding["event_id"], binding["event_type"], binding["payload"], token,
                      event.attempts + 1, binding["scan_id"], binding["user_id"], binding["upload_id"])
        db.commit()
        return claim


def _renew_lease(factory: sessionmaker, claim: Claim) -> bool:
    with factory() as db:
        result = db.execute(
            update(Outbox)
            .where(
                *_claim_conditions(claim),
            )
            .values(lease_expires_at=_utcnow() + timedelta(seconds=LEASE_SECONDS))
        )
        db.commit()
        return result.rowcount == 1


def _heartbeat(factory: sessionmaker, claim: Claim, stop: threading.Event, lost: threading.Event) -> None:
    while not stop.wait(HEARTBEAT_SECONDS):
        try:
            if not _renew_lease(factory, claim):
                lost.set()
                return
        except Exception:
            # A missed renewal is treated as lost ownership; this worker must not publish results.
            lost.set()
            return


def _set_scan_status(factory: sessionmaker, claim: Claim, status: str) -> bool:
    with factory() as db:
        result = db.execute(
            update(Outbox)
            .where(*_claim_conditions(claim))
            .values(lease_expires_at=_utcnow() + timedelta(seconds=LEASE_SECONDS))
        )
        if result.rowcount != 1:
            db.rollback()
            return False
        scan_result = db.execute(
            update(Scan).where(Scan.id == claim.scan_id, Scan.user_id == claim.user_id)
            .values(status=status, error=None)
        )
        if scan_result.rowcount != 1:
            db.execute(
                update(Outbox).where(*_claim_conditions(claim)).values(
                    status="cancelled", processed_at=_utcnow(), finished_at=_utcnow(),
                    claim_token=None, lease_expires_at=None,
                )
            )
            db.commit()
            return False
        db.commit()
        return True


def _finish_success(factory: sessionmaker, claim: Claim, findings: list[dict]) -> bool:
    now = _utcnow()
    with factory() as db:
        result = db.execute(
            update(Outbox)
            .where(*_claim_conditions(claim))
            .values(status="done", processed_at=now, finished_at=now, claim_token=None, lease_expires_at=None)
        )
        if result.rowcount != 1:
            db.rollback()
            return False
        scan_result = db.execute(
            update(Scan).where(Scan.id == claim.scan_id, Scan.user_id == claim.user_id).values(
                findings=findings, status="complete", error=None
            )
        )
        if scan_result.rowcount != 1:
            db.execute(
                update(Outbox).where(Outbox.id == claim.event_id, Outbox.status == "done")
                .values(status="cancelled")
            )
            db.commit()
            return False
        db.commit()
        _unavailable_streaks.pop(claim.event_id, None)
        return True


def _finish_failure(factory: sessionmaker, claim: Claim, error: Exception) -> tuple[bool, bool]:
    """Retry temporary errors up to three times; keep sandbox/GitHub outages queued without using attempts."""
    if isinstance(error, (SandboxUnavailableError, GitHubUnavailableError, GitHubConfigError)):
        now = _utcnow()
        streak = _unavailable_streaks.get(claim.event_id, 0) + 1
        _unavailable_streaks[claim.event_id] = streak
        delay = SANDBOX_UNAVAILABLE_BACKOFF_SECONDS[min(streak - 1, len(SANDBOX_UNAVAILABLE_BACKOFF_SECONDS) - 1)]
        waiting_message = (
            "GitHub is temporarily unavailable or rate-limited; waiting to retry."
            if isinstance(error, (GitHubUnavailableError, GitHubConfigError))
            else "Scanner is temporarily unavailable; waiting to retry."
        )
        label = "github" if isinstance(error, (GitHubUnavailableError, GitHubConfigError)) else "sandbox"
        logger.warning(
            "%s unavailable; keeping scan queued without consuming attempt "
            "(event_id=%s scan_id=%s backoff_seconds=%s reason=%s)",
            label, claim.event_id, claim.scan_id, delay, str(error)[:200],
        )
        with factory() as db:
            result = db.execute(
                update(Outbox)
                .where(*_claim_conditions(claim))
                .values(
                    status="pending",
                    available_at=now + timedelta(seconds=delay),
                    claim_token=None,
                    lease_expires_at=None,
                    attempts=case((Outbox.attempts > 0, Outbox.attempts - 1), else_=0),
                )
            )
            if result.rowcount != 1:
                db.rollback()
                return False, False
            scan_result = db.execute(
                update(Scan).where(Scan.id == claim.scan_id, Scan.user_id == claim.user_id).values(
                    status="queued",
                    error=waiting_message,
                )
            )
            if scan_result.rowcount != 1:
                db.execute(
                    update(Outbox).where(Outbox.id == claim.event_id, Outbox.status == "pending")
                    .values(status="cancelled", processed_at=now, finished_at=now)
                )
                db.commit()
                return False, False
            db.commit()
            return True, False

    _unavailable_streaks.pop(claim.event_id, None)
    permanent = isinstance(error, PermanentScanError)
    terminal = permanent or claim.attempt >= MAX_ATTEMPTS
    now = _utcnow()
    if terminal:
        values = {
            "status": "dead", "processed_at": now, "finished_at": now,
            "claim_token": None, "lease_expires_at": None,
        }
    else:
        delay = RETRY_BACKOFF_SECONDS[min(claim.attempt - 1, len(RETRY_BACKOFF_SECONDS) - 1)]
        values = {
            "status": "pending", "available_at": now + timedelta(seconds=delay),
            "claim_token": None, "lease_expires_at": None,
        }

    with factory() as db:
        result = db.execute(
            update(Outbox)
            .where(*_claim_conditions(claim))
            .values(**values)
        )
        if result.rowcount != 1:
            db.rollback()
            return False, False
        scan_values = {"status": "failed", "error": str(error)[:500]} if terminal else {"status": "queued", "error": None}
        scan_result = db.execute(
            update(Scan).where(Scan.id == claim.scan_id, Scan.user_id == claim.user_id).values(**scan_values)
        )
        if scan_result.rowcount != 1:
            db.execute(
                update(Outbox).where(Outbox.id == claim.event_id, Outbox.status.in_(("pending", "dead")))
                .values(status="cancelled", processed_at=now, finished_at=now)
            )
            db.commit()
            return False, False
        db.commit()
        return True, terminal


def _remove_upload(spool_dir: Path, payload: dict) -> None:
    upload_id = payload.get("upload_id")
    if isinstance(upload_id, str) and len(upload_id) == 32 and all(ch in "0123456789abcdef" for ch in upload_id):
        try:
            (spool_dir / f"{upload_id}.zip").unlink(missing_ok=True)
        except OSError:
            logger.warning("scan upload cleanup deferred", extra={"upload_id": upload_id})


def _remove_if_cancelled(factory: sessionmaker, spool_dir: Path, claim: Claim) -> None:
    with factory() as db:
        event = db.get(Outbox, claim.event_id)
        cancelled = (
            event is not None and event.status == "cancelled" and
            event.scan_id == claim.scan_id and event.user_id == claim.user_id and
            event.upload_id == claim.upload_id
        )
    if cancelled:
        _remove_upload(spool_dir, {"upload_id": claim.upload_id})


def _scan_claim(
    factory: sessionmaker,
    spool_dir: Path,
    claim: Claim,
    abort: threading.Event | None = None,
) -> None:
    upload_id = claim.upload_id
    if (claim.scan_id is None or claim.user_id is None or
            claim.payload.get("scan_id") != claim.scan_id or claim.payload.get("user_id") != claim.user_id or
            claim.payload.get("upload_id") != upload_id or not isinstance(upload_id, str) or
            len(upload_id) != 32 or any(ch not in "0123456789abcdef" for ch in upload_id)):
        raise PermanentScanError("Scan upload reference is invalid.")

    is_github_source = claim.event_type == "repo_scan.requested"
    upload_path = spool_dir / f"{upload_id}.zip"

    if not is_github_source and not upload_path.is_file():
        raise PermanentScanError("The scan upload is missing.")
    if not _set_scan_status(factory, claim, "fetching"):
        _remove_if_cancelled(factory, spool_dir, claim)
        return

    if is_github_source:
        installation_id = claim.payload.get("installation_id")
        full_name = claim.payload.get("full_name")
        commit_sha = claim.payload.get("commit_sha")
        if not isinstance(installation_id, int) or not isinstance(full_name, str) or not isinstance(commit_sha, str):
            raise PermanentScanError("GitHub scan reference is invalid.")
        cfg = load_github_config()
        try:
            # Keep the short-lived installation token strictly in memory; never pass it to the container.
            token = create_installation_token(installation_id, cfg)
            spool_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            download_repository_zipball(token, full_name, commit_sha, upload_path, cfg)
        except (GitHubAccessError, GitHubArchiveTooLargeError) as exc:
            raise PermanentScanError(str(exc)) from exc

    if not _set_scan_status(factory, claim, "scanning"):
        _remove_if_cancelled(factory, spool_dir, claim)
        return

    if is_github_source:
        findings = run_sandbox_scan(spool_dir, upload_id, abort=abort, github_archive=True)
    else:
        findings = run_sandbox_scan(spool_dir, upload_id, abort=abort)
    if abort is not None and abort.is_set():
        return

    if _finish_success(factory, claim, findings):
        _remove_upload(spool_dir, claim.payload)
    else:
        _remove_if_cancelled(factory, spool_dir, claim)


def process_one(factory: sessionmaker, spool_dir: Path) -> bool:
    """Claim and process one job. Exceptions are persisted as retry or dead state."""
    try:
        claim = _claim_one(factory)
    except Exception:
        logger.exception("outbox claim failed")
        return False
    if claim is None:
        return False
    if claim.exhausted:
        return True

    stop = threading.Event()
    lost = threading.Event()
    heartbeat = threading.Thread(target=_heartbeat, args=(factory, claim, stop, lost), daemon=True)
    heartbeat.start()
    terminal = False
    try:
        if claim.event_type not in ("scan.requested", "repo_scan.requested"):
            raise PermanentScanError("Unsupported outbox event type.")
        _scan_claim(factory, spool_dir, claim, abort=lost)
    except SandboxAbortedError:
        return True
    except Exception as exc:
        if lost.is_set():
            return True
        try:
            _, terminal = _finish_failure(factory, claim, exc)
        except Exception:
            # Leave the lease to expire so another worker can reclaim the event.
            return True
    finally:
        stop.set()
        heartbeat.join(timeout=HEARTBEAT_SECONDS + 1)

    if terminal:
        # The dead event retains its upload for the configured forensic/recovery window.
        return True
    return True


def cleanup_uploads(factory: sessionmaker, spool_dir: Path, now: datetime | None = None) -> None:
    """Finish post-commit cleanup and remove sufficiently old orphan/dead ZIPs."""
    now = now or _utcnow()
    with factory() as db:
        events = db.scalars(select(Outbox)).all()
        referenced: set[str] = set()
        for event in events:
            upload_id = event.upload_id
            if not isinstance(upload_id, str) or len(upload_id) != 32:
                continue
            if event.status == "done":
                _remove_upload(spool_dir, {"upload_id": upload_id})
            elif event.status == "cancelled":
                _remove_upload(spool_dir, {"upload_id": upload_id})
            elif event.status == "dead":
                if event.finished_at and _aware_utc(event.finished_at) <= now - DEAD_UPLOAD_RETENTION:
                    _remove_upload(spool_dir, {"upload_id": upload_id})
                else:
                    # Dead uploads are retained for review even when their mtime is old.
                    referenced.add(upload_id)
            else:
                referenced.add(upload_id)

    # If the API wrote a ZIP but its DB transaction never committed, remove it after a day.
    for path in spool_dir.glob("*.zip"):
        if path.stem in referenced:
            continue
        try:
            age = now.timestamp() - path.stat().st_mtime
            if age >= ORPHAN_UPLOAD_RETENTION.total_seconds():
                path.unlink(missing_ok=True)
        except OSError:
            continue


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local DPDP scan worker")
    parser.add_argument("--once", action="store_true", help="process at most one job and exit")
    args = parser.parse_args()
    database_url = os.getenv("DPDP_DATABASE_URL", "sqlite:///./data/dpdp_agent.db")
    spool_dir = Path(os.getenv("DPDP_SCAN_SPOOL", "./data/scan_jobs")).resolve()
    engine = make_engine(database_url)
    verify_schema_at_head(engine)
    factory = make_session_factory(engine)
    sandbox_config = load_sandbox_config()
    try:
        cleanup_stale_containers(sandbox_config)
        last_cleanup = 0.0
        while True:
            worked = process_one(factory, spool_dir)
            if time.monotonic() - last_cleanup >= 60:
                cleanup_uploads(factory, spool_dir)
                cleanup_stale_containers(sandbox_config)
                last_cleanup = time.monotonic()
            if args.once:
                return
            if not worked:
                time.sleep(1)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
