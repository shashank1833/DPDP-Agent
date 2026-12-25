"""MySQL 8 integration coverage for contended OS workers and DATETIME precision."""

import io
import os
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import select

from app.db import Base, Membership, Organisation, Outbox, Scan, User, make_engine, make_session_factory
from tests.conftest import migrate_database

MYSQL_URL = os.getenv("DPDP_TEST_MYSQL_URL")
pytestmark = pytest.mark.skipif(not MYSQL_URL, reason="DPDP_TEST_MYSQL_URL is only set by the MySQL CI job")
EVENT_COUNT = 50


def _zip_bytes() -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("src/profile.py", "email = value\n")
    return stream.getvalue()


def test_two_real_workers_contend_for_50_events_and_renew_microsecond_leases(tmp_path):
    migrate_database(MYSQL_URL)
    engine = make_engine(MYSQL_URL)
    factory = make_session_factory(engine)
    spool = tmp_path / "spool"
    spool.mkdir()
    prefix = uuid.uuid4().hex
    with factory() as db:
        user = User(email=f"mysql-{prefix}@example.test", password_hash="test")
        db.add(user)
        db.flush()
        org = Organisation(name=f"Personal {prefix}", personal_owner_user_id=user.id)
        db.add(org)
        db.flush()
        db.add(Membership(org_id=org.id, user_id=user.id, role="owner"))
        scan_ids = []
        event_ids = []
        upload_ids = []
        for _ in range(EVENT_COUNT):
            upload_id = uuid.uuid4().hex
            upload_ids.append(upload_id)
            (spool / f"{upload_id}.zip").write_bytes(_zip_bytes())
            scan = Scan(user_id=user.id, org_id=org.id, filename=f"{upload_id}.zip", status="queued", findings=[])
            db.add(scan)
            db.flush()
            event = Outbox(
                event_type="scan.requested",
                scan_id=scan.id,
                user_id=user.id,
                org_id=org.id,
                upload_id=upload_id,
                payload={"scan_id": scan.id, "user_id": user.id, "org_id": org.id, "upload_id": upload_id},
            )
            db.add(event)
            db.flush()
            scan_ids.append(scan.id)
            event_ids.append(event.id)
        db.commit()

    # Hold the oldest row. Both real workers must SKIP LOCKED and claim other rows.
    lock_connection = engine.connect()
    lock_transaction = lock_connection.begin()
    lock_connection.execute(
        select(Outbox.id).where(Outbox.id == event_ids[0]).with_for_update()
    ).scalar_one()

    child_env = os.environ.copy()
    child_env.update({
        "DPDP_DATABASE_URL": MYSQL_URL,
        "DPDP_SCAN_SPOOL": str(spool),
        "DPDP_TEST_SCAN_DELAY": "0.6",
        # Leave enough slack for hosted-runner scheduling while still checking
        # microsecond lease storage and renewal well before expiry.
        "DPDP_WORKER_LEASE_SECONDS": "1.5",
        "DPDP_WORKER_HEARTBEAT_SECONDS": "0.05",
        "DPDP_WORKER_START_AT": str(time.time() + 2),
    })
    root = Path(__file__).resolve().parents[1]
    child_env["PYTHONPATH"] = str(root) + os.pathsep + child_env.get("PYTHONPATH", "")
    command = [sys.executable, str(root / "tests" / "mysql_worker_runner.py")]
    result_paths = [tmp_path / "worker-a.count", tmp_path / "worker-b.count"]
    workers = []
    try:
        for result_path in result_paths:
            env = child_env.copy()
            env["DPDP_WORKER_RESULT_FILE"] = str(result_path)
            workers.append(subprocess.Popen(command, cwd=root, env=env))

        first_pair = None
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            with factory() as db:
                processing = db.scalars(
                    select(Outbox).where(Outbox.status == "processing").order_by(Outbox.id)
                ).all()
                if len(processing) >= 2:
                    first_pair = [(event.id, event.lease_expires_at) for event in processing[:2]]
                    break
            time.sleep(0.02)
        assert first_pair is not None, "both workers should hold distinct events at the same time"

        # Allow live worker heartbeats to renew the lease well before expiry.
        time.sleep(0.4)
        with factory() as db:
            renewed = [db.get(Outbox, event_id) for event_id, _ in first_pair]
            assert all(event.status == "processing" for event in renewed)
            assert all(event.lease_expires_at > old_lease for event, (_, old_lease) in zip(renewed, first_pair))

        lock_transaction.commit()
        for process in workers:
            assert process.wait(timeout=60) == 0
    finally:
        if lock_transaction.is_active:
            lock_transaction.rollback()
        lock_connection.close()
        for process in workers:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)

    with engine.connect() as connection:
        precision = connection.exec_driver_sql(
            "SELECT DATETIME_PRECISION FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'outbox' AND COLUMN_NAME = 'lease_expires_at'"
        ).scalar_one()
    assert precision == 6
    with factory() as db:
        scans = [db.get(Scan, scan_id) for scan_id in scan_ids]
        events = [db.get(Outbox, event_id) for event_id in event_ids]
        assert all(scan.status == "complete" for scan in scans)
        unexpected = [(event.id, event.status, event.attempts) for event in events
                      if event.status != "done" or event.attempts != 1]
        assert not unexpected, f"Unexpected event states: {unexpected}"
        assert all(event.processed_at is not None for event in events)
    worker_counts = [int(path.read_text(encoding="ascii")) for path in result_paths]
    assert all(count > 0 for count in worker_counts)
    assert sum(worker_counts) == EVENT_COUNT
    assert all(not (spool / f"{upload_id}.zip").exists() for upload_id in upload_ids)
    engine.dispose()


def _run_single_long_scan(tmp_path, *, disable_first_heartbeat: bool):
    migrate_database(MYSQL_URL)
    engine = make_engine(MYSQL_URL)
    factory = make_session_factory(engine)
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = uuid.uuid4().hex
    (spool / f"{upload_id}.zip").write_bytes(_zip_bytes())
    with factory() as db:
        user = User(email=f"mysql-long-{uuid.uuid4().hex}@example.test", password_hash="test")
        db.add(user)
        db.flush()
        org = Organisation(name="Personal long scan", personal_owner_user_id=user.id)
        db.add(org)
        db.flush()
        db.add(Membership(org_id=org.id, user_id=user.id, role="owner"))
        scan = Scan(user_id=user.id, org_id=org.id, filename=f"{upload_id}.zip", status="queued", findings=[])
        db.add(scan)
        db.flush()
        event = Outbox(
            event_type="scan.requested",
            scan_id=scan.id,
            user_id=user.id,
            org_id=org.id,
            upload_id=upload_id,
            payload={"scan_id": scan.id, "user_id": user.id, "org_id": org.id, "upload_id": upload_id},
        )
        db.add(event)
        db.commit()
        scan_id = scan.id
        event_id = event.id

    root = Path(__file__).resolve().parents[1]
    command = [sys.executable, str(root / "tests" / "mysql_worker_runner.py")]
    base_env = os.environ.copy()
    base_env["PYTHONPATH"] = str(root) + os.pathsep + base_env.get("PYTHONPATH", "")
    base_env.update({
        "DPDP_DATABASE_URL": MYSQL_URL,
        "DPDP_SCAN_SPOOL": str(spool),
        "DPDP_TEST_SCAN_DELAY": "1.6",
        "DPDP_WORKER_LEASE_SECONDS": "0.5",
        "DPDP_WORKER_HEARTBEAT_SECONDS": "0.05",
        "DPDP_WORKER_WAIT_EVENT_ID": str(event_id),
        "DPDP_WORKER_WAIT_TIMEOUT": "20",
        "DPDP_WORKER_EXPECT_WORK": "0",
    })
    start_base = time.time() + 1.0
    configs = [
        {
            "DPDP_WORKER_START_AT": str(start_base),
            "DPDP_TEST_DISABLE_HEARTBEAT": "1" if disable_first_heartbeat else "0",
            "DPDP_WORKER_RESULT_FILE": str(tmp_path / "worker-a.count"),
        },
        {
            "DPDP_WORKER_START_AT": str(start_base + 0.15),
            "DPDP_TEST_DISABLE_HEARTBEAT": "0",
            "DPDP_WORKER_RESULT_FILE": str(tmp_path / "worker-b.count"),
        },
    ]
    workers = []
    try:
        for overrides in configs:
            env = base_env.copy()
            env.update(overrides)
            workers.append(subprocess.Popen(command, cwd=root, env=env))
        for process in workers:
            assert process.wait(timeout=30) == 0
    finally:
        for process in workers:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)

    with factory() as db:
        scan = db.get(Scan, scan_id)
        event = db.get(Outbox, event_id)
        result = (scan.status, event.status, event.attempts)
    engine.dispose()
    return result


def test_single_long_scan_keeps_lease_with_heartbeat(tmp_path):
    scan_status, event_status, attempts = _run_single_long_scan(tmp_path, disable_first_heartbeat=False)
    assert scan_status == "complete"
    assert event_status == "done"
    assert attempts == 1


def test_single_long_scan_reclaimed_when_heartbeat_disabled(tmp_path):
    scan_status, event_status, attempts = _run_single_long_scan(tmp_path, disable_first_heartbeat=True)
    assert scan_status == "complete"
    assert event_status == "done"
    assert attempts == 2
