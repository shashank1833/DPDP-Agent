"""MySQL 8 integration coverage for competing OS worker processes and DATETIME precision."""

import io
import os
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path

import pytest
from app.db import Base, Outbox, Scan, User, make_engine, make_session_factory

MYSQL_URL = os.getenv("DPDP_TEST_MYSQL_URL")
pytestmark = pytest.mark.skipif(not MYSQL_URL, reason="DPDP_TEST_MYSQL_URL is only set by the MySQL CI job")


def _zip_bytes() -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("src/profile.py", "email = value\n")
    return stream.getvalue()


def test_two_real_workers_claim_distinct_jobs_and_renew_microsecond_leases(tmp_path):
    engine = make_engine(MYSQL_URL)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    spool = tmp_path / "spool"
    spool.mkdir()
    prefix = uuid.uuid4().hex
    with factory() as db:
        user = User(email=f"mysql-{prefix}@example.test", password_hash="test")
        db.add(user)
        db.flush()
        upload_id = uuid.uuid4().hex
        (spool / f"{upload_id}.zip").write_bytes(_zip_bytes())
        scan = Scan(user_id=user.id, filename=f"{upload_id}.zip", status="queued", findings=[])
        db.add(scan)
        db.flush()
        event = Outbox(
            event_type="scan.requested",
            scan_id=scan.id,
            user_id=user.id,
            upload_id=upload_id,
            payload={"scan_id": scan.id, "user_id": user.id, "upload_id": upload_id},
        )
        db.add(event)
        db.flush()
        scan_id = scan.id
        event_id = event.id
        db.commit()

    child_env = os.environ.copy()
    child_env.update({
        "DPDP_DATABASE_URL": MYSQL_URL,
        "DPDP_SCAN_SPOOL": str(spool),
        "DPDP_TEST_SCAN_DELAY": "2.0",
        "DPDP_WORKER_LEASE_SECONDS": "0.5",
        "DPDP_WORKER_HEARTBEAT_SECONDS": "0.1",
    })
    root = Path(__file__).resolve().parents[1]
    child_env["PYTHONPATH"] = str(root) + os.pathsep + child_env.get("PYTHONPATH", "")
    command = [sys.executable, str(root / "tests" / "mysql_worker_runner.py")]
    first_worker = subprocess.Popen(command, cwd=root, env=child_env)
    initial_lease = None
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        with factory() as db:
            current_event = db.get(Outbox, event_id)
            current_scan = db.get(Scan, scan_id)
            if current_scan.status == "scanning":
                initial_lease = current_event.lease_expires_at
                break
        time.sleep(0.05)
    assert initial_lease is not None
    time.sleep(0.75)  # beyond the original 0.5s lease; the first worker must renew it
    with factory() as db:
        assert db.get(Outbox, event_id).lease_expires_at > initial_lease
    second_worker = subprocess.Popen(command, cwd=root, env=child_env)
    second_exit = second_worker.wait(timeout=10)
    first_exit = first_worker.wait(timeout=30)
    assert first_exit == 0
    assert second_exit == 3  # no duplicate claim while the first worker's renewed lease is active

    with engine.connect() as connection:
        precision = connection.exec_driver_sql(
            "SELECT DATETIME_PRECISION FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'outbox' AND COLUMN_NAME = 'lease_expires_at'"
        ).scalar_one()
    assert precision == 6
    with factory() as db:
        scan = db.get(Scan, scan_id)
        event = db.get(Outbox, event_id)
        assert scan.status == "complete"
        assert event.status == "done" and event.attempts == 1
        assert event.processed_at is not None
    assert not (spool / f"{upload_id}.zip").exists()
    engine.dispose()
