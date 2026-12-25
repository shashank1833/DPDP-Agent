import io
import logging
import os
import stat
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

import app.sandbox as sandbox
import app.worker as worker
from app.db import Base, Outbox, Scan, User, make_engine, make_session_factory, upgrade_outbox_schema


@pytest.fixture
def worker_env(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'worker.db'}")
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    spool = tmp_path / "spool"
    spool.mkdir()
    with factory() as db:
        user = User(email="worker@example.test", password_hash="test")
        db.add(user)
        db.flush()
        user_id = user.id
        db.commit()
    yield factory, spool, user_id
    engine.dispose()


def queue_scan(factory: sessionmaker, spool, user_id: int, content: str = "email = value"):
    upload_id = "a" * 32
    archive_path = spool / f"{upload_id}.zip"
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("src/profile.py", content)
    archive_path.write_bytes(stream.getvalue())
    with factory() as db:
        scan = Scan(user_id=user_id, filename="source.zip", status="queued", findings=[])
        db.add(scan)
        db.flush()
        event = Outbox(event_type="scan.requested", scan_id=scan.id, user_id=user_id, upload_id=upload_id,
                       payload={"scan_id": scan.id, "user_id": user_id, "upload_id": upload_id})
        db.add(event)
        db.commit()
        return scan.id, event.id, archive_path


def event_for(factory, event_id):
    with factory() as db:
        return db.get(Outbox, event_id)


def scan_for(factory, scan_id):
    with factory() as db:
        return db.get(Scan, scan_id)


def test_two_concurrent_workers_only_one_claims_and_scans(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, _ = queue_scan(factory, spool, user_id)
    entered = threading.Event()
    release = threading.Event()
    calls = []

    def blocking_scan(spool_dir, upload_id, *, abort=None, config=None):
        calls.append(1)
        entered.set()
        assert release.wait(3)
        return [{"id": "synthetic", "rule": "test"}]

    monkeypatch.setattr(worker, "run_sandbox_scan", blocking_scan)
    first = threading.Thread(target=worker.process_one, args=(factory, spool))
    first.start()
    assert entered.wait(3)
    assert worker.process_one(factory, spool) is False
    release.set()
    first.join(3)

    assert not first.is_alive()
    assert len(calls) == 1
    assert event_for(factory, event_id).status == "done"
    assert scan_for(factory, scan_id).status == "complete"


def test_lease_is_renewed_during_a_long_scan(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    _, event_id, _ = queue_scan(factory, spool, user_id)
    monkeypatch.setattr(worker, "LEASE_SECONDS", 0.3)
    monkeypatch.setattr(worker, "HEARTBEAT_SECONDS", 0.03)
    entered = threading.Event()
    release = threading.Event()

    def blocking_scan(spool_dir, upload_id, *, abort=None, config=None):
        entered.set()
        assert release.wait(2)
        return []

    monkeypatch.setattr(worker, "run_sandbox_scan", blocking_scan)
    process = threading.Thread(target=worker.process_one, args=(factory, spool))
    process.start()
    assert entered.wait(2)
    with factory() as db:
        event = db.get(Outbox, event_id)
        original_expiry = event.lease_expires_at
    time.sleep(0.12)
    with factory() as db:
        event = db.get(Outbox, event_id)
        assert event.lease_expires_at > original_expiry
    release.set()
    process.join(2)
    assert not process.is_alive()


def test_stale_claim_token_cannot_commit_results(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, upload_path = queue_scan(factory, spool, user_id)
    base_time = datetime.now(timezone.utc)
    clock = [base_time]
    monkeypatch.setattr(worker, "_utcnow", lambda: clock[0])
    old_claim = worker._claim_one(factory)
    assert old_claim is not None
    clock[0] = base_time + timedelta(seconds=worker.LEASE_SECONDS + 1)
    current_claim = worker._claim_one(factory)
    assert current_claim is not None and current_claim.token != old_claim.token

    assert worker._finish_success(factory, old_claim, [{"id": "stale"}]) is False
    assert scan_for(factory, scan_id).status == "queued"
    assert worker._finish_success(factory, current_claim, [{"id": "current"}]) is True
    assert scan_for(factory, scan_id).findings == [{"id": "current"}]
    assert event_for(factory, event_id).status == "done"
    assert upload_path.exists()  # Caller removes only after its successful state commit.


def test_worker_that_loses_lease_aborts_sandbox_and_does_not_publish(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, _ = queue_scan(factory, spool, user_id)
    monkeypatch.setattr(worker, "HEARTBEAT_SECONDS", 0.02)
    entered = threading.Event()
    saw_abort = threading.Event()

    def blocked_scan(spool_dir, upload_id, *, abort=None, config=None):
        entered.set()
        assert abort is not None and abort.wait(3)
        saw_abort.set()
        raise sandbox.SandboxAbortedError("lease lost")

    monkeypatch.setattr(worker, "run_sandbox_scan", blocked_scan)
    process = threading.Thread(target=worker.process_one, args=(factory, spool))
    process.start()
    assert entered.wait(3)
    with factory() as db:
        event = db.get(Outbox, event_id)
        event.claim_token = "replacement-owner"
        db.commit()
    process.join(3)
    assert not process.is_alive()
    assert saw_abort.is_set()

    assert scan_for(factory, scan_id).findings == []
    assert scan_for(factory, scan_id).status == "scanning"
    assert event_for(factory, event_id).claim_token == "replacement-owner"


def test_expired_claim_cannot_publish_even_before_another_worker_reclaims(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, _ = queue_scan(factory, spool, user_id)
    base_time = datetime.now(timezone.utc)
    clock = [base_time]
    monkeypatch.setattr(worker, "_utcnow", lambda: clock[0])
    claim = worker._claim_one(factory)
    assert claim is not None
    clock[0] += timedelta(seconds=worker.LEASE_SECONDS + 1)

    assert worker._finish_success(factory, claim, [{"id": "expired-result"}]) is False
    assert scan_for(factory, scan_id).findings == []
    assert event_for(factory, event_id).status == "processing"


def test_zero_scan_rows_cancels_event_and_discards_results(worker_env):
    factory, spool, user_id = worker_env
    scan_id, event_id, _ = queue_scan(factory, spool, user_id)
    claim = worker._claim_one(factory)
    assert claim is not None
    with factory() as db:
        db.delete(db.get(Scan, scan_id))
        db.commit()

    assert worker._finish_success(factory, claim, [{"id": "orphaned-result"}]) is False
    assert event_for(factory, event_id).status == "cancelled"


def test_expired_event_at_attempt_limit_is_dead_without_running(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, _ = queue_scan(factory, spool, user_id)
    base_time = datetime.now(timezone.utc)
    calls = []
    with factory() as db:
        event = db.get(Outbox, event_id)
        event.status = "processing"
        event.claim_token = "expired-owner"
        event.lease_expires_at = base_time - timedelta(seconds=1)
        event.available_at = base_time - timedelta(seconds=1)
        event.attempts = worker.MAX_ATTEMPTS
        db.commit()
    monkeypatch.setattr(worker, "_utcnow", lambda: base_time)
    monkeypatch.setattr(worker, "run_sandbox_scan", lambda *a, **kw: calls.append(1) or [])

    assert worker.process_one(factory, spool) is True
    assert calls == []
    assert event_for(factory, event_id).status == "dead"
    assert scan_for(factory, scan_id).status == "failed"


def test_claim_database_error_is_logged(worker_env, monkeypatch, caplog):
    factory, spool, _ = worker_env
    error = OperationalError("claim", {}, RuntimeError("db unavailable"))
    monkeypatch.setattr(worker, "_claim_one", lambda _factory: (_ for _ in ()).throw(error))
    with caplog.at_level(logging.ERROR, logger="app.worker"):
        assert worker.process_one(factory, spool) is False
    assert "outbox claim failed" in caplog.text


def test_worker_killed_mid_scan_is_reclaimed_after_lease_expires(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, upload_path = queue_scan(factory, spool, user_id)
    base_time = datetime.now(timezone.utc)
    clock = [base_time]
    monkeypatch.setattr(worker, "_utcnow", lambda: clock[0])

    def killed_scan(spool_dir, upload_id, *, abort=None, config=None):
        raise SystemExit("simulated worker death")

    monkeypatch.setattr(worker, "run_sandbox_scan", killed_scan)
    with pytest.raises(SystemExit, match="simulated worker death"):
        worker.process_one(factory, spool)
    assert event_for(factory, event_id).status == "processing"
    assert upload_path.exists()

    clock[0] = base_time + timedelta(seconds=worker.LEASE_SECONDS + 1)
    monkeypatch.setattr(worker, "run_sandbox_scan", lambda *a, **kw: [{"id": "recovered"}])
    assert worker.process_one(factory, spool) is True
    assert event_for(factory, event_id).status == "done"
    assert scan_for(factory, scan_id).status == "complete"
    assert not upload_path.exists()


def test_docker_unavailable_is_retryable_and_never_scans_on_host(worker_env, monkeypatch, caplog):
    factory, spool, user_id = worker_env
    scan_id, event_id, upload_path = queue_scan(factory, spool, user_id)
    host_called = []

    import app.scanner as scanner

    monkeypatch.setattr(scanner, "scan_directory", lambda root: host_called.append(1) or [])
    monkeypatch.setenv("DPDP_DOCKER_BIN", "nonexistent-docker-binary-for-dpdp-test")

    with caplog.at_level(logging.WARNING, logger="app.worker"):
        assert worker.process_one(factory, spool) is True
    assert host_called == []
    assert event_for(factory, event_id).status == "pending"
    assert event_for(factory, event_id).attempts == 0
    assert scan_for(factory, scan_id).status == "queued"
    assert upload_path.exists()
    assert "sandbox unavailable" in caplog.text.lower()


def test_docker_unavailable_backs_off_up_to_five_minutes_without_exhausting_attempts(worker_env, monkeypatch, caplog):
    factory, spool, user_id = worker_env
    scan_id, event_id, _ = queue_scan(factory, spool, user_id)
    clock = [datetime.now(timezone.utc)]
    monkeypatch.setattr(worker, "_utcnow", lambda: clock[0])
    monkeypatch.setattr(
        worker,
        "run_sandbox_scan",
        lambda *a, **kw: (_ for _ in ()).throw(sandbox.SandboxUnavailableError("docker daemon down")),
    )

    observed_delays = []
    with caplog.at_level(logging.WARNING, logger="app.worker"):
        for _ in range(6):
            before = clock[0]
            assert worker.process_one(factory, spool) is True
            event = event_for(factory, event_id)
            assert event.status == "pending"
            assert event.attempts == 0
            assert scan_for(factory, scan_id).status == "queued"
            delay = (worker._aware_utc(event.available_at) - before).total_seconds()
            observed_delays.append(delay)
            clock[0] = worker._aware_utc(event.available_at) + timedelta(seconds=1)

    assert observed_delays[0] >= 1
    assert observed_delays[-1] == 300
    assert max(observed_delays) <= 300
    assert observed_delays == sorted(observed_delays)
    assert "sandbox unavailable" in caplog.text.lower()


def test_permanent_sandbox_error_fails_immediately_without_retry(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, upload_path = queue_scan(factory, spool, user_id)

    def bad_archive(spool_dir, upload_id, *, abort=None, config=None):
        raise sandbox.PermanentScanError("The scan upload is not a valid ZIP archive.")

    monkeypatch.setattr(worker, "run_sandbox_scan", bad_archive)
    assert worker.process_one(factory, spool) is True
    assert event_for(factory, event_id).status == "dead"
    assert event_for(factory, event_id).attempts == 1
    assert scan_for(factory, scan_id).status == "failed"
    assert upload_path.exists()


def test_temporary_failure_retries_then_succeeds(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, upload_path = queue_scan(factory, spool, user_id)
    base_time = datetime.now(timezone.utc)
    clock = [base_time]
    monkeypatch.setattr(worker, "_utcnow", lambda: clock[0])
    calls = []

    def fail_once(spool_dir, upload_id, *, abort=None, config=None):
        calls.append(1)
        if len(calls) == 1:
            raise sandbox.SandboxExecutionError("temporary scanner failure")
        return [{"id": "retried"}]

    monkeypatch.setattr(worker, "run_sandbox_scan", fail_once)
    assert worker.process_one(factory, spool) is True
    assert event_for(factory, event_id).status == "pending"
    assert scan_for(factory, scan_id).status == "queued"
    assert upload_path.exists()
    assert worker.process_one(factory, spool) is False

    clock[0] = base_time + timedelta(seconds=2)
    assert worker.process_one(factory, spool) is True
    assert event_for(factory, event_id).status == "done"
    assert event_for(factory, event_id).attempts == 2
    assert scan_for(factory, scan_id).status == "complete"
    assert not upload_path.exists()


def test_missing_zip_fails_permanently(worker_env):
    factory, spool, user_id = worker_env
    scan_id, event_id, upload_path = queue_scan(factory, spool, user_id)
    upload_path.unlink()

    assert worker.process_one(factory, spool) is True
    assert event_for(factory, event_id).status == "dead"
    assert event_for(factory, event_id).attempts == 1
    assert scan_for(factory, scan_id).status == "failed"


def test_temporary_failure_becomes_dead_after_three_retries(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, _ = queue_scan(factory, spool, user_id)
    clock = [datetime.now(timezone.utc)]
    monkeypatch.setattr(worker, "_utcnow", lambda: clock[0])
    monkeypatch.setattr(
        worker,
        "run_sandbox_scan",
        lambda *a, **kw: (_ for _ in ()).throw(sandbox.SandboxExecutionError("transient")),
    )

    for backoff in (0, 2, 6, 16):
        clock[0] += timedelta(seconds=backoff)
        assert worker.process_one(factory, spool) is True

    assert event_for(factory, event_id).status == "dead"
    assert event_for(factory, event_id).attempts == worker.MAX_ATTEMPTS
    assert scan_for(factory, scan_id).status == "failed"


def test_cleanup_removes_dead_upload_only_after_retention(worker_env):
    factory, spool, user_id = worker_env
    _, event_id, upload_path = queue_scan(factory, spool, user_id)
    with factory() as db:
        event = db.get(Outbox, event_id)
        event.status = "dead"
        event.finished_at = datetime.now(timezone.utc)
        event.processed_at = event.finished_at
        db.commit()

    old_mtime = (datetime.now(timezone.utc) - timedelta(days=2)).timestamp()
    os.utime(upload_path, (old_mtime, old_mtime))
    worker.cleanup_uploads(factory, spool)
    assert upload_path.exists()
    worker.cleanup_uploads(factory, spool, now=datetime.now(timezone.utc) + worker.DEAD_UPLOAD_RETENTION + timedelta(seconds=1))
    assert not upload_path.exists()


def test_existing_outbox_schema_is_upgraded_idempotently(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE outbox (id INTEGER PRIMARY KEY, event_type VARCHAR(100), payload JSON, "
            "created_at DATETIME, processed_at DATETIME, attempts INTEGER)"
        )
        connection.exec_driver_sql(
            "INSERT INTO outbox (id, event_type, payload, created_at, processed_at, attempts) "
            "VALUES (1, 'scan.requested', '{\"scan_id\": 1}', '2026-01-01 00:00:00', NULL, 0)"
        )
        connection.exec_driver_sql(
            "INSERT INTO outbox (id, event_type, payload, created_at, processed_at, attempts) "
            "VALUES (2, 'scan.requested', '{\"scan_id\": 2}', '2026-01-01 00:00:00', '2026-01-01 00:01:00', 1)"
        )
    upgrade_outbox_schema(engine)
    upgrade_outbox_schema(engine)
    with engine.connect() as connection:
        rows = connection.exec_driver_sql("SELECT id, status, available_at, finished_at FROM outbox ORDER BY id").all()
    assert rows[0][1] == "cancelled" and rows[0][2] is not None
    assert rows[1][1] == "done" and rows[1][3] is not None
    engine.dispose()


def test_old_zip_without_outbox_row_is_cleaned_up(worker_env):
    factory, spool, _ = worker_env
    orphan = spool / f"{'b' * 32}.zip"
    orphan.write_bytes(b"orphan")
    old_mtime = (datetime.now(timezone.utc) - worker.ORPHAN_UPLOAD_RETENTION - timedelta(minutes=1)).timestamp()
    os.utime(orphan, (old_mtime, old_mtime))

    worker.cleanup_uploads(factory, spool)
    assert not orphan.exists()


def test_docker_command_hardens_isolation_and_mounts_only_zip(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    zip_path = spool / f"{'c' * 32}.zip"
    zip_path.write_bytes(b"pk")
    cfg = sandbox.SandboxConfig(worker_id="worker-1", cpus="1", memory="256m", pids_limit=64, tmpfs_size="128m")
    cmd = sandbox._build_docker_run_command(cfg, "dpdp-scan-abc", zip_path)
    joined = " ".join(cmd)

    for required in (
        "--pull=never",
        "--network=none",
        "--user=65534:65534",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ipc=none",
        "--cpus 1",
        "--memory 256m",
        "--memory-swap 256m",
        "--pids-limit 64",
        "--tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m",
        f"type=bind,source={zip_path},target=/input/source.zip,readonly",
    ):
        assert required in joined
    assert "docker.sock" not in joined
    assert f"source={spool},target=" not in joined


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        b"[]",
        b'{"findings":"bad"}',
        b'{"findings":[],"extra":1}',
        b'{"findings":[{"id":"1","rule":"r","title":"t","severity":"critical","file":"a.py","line":1,"explanation":"e","status":"needs_review"}]}',
        b'{"findings":[{"id":"1","rule":"r","title":"t","severity":"high","file":"../etc/passwd","line":1,"explanation":"e","status":"needs_review"}]}',
        b'{"findings":[{"id":"1","rule":"r","title":"t","severity":"high","file":"a.py","line":true,"explanation":"e","status":"needs_review"}]}',
        b'{"findings":[{"id":"1","rule":"r","title":"t","severity":"high","file":"a.py","line":NaN,"explanation":"e","status":"needs_review"}]}',
    ],
)
def test_validate_sandbox_output_rejects_untrusted_payloads(payload):
    with pytest.raises(sandbox.SandboxExecutionError):
        sandbox.validate_sandbox_output(payload, 1024 * 1024)


def test_validate_sandbox_output_rejects_oversized_output():
    with pytest.raises(sandbox.SandboxExecutionError, match="size"):
        sandbox.validate_sandbox_output(b'{"findings":[]}', 5)


def test_validate_sandbox_output_accepts_long_file_path_up_to_limit():
    import json

    long_file = ("a/" * 500) + "file.py"
    assert 400 < len(long_file) <= 1024
    finding_id = f"personal_data_field:{long_file}:1"
    payload = json.dumps({
        "findings": [{
            "id": finding_id,
            "rule": "personal_data_field",
            "title": "Potential personal-data field",
            "severity": "medium",
            "file": long_file,
            "line": 1,
            "explanation": "Review this field.",
            "status": "needs_review",
        }]
    }).encode("utf-8")
    validated = sandbox.validate_sandbox_output(payload, 1024 * 1024)
    assert validated[0]["file"] == long_file


def test_validate_upload_path_rejects_bad_id_and_symlink(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    with pytest.raises(sandbox.PermanentScanError):
        sandbox._validate_upload_path(spool, "../escape")
    target = tmp_path / "outside.zip"
    target.write_bytes(b"pk")
    link = spool / f"{'d' * 32}.zip"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable on this filesystem")
    with pytest.raises(sandbox.PermanentScanError):
        sandbox._validate_upload_path(spool, "d" * 32)


class _FakeProcess:
    def __init__(self, returncode: int, stdout: bytes = b"", stderr: bytes = b"") -> None:
        self.returncode = returncode
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        pass


def test_docker_cli_exit_code_1_with_dead_daemon_is_unavailable(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, upload_path = queue_scan(factory, spool, user_id)

    def fake_run(cmd, **kwargs):
        assert cmd[1:3] == ["image", "inspect"]
        return type("Result", (), {"returncode": 1, "stderr": b"error"})()

    def fake_popen(cmd, **kwargs):
        return _FakeProcess(returncode=1, stderr=b"error")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    monkeypatch.setattr(sandbox.subprocess, "Popen", fake_popen)

    assert worker.process_one(factory, spool) is True
    assert event_for(factory, event_id).status == "pending"
    assert event_for(factory, event_id).attempts == 0
    assert scan_for(factory, scan_id).status == "queued"
    assert upload_path.exists()


def test_daemon_stopping_mid_scan_keeps_scan_queued_without_using_attempt(worker_env, monkeypatch, caplog):
    factory, spool, user_id = worker_env
    scan_id, event_id, upload_path = queue_scan(factory, spool, user_id)
    inspect_calls = []

    def fake_run(cmd, **kwargs):
        if cmd[1:3] == ["image", "inspect"]:
            inspect_calls.append(1)
            # First check (before scan) succeeds; second check (after failure) fails.
            code = 0 if len(inspect_calls) == 1 else 1
            return type("Result", (), {"returncode": code, "stderr": b"generic error"})()
        return type("Result", (), {"returncode": 0, "stderr": b""})()

    def fake_popen(cmd, **kwargs):
        return _FakeProcess(returncode=1, stderr=b"generic error")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    monkeypatch.setattr(sandbox.subprocess, "Popen", fake_popen)

    with caplog.at_level(logging.WARNING, logger="app.worker"):
        assert worker.process_one(factory, spool) is True
    assert len(inspect_calls) == 2
    assert event_for(factory, event_id).status == "pending"
    assert event_for(factory, event_id).attempts == 0
    assert scan_for(factory, scan_id).status == "queued"
    assert upload_path.exists()
    assert "sandbox unavailable" in caplog.text.lower()


def test_unexpected_exit_with_healthy_daemon_still_uses_attempt_limit(worker_env, monkeypatch):
    factory, spool, user_id = worker_env
    scan_id, event_id, _ = queue_scan(factory, spool, user_id)
    inspect_calls = []

    def fake_run(cmd, **kwargs):
        if cmd[1:3] == ["image", "inspect"]:
            inspect_calls.append(1)
        return type("Result", (), {"returncode": 0, "stderr": b""})()

    def fake_popen(cmd, **kwargs):
        return _FakeProcess(returncode=1, stderr=b"scanner crashed")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    monkeypatch.setattr(sandbox.subprocess, "Popen", fake_popen)

    assert worker.process_one(factory, spool) is True
    assert len(inspect_calls) == 2
    assert event_for(factory, event_id).status == "pending"
    assert event_for(factory, event_id).attempts == 1
    assert scan_for(factory, scan_id).status == "queued"
