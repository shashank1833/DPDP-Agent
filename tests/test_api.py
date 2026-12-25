import io
import stat
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session as DbSession

from app.main import create_app
from tests.conftest import migrate_database

PASSWORD = "a-very-long-test-password"


@pytest.fixture
def client(tmp_path):
    url = URL.create("sqlite", database=str(tmp_path / "test.db")).render_as_string(hide_password=False)
    migrate_database(url)
    app = create_app(url, scan_spool_dir=tmp_path / "scan_jobs")
    with TestClient(app, base_url="https://testserver") as test_client:
        yield test_client


def make_zip(entries: dict[str, str]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return stream.getvalue()


def register(client, email="owner@example.test"):
    response = client.post("/api/auth/register", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return response.json()


def csrf_headers(client):
    token = client.cookies.get("dpdp_csrf", "")
    return {"X-CSRF-Token": token}


def _stub_sandbox_scan(spool_dir, upload_id, *, abort=None, config=None):
    import tempfile
    from pathlib import Path

    from app.sandbox import PermanentScanError
    from app.sandbox_runner import ArchiveValidationError, extract_zip_safely
    from app.scanner import scan_directory

    zip_path = Path(spool_dir) / f"{upload_id}.zip"
    if not zip_path.is_file():
        raise PermanentScanError("The scan upload is missing.")
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir) / "source"
        root.mkdir()
        try:
            extract_zip_safely(zip_path, root)
        except ArchiveValidationError as exc:
            raise PermanentScanError(str(exc)) from exc
        return scan_directory(root)


def finish_scan(client, scan_id):
    from unittest.mock import patch

    import app.worker as worker

    with patch.object(worker, "run_sandbox_scan", _stub_sandbox_scan):
        worker.process_one(client.app.state.session_factory, client.app.state.scan_spool_dir)
    return client.get(f"/api/scans/{scan_id}")


def test_home_and_health(client):
    assert client.get("/api/health").json() == {"status": "ok", "mode": "local-source-scan"}
    assert client.get("/").status_code == 404


def test_register_login_me_and_logout_use_secure_cookies_and_csrf(client):
    reg = client.post("/api/auth/register", json={"email": "  Owner@Example.Test ", "password": PASSWORD})
    assert reg.status_code == 200
    data = reg.json()
    assert data["user"]["email"] == "owner@example.test"
    assert "access_token" not in data

    set_cookies = reg.headers.get_list("set-cookie")
    session_cookie = next(item for item in set_cookies if item.startswith("dpdp_session="))
    csrf_cookie = next(item for item in set_cookies if item.startswith("dpdp_csrf="))
    assert "HttpOnly" in session_cookie
    assert "Secure" in session_cookie
    assert "SameSite=lax" in session_cookie
    assert "HttpOnly" not in csrf_cookie
    assert "Secure" in csrf_cookie
    assert "SameSite=lax" in csrf_cookie

    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == 403

    login = client.post("/api/auth/login", json={"email": "OWNER@example.test", "password": PASSWORD})
    assert login.status_code == 200
    assert "access_token" not in login.json()
    assert client.post("/api/auth/logout", headers=csrf_headers(client)).status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_auth_rejects_duplicates_bad_password_and_short_password(client):
    register(client)
    assert client.post("/api/auth/register", json={"email": "owner@example.test", "password": PASSWORD}).status_code == 409
    assert client.post("/api/auth/login", json={"email": "owner@example.test", "password": "wrong-password-123"}).status_code == 401
    assert client.post("/api/auth/register", json={"email": "other@example.test", "password": "short"}).status_code == 422


def test_registration_throttles_by_source_ip_with_generic_backoff(client):
    for index in range(5):
        response = client.post("/api/auth/register", json={
            "email": f"new-{index}@example.test", "password": PASSWORD,
        })
        assert response.status_code == 200
    limited = client.post("/api/auth/register", json={
        "email": "another@example.test", "password": PASSWORD,
    })
    assert limited.status_code == 429
    assert limited.json()["detail"] == "Unable to process this request right now. Try again later."
    assert limited.headers["retry-after"] == "900"


def test_login_throttles_by_account_and_ip(client):
    register(client, "throttle@example.test")
    for _ in range(5):
        response = client.post("/api/auth/login", json={
            "email": "throttle@example.test", "password": "wrong-password-123",
        })
        assert response.status_code == 401
        assert response.json()["detail"] == "Email or password is incorrect."
    limited = client.post("/api/auth/login", json={
        "email": "throttle@example.test", "password": PASSWORD,
    })
    assert limited.status_code == 429
    assert limited.json()["detail"] == "Email or password is incorrect."
    assert limited.headers["retry-after"] == "900"


def test_login_account_limit_applies_across_source_ips(client):
    register(client, "account-limit@example.test")
    with TestClient(client.app, client=("203.0.113.10", 1000)) as remote:
        for _ in range(5):
            response = remote.post("/api/auth/login", json={
                "email": "account-limit@example.test", "password": "wrong-password-123",
            })
            assert response.status_code == 401
    with TestClient(client.app, client=("203.0.113.11", 1001)) as remote:
        limited = remote.post("/api/auth/login", json={
            "email": "account-limit@example.test", "password": PASSWORD,
        })
    assert limited.status_code == 429


def test_login_ip_limit_applies_across_accounts(client):
    register(client, "valid-ip-limit@example.test")
    for index in range(5):
        response = client.post("/api/auth/login", json={
            "email": f"unknown-{index}@example.test", "password": "wrong-password-123",
        })
        assert response.status_code == 401
    limited = client.post("/api/auth/login", json={
        "email": "valid-ip-limit@example.test", "password": PASSWORD,
    })
    assert limited.status_code == 429


def test_successful_login_clears_account_and_returns_ip_reservation(client):
    from app.db import AuthThrottle
    from app.main import _throttle_keys

    email = "release-reservation@example.test"
    register(client, email)
    for _ in range(2):
        assert client.post("/api/auth/login", json={
            "email": email, "password": "wrong-password-123",
        }).status_code == 401
    assert client.post("/api/auth/login", json={"email": email, "password": PASSWORD}).status_code == 200
    account_key, ip_key = _throttle_keys("login", email, "testclient")
    with client.app.state.session_factory() as db:
        account = db.get(AuthThrottle, account_key)
        ip = db.get(AuthThrottle, ip_key)
        assert account is not None and account.attempts == 0 and account.block_level == 0
        assert ip is not None and ip.attempts == 2


def test_retry_after_reports_remaining_block_time(client):
    from app.main import _throttle_keys
    from app.db import AuthThrottle

    register(client, "retry-after@example.test")
    account_key = _throttle_keys("login", "retry-after@example.test", "testclient")[0]
    until = datetime.now(timezone.utc) + timedelta(minutes=30)
    with client.app.state.session_factory() as db:
        db.add(AuthThrottle(scope_key=account_key, attempts=5,
                            window_started_at=datetime.now(timezone.utc),
                            blocked_until=until, block_level=1))
        db.commit()
    response = client.post("/api/auth/login", json={
        "email": "retry-after@example.test", "password": PASSWORD,
    })
    assert response.status_code == 429
    assert int(response.headers["retry-after"]) in range(1798, 1801)


def test_quiet_period_resets_ip_backoff_and_prunes_stale_rows(client):
    from app.db import AuthThrottle
    from app.main import _purge_stale_auth_throttles, _throttle_keys

    email = "quiet-reset@example.test"
    register(client, email)
    now = datetime.now(timezone.utc)
    ip_key = _throttle_keys("login", email, "testclient")[1]
    with client.app.state.session_factory() as db:
        db.add(AuthThrottle(scope_key=ip_key, attempts=5,
                            window_started_at=now - timedelta(hours=25),
                            blocked_until=now - timedelta(hours=1), block_level=4))
        db.add(AuthThrottle(scope_key="stale-auth-throttle-row", attempts=1,
                            window_started_at=now - timedelta(hours=25), block_level=3))
        db.commit()
    response = client.post("/api/auth/login", json={"email": email, "password": "wrong-password-123"})
    assert response.status_code == 401
    with client.app.state.session_factory() as db:
        _purge_stale_auth_throttles(db, datetime.now(timezone.utc))
        row = db.get(AuthThrottle, ip_key)
        assert row is not None and row.block_level == 0 and row.attempts == 1
        assert db.get(AuthThrottle, "stale-auth-throttle-row") is None


def test_forwarded_ip_is_used_only_from_configured_proxy(monkeypatch):
    from starlette.requests import Request
    from app.main import _client_ip

    monkeypatch.setenv("DPDP_TRUSTED_PROXY_IPS", "10.0.0.0/8")

    def request(peer, forwarded):
        headers = [(b"x-forwarded-for", forwarded.encode())]
        return Request({"type": "http", "method": "POST", "path": "/", "headers": headers,
                        "client": (peer, 1234), "server": ("test", 80), "scheme": "http"})

    assert _client_ip(request("198.51.100.8", "203.0.113.4")) == "198.51.100.8"
    assert _client_ip(request("10.0.0.7", "203.0.113.4, 10.0.0.6")) == "203.0.113.4"


def test_expired_session_is_rejected(client):
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select
    from app.db import Session

    register(client)
    factory = client.app.state.session_factory
    with factory() as db:
        session = db.scalar(select(Session))
        session.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()

    assert client.get("/api/auth/me").status_code == 401


def test_scan_requires_auth(client):
    archive = make_zip({"src/profile.py": "email = value"})
    assert client.post("/api/scans", files={"file": ("source.zip", archive)}).status_code == 401
    assert client.get("/api/scans").status_code == 401


def test_scan_review_history_and_user_isolation(client):
    register(client)
    headers = csrf_headers(client)
    archive = make_zip({"src/profile.py": 'email = "private@example.test"\nlogger.info(email)\n'})
    assert client.post("/api/scans", files={"file": ("source.zip", archive)}).status_code == 403
    response = client.post("/api/scans", headers=headers, files={"file": ("source.zip", archive)})
    assert response.status_code == 202, response.text
    queued = response.json()
    assert queued["status"] == "queued"
    scan = finish_scan(client, queued["id"]).json()
    assert scan["status"] == "complete"
    assert scan["finding_count"] >= 2
    assert scan["notice_count"] == 0
    assert "private@example.test" not in response.text
    finding_id = scan["findings"][0]["id"]
    assert client.patch(f"/api/scans/{scan['id']}/findings",
                        json={"finding_id": finding_id, "status": "confirmed", "note": "no csrf"}).status_code == 403
    review = client.patch(f"/api/scans/{scan['id']}/findings", headers=headers,
                          json={"finding_id": finding_id, "status": "confirmed", "note": "Checked with app owner"})
    assert review.status_code == 200
    assert next(f for f in review.json()["findings"] if f["id"] == finding_id)["review_note"] == "Checked with app owner"
    assert client.get("/api/scans").json()[0]["id"] == scan["id"]

    with TestClient(client.app, base_url="https://testserver") as other_client:
        register(other_client, "other@example.test")
        other_headers = csrf_headers(other_client)
        assert other_client.get("/api/scans").json() == []
        assert other_client.get(f"/api/scans/{scan['id']}").status_code == 404
        assert other_client.patch(f"/api/scans/{scan['id']}/findings", headers=other_headers,
                                  json={"finding_id": finding_id, "status": "confirmed", "note": "no"}).status_code == 404
        assert other_client.delete(f"/api/scans/{scan['id']}", headers=other_headers).status_code == 404

    assert client.delete(f"/api/scans/{scan['id']}").status_code == 403
    assert client.delete(f"/api/scans/{scan['id']}", headers=headers).status_code == 204
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404


def test_skipped_findings_are_reported_as_notices_not_findings(client):
    from app.db import Scan

    register(client)
    headers = csrf_headers(client)
    archive = make_zip({"src/profile.py": "email = value\n"})
    queued = client.post("/api/scans", headers=headers, files={"file": ("source.zip", archive)}).json()
    with client.app.state.session_factory() as db:
        record = db.get(Scan, queued["id"])
        record.status = "complete"
        record.findings = [
            {
                "id": "personal_data_field:src/profile.py:1",
                "rule": "personal_data_field",
                "title": "Potential personal-data field",
                "severity": "medium",
                "file": "src/profile.py",
                "line": 1,
                "explanation": "Review this field.",
                "status": "needs_review",
            },
            {
                "id": "scanner_skipped_findings:summary:1",
                "rule": "scanner_skipped_findings",
                "title": "2 finding(s) skipped due to path length limit",
                "severity": "low",
                "file": "(scan-summary)",
                "line": 1,
                "explanation": "Skipped 2 finding(s) over path length limit.",
                "status": "needs_review",
            },
        ]
        db.commit()

    detail = client.get(f"/api/scans/{queued['id']}").json()
    assert detail["finding_count"] == 1
    assert detail["notice_count"] == 1
    assert len(detail["findings"]) == 1
    assert len(detail["notices"]) == 1
    assert detail["notices"][0]["rule"] == "scanner_skipped_findings"
    listed = client.get("/api/scans").json()[0]
    assert listed["finding_count"] == 1
    assert listed["notice_count"] == 1
    assert client.patch(
        f"/api/scans/{queued['id']}/findings",
        headers=headers,
        json={"finding_id": "scanner_skipped_findings:summary:1", "status": "confirmed", "note": "nope"},
    ).status_code == 404


def test_scanner_unavailable_sets_waiting_flag_on_queued_scan(client):
    from app.db import Scan

    register(client)
    headers = csrf_headers(client)
    archive = make_zip({"src/profile.py": "email = value\n"})
    queued = client.post("/api/scans", headers=headers, files={"file": ("source.zip", archive)}).json()
    with client.app.state.session_factory() as db:
        record = db.get(Scan, queued["id"])
        record.status = "queued"
        record.error = "Scanner is temporarily unavailable; waiting to retry."
        db.commit()

    detail = client.get(f"/api/scans/{queued['id']}").json()
    assert detail["status"] == "queued"
    assert detail["scanner_waiting"] is True
    assert "temporarily unavailable" in detail["status_message"].lower()
    assert detail["error"] is None
    listed = client.get("/api/scans").json()[0]
    assert listed["scanner_waiting"] is True


def test_delete_scan_cancels_outbox_removes_upload_and_never_reuses_id(client):
    from app.db import Outbox

    register(client)
    headers = csrf_headers(client)
    archive = make_zip({"src/profile.py": "email = value"})
    queued = client.post("/api/scans", headers=headers, files={"file": ("source.zip", archive)}).json()
    scan_id = queued["id"]
    with client.app.state.session_factory() as db:
        event = db.scalar(select(Outbox))
        upload_id = event.payload["upload_id"]
        upload_path = client.app.state.scan_spool_dir / f"{upload_id}.zip"

    assert upload_path.exists()
    assert client.delete(f"/api/scans/{scan_id}", headers=headers).status_code == 204
    with client.app.state.session_factory() as db:
        event = db.scalar(select(Outbox))
        assert event.status == "cancelled"
    assert not upload_path.exists()

    second = client.post("/api/scans", headers=headers, files={"file": ("source.zip", archive)}).json()
    assert second["id"] > scan_id


def test_outbox_event_is_bound_to_scan_user_and_upload(client):
    from app.db import Outbox

    owner = register(client)
    queued = client.post("/api/scans", headers=csrf_headers(client),
                         files={"file": ("source.zip", make_zip({"src/a.py": "email = value"}))}).json()
    with client.app.state.session_factory() as db:
        event = db.scalar(select(Outbox))
        assert event.scan_id == queued["id"]
        assert event.user_id == owner["user"]["id"]
        assert event.upload_id == event.payload["upload_id"]


def test_existing_sqlite_scan_table_is_upgraded_to_never_reuse_ids(tmp_path):
    from app.db import Scan

    database_path = tmp_path / "legacy-scan.db"
    engine = create_engine(f"sqlite:///{database_path}")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(320) NOT NULL, "
            "password_hash VARCHAR(256) NOT NULL, created_at DATETIME NOT NULL)"
        )
        connection.exec_driver_sql(
            "CREATE TABLE scans (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, filename VARCHAR(255) NOT NULL, "
            "created_at DATETIME NOT NULL, status VARCHAR(32) NOT NULL, error TEXT, findings JSON NOT NULL, "
            "FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)"
        )
        connection.exec_driver_sql(
            "INSERT INTO users VALUES (1, 'legacy@example.test', 'test', '2026-01-01 00:00:00')"
        )
        connection.exec_driver_sql(
            "INSERT INTO scans VALUES (41, 1, 'legacy.zip', '2026-01-01 00:00:00', 'complete', NULL, '[]')"
        )
    engine.dispose()

    migrate_database(f"sqlite:///{database_path}")
    app = create_app(f"sqlite:///{database_path}", scan_spool_dir=tmp_path / "spool")
    with TestClient(app):
        with app.state.session_factory() as db:
            from app.db import Organisation

            org = db.scalar(select(Organisation).where(Organisation.personal_owner_user_id == 1))
            db.delete(db.get(Scan, 41))
            db.commit()
            next_scan = Scan(user_id=1, org_id=org.id, filename="new.zip", status="queued", findings=[])
            db.add(next_scan)
            db.commit()
            assert next_scan.id > 41
        with app.state.session_factory() as db:
            ddl = db.connection().exec_driver_sql(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'"
            ).scalar_one()
        assert "AUTOINCREMENT" in ddl.upper()


def test_upgrade_backfills_legacy_queued_scan_payload_user_and_completes(tmp_path, monkeypatch):
    import app.worker as worker
    from app.db import Outbox, Scan
    from app.worker import process_one

    database_path = tmp_path / "legacy-queued.db"
    spool = tmp_path / "legacy-spool"
    spool.mkdir()
    upload_id = uuid.uuid4().hex
    archive = make_zip({"src/profile.py": "email = value\n"})
    (spool / f"{upload_id}.zip").write_bytes(archive)

    engine = create_engine(f"sqlite:///{database_path}")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(320) NOT NULL, "
            "password_hash VARCHAR(256) NOT NULL, created_at DATETIME NOT NULL)"
        )
        connection.exec_driver_sql(
            "CREATE TABLE scans (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, filename VARCHAR(255) NOT NULL, "
            "created_at DATETIME NOT NULL, status VARCHAR(32) NOT NULL, error TEXT, findings JSON NOT NULL, "
            "FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)"
        )
        connection.exec_driver_sql(
            "CREATE TABLE outbox (id INTEGER PRIMARY KEY, event_type VARCHAR(100) NOT NULL, payload JSON NOT NULL, "
            "created_at DATETIME NOT NULL, processed_at DATETIME, attempts INTEGER NOT NULL, status VARCHAR(16) NOT NULL, "
            "available_at DATETIME NOT NULL, claim_token VARCHAR(64), lease_expires_at DATETIME, finished_at DATETIME)"
        )
        connection.exec_driver_sql(
            "INSERT INTO users VALUES (7, 'legacy-queue@example.test', 'test', '2026-01-01 00:00:00')"
        )
        connection.exec_driver_sql(
            "INSERT INTO scans VALUES (41, 7, 'legacy.zip', '2026-01-01 00:00:00', 'queued', NULL, '[]')"
        )
        connection.exec_driver_sql(
            "INSERT INTO outbox (id, event_type, payload, created_at, attempts, status, available_at) "
            f"VALUES (19, 'scan.requested', '{{\"scan_id\": 41, \"upload_id\": \"{upload_id}\"}}', "
            "'2026-01-01 00:00:00', 0, 'pending', '2026-01-01 00:00:00')"
        )
    engine.dispose()

    monkeypatch.setattr(worker, "run_sandbox_scan", _stub_sandbox_scan)
    migrate_database(f"sqlite:///{database_path}")
    app = create_app(f"sqlite:///{database_path}", scan_spool_dir=spool)
    with TestClient(app):
        assert process_one(app.state.session_factory, spool) is True
        with app.state.session_factory() as db:
            event = db.get(Outbox, 19)
            scan = db.get(Scan, 41)
            assert event.payload["user_id"] == 7
            assert event.user_id == 7 and event.scan_id == 41 and event.upload_id == upload_id
            assert event.status == "done"
            assert scan.status == "complete"
    assert not (spool / f"{upload_id}.zip").exists()


def test_delete_scan_while_worker_is_scanning_discards_results(client, monkeypatch):
    import threading

    import app.worker as worker
    from app.db import Outbox

    owner = register(client)
    headers = csrf_headers(client)
    archive = make_zip({"src/profile.py": "email = value"})
    queued = client.post("/api/scans", headers=headers, files={"file": ("source.zip", archive)}).json()
    entered = threading.Event()
    release = threading.Event()

    def slow_scan(spool_dir, upload_id, *, abort=None, config=None):
        entered.set()
        assert release.wait(3)
        return [{"id": "should-not-publish"}]

    monkeypatch.setattr(worker, "run_sandbox_scan", slow_scan)
    process = threading.Thread(target=worker.process_one,
                               args=(client.app.state.session_factory, client.app.state.scan_spool_dir))
    process.start()
    assert entered.wait(3)
    assert client.delete(f"/api/scans/{queued['id']}", headers=headers).status_code == 204
    release.set()
    process.join(3)
    assert not process.is_alive()

    assert client.get(f"/api/scans/{queued['id']}", headers=headers).status_code == 404
    with client.app.state.session_factory() as db:
        event = db.scalar(select(Outbox))
        assert event.status == "cancelled"
        assert event.claim_token is None


def test_scan_rejects_invalid_and_malicious_archives(client):
    owner = register(client)
    headers = csrf_headers(client)
    assert client.post("/api/scans", headers=headers, files={"file": ("source.txt", b"hello")}).status_code == 400
    assert client.post("/api/scans", headers=headers, files={"file": ("source.zip", b"not zip")}).status_code == 400
    traversal = make_zip({"../outside.py": "email = value"})
    assert client.post("/api/scans", headers=headers, files={"file": ("source.zip", traversal)}).status_code == 400

    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        info = zipfile.ZipInfo("link.py")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "../outside.py")
    assert client.post("/api/scans", headers=headers, files={"file": ("source.zip", stream.getvalue())}).status_code == 400


def test_scan_enforces_archive_entry_and_expanded_limits(client, monkeypatch):
    import app.main as main_module

    owner = register(client)
    headers = csrf_headers(client)
    monkeypatch.setattr(main_module, "MAX_ARCHIVE_FILES", 1)
    two_files = make_zip({"one.py": "email = value", "two.py": "phone = value"})
    assert client.post("/api/scans", headers=headers, files={"file": ("source.zip", two_files)}).status_code == 413
    monkeypatch.setattr(main_module, "MAX_ARCHIVE_FILES", 3000)
    monkeypatch.setattr(main_module, "MAX_EXTRACTED_BYTES", 5)
    expanded = make_zip({"one.py": "email = value"})
    assert client.post("/api/scans", headers=headers, files={"file": ("source.zip", expanded)}).status_code == 413


def test_scan_enforces_upload_byte_limit(client, monkeypatch):
    import app.main as main_module

    owner = register(client)
    monkeypatch.setattr(main_module, "MAX_UPLOAD_BYTES", 5)
    assert client.post("/api/scans", headers=csrf_headers(client),
                       files={"file": ("source.zip", b"x" * 6)}).status_code == 413


def test_commit_failure_checks_new_session_before_upload_cleanup(client):
    from app.db import Outbox, Scan

    owner = register(client)
    archive = make_zip({"src/profile.py": "email = value"})

    def fail_before_commit(session):
        raise RuntimeError("simulated commit failure")

    event.listen(DbSession, "before_commit", fail_before_commit)
    try:
        with pytest.raises(RuntimeError, match="simulated commit failure"):
            client.post("/api/scans", headers=csrf_headers(client),
                        files={"file": ("source.zip", archive)})
    finally:
        event.remove(DbSession, "before_commit", fail_before_commit)

    with client.app.state.session_factory() as db:
        assert db.scalar(select(Scan)) is None
        assert db.scalar(select(Outbox)) is None
    assert list(client.app.state.scan_spool_dir.glob("*.zip")) == []


def test_commit_that_raises_after_persisting_preserves_upload(client):
    from app.db import Outbox, Scan

    owner = register(client)
    archive = make_zip({"src/profile.py": "email = value"})

    def fail_after_commit(session):
        raise RuntimeError("simulated lost commit acknowledgement")

    event.listen(DbSession, "after_commit", fail_after_commit)
    try:
        with pytest.raises(RuntimeError, match="simulated lost commit acknowledgement"):
            client.post("/api/scans", headers=csrf_headers(client),
                        files={"file": ("source.zip", archive)})
    finally:
        event.remove(DbSession, "after_commit", fail_after_commit)

    with client.app.state.session_factory() as db:
        scan = db.scalar(select(Scan))
        outbox = db.scalar(select(Outbox))
        assert scan is not None and outbox is not None
        upload_id = outbox.payload["upload_id"]
    assert (client.app.state.scan_spool_dir / f"{upload_id}.zip").exists()


def test_refresh_failure_after_commit_does_not_delete_upload(client, monkeypatch):
    from app.db import Outbox, Scan

    owner = register(client)
    archive = make_zip({"src/profile.py": "email = value"})

    def fail_refresh(self, instance, attribute_names=None, with_for_update=None):
        raise RuntimeError("simulated refresh failure")

    monkeypatch.setattr(DbSession, "refresh", fail_refresh)
    with pytest.raises(RuntimeError, match="simulated refresh failure"):
        client.post("/api/scans", headers=csrf_headers(client),
                    files={"file": ("source.zip", archive)})

    with client.app.state.session_factory() as db:
        scan = db.scalar(select(Scan))
        outbox = db.scalar(select(Outbox))
        assert scan is not None and outbox is not None
        upload_id = outbox.payload["upload_id"]
    assert (client.app.state.scan_spool_dir / f"{upload_id}.zip").exists()


def test_review_validates_status_and_note_limit(client):
    owner = register(client)
    archive = make_zip({"src/profile.py": "email = value"})
    queued = client.post("/api/scans", headers=csrf_headers(client), files={"file": ("source.zip", archive)}).json()
    scan = finish_scan(client, queued["id"]).json()
    finding_id = scan["findings"][0]["id"]
    invalid = client.patch(f"/api/scans/{scan['id']}/findings", headers=csrf_headers(client),
                           json={"finding_id": finding_id, "status": "approved", "note": "x"})
    assert invalid.status_code == 422
    too_long = client.patch(f"/api/scans/{scan['id']}/findings", headers=csrf_headers(client),
                            json={"finding_id": finding_id, "status": "confirmed", "note": "x" * 1001})
    assert too_long.status_code == 422
