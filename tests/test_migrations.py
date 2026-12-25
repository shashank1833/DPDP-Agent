"""Alembic migration tests covering fresh DBs, legacy schemas, AUTOINCREMENT, and head checks."""

from __future__ import annotations

import io
import os
import uuid
import zipfile
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.engine import URL

import app.worker as worker
from app.db import Membership, Organisation, Outbox, Scan, User, make_engine, make_session_factory, verify_schema_at_head
from app.main import create_app
from tests.conftest import migrate_database


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buf.getvalue()


def test_fresh_sqlite_migrates_to_head_and_passes_check(tmp_path):
    url = URL.create("sqlite", database=str(tmp_path / "fresh.db")).render_as_string(hide_password=False)
    migrate_database(url)
    engine = make_engine(url)
    try:
        verify_schema_at_head(engine)
        tables = set(inspect(engine).get_table_names())
        for name in ("users", "sessions", "auth_throttles", "organisations", "memberships", "scans", "outbox"):
            assert name in tables
    finally:
        engine.dispose()


def test_api_refuses_to_start_on_unmigrated_database(tmp_path):
    url = URL.create("sqlite", database=str(tmp_path / "empty.db")).render_as_string(hide_password=False)
    app = create_app(url, scan_spool_dir=tmp_path / "spool")
    with pytest.raises(RuntimeError, match="alembic upgrade head"):
        with TestClient(app):
            pass


def test_worker_refuses_to_start_on_outdated_schema(tmp_path, monkeypatch):
    url = URL.create("sqlite", database=str(tmp_path / "old.db")).render_as_string(hide_password=False)
    migrate_database(url, revision="0001_initial_schema")
    monkeypatch.setenv("DPDP_DATABASE_URL", url)
    monkeypatch.setenv("DPDP_SCAN_SPOOL", str(tmp_path / "spool"))
    monkeypatch.setattr("sys.argv", ["worker", "--once"])
    with pytest.raises(RuntimeError, match="alembic upgrade head"):
        worker.main()


def test_sqlite_migration_preserves_autoincrement_and_never_reuses_deleted_id(tmp_path):
    db_path = tmp_path / "seq.db"
    url = URL.create("sqlite", database=str(db_path)).render_as_string(hide_password=False)
    migrate_database(url, revision="0001_initial_schema")

    engine = make_engine(url)
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO users (id, email, password_hash, created_at) VALUES (1, 'a@example.test', 'h', ?)",
            (now,),
        )
        conn.exec_driver_sql(
            "INSERT INTO scans (id, user_id, filename, created_at, status, error, findings) "
            "VALUES (1, 1, 'first.zip', ?, 'complete', NULL, '[]')",
            (now,),
        )
        conn.exec_driver_sql(
            "INSERT INTO scans (id, user_id, filename, created_at, status, error, findings) "
            "VALUES (2, 1, 'second.zip', ?, 'complete', NULL, '[]')",
            (now,),
        )
        # Delete the newest scan before migrating; sqlite_sequence.seq must stay at 2.
        conn.exec_driver_sql("DELETE FROM scans WHERE id = 2")
    engine.dispose()

    migrate_database(url, revision="head")

    engine = make_engine(url)
    try:
        verify_schema_at_head(engine)
        with engine.connect() as conn:
            ddl = conn.exec_driver_sql(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'"
            ).scalar_one()
            assert "AUTOINCREMENT" in ddl.upper()
        factory = make_session_factory(engine)
        with factory() as db:
            org = db.scalar(select(Organisation).where(Organisation.personal_owner_user_id == 1))
            assert org is not None
            new_scan = Scan(user_id=1, org_id=org.id, filename="third.zip", status="queued", findings=[])
            db.add(new_scan)
            db.commit()
            assert new_scan.id == 3
    finally:
        engine.dispose()


def test_pre_leases_legacy_database_migrates_and_completes_queued_scan(tmp_path, monkeypatch):
    """Simulate the earliest schema: no outbox lease cols, no auth_throttles, no CSRF col, no AUTOINCREMENT."""
    db_path = tmp_path / "pre-leases.db"
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = uuid.uuid4().hex
    (spool / f"{upload_id}.zip").write_bytes(_make_zip_bytes({"src/app.py": "email = value\n"}))
    url = URL.create("sqlite", database=str(db_path)).render_as_string(hide_password=False)

    engine = create_engine(url)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(320) NOT NULL, "
            "password_hash VARCHAR(256) NOT NULL, created_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE sessions (token_hash VARCHAR(64) PRIMARY KEY, user_id INTEGER NOT NULL, "
            "expires_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE scans (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, filename VARCHAR(255) NOT NULL, "
            "created_at DATETIME NOT NULL, status VARCHAR(32) NOT NULL, error TEXT, findings JSON NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE outbox (id INTEGER PRIMARY KEY, event_type VARCHAR(100) NOT NULL, payload JSON NOT NULL, "
            "created_at DATETIME NOT NULL, processed_at DATETIME, attempts INTEGER NOT NULL)"
        )
        conn.exec_driver_sql(
            "INSERT INTO users VALUES (7, 'legacy@example.test', 'hash', '2026-01-01 00:00:00')"
        )
        conn.exec_driver_sql(
            "INSERT INTO scans VALUES (41, 7, 'legacy.zip', '2026-01-01 00:00:00', 'queued', NULL, '[]')"
        )
        conn.exec_driver_sql(
            "INSERT INTO outbox VALUES (19, 'scan.requested', "
            f"'{{\"scan_id\": 41, \"upload_id\": \"{upload_id}\"}}', '2026-01-01 00:00:00', NULL, 0)"
        )
    engine.dispose()

    migrate_database(url, revision="head")

    engine = make_engine(url)
    try:
        verify_schema_at_head(engine)
        factory = make_session_factory(engine)
        with factory() as db:
            org = db.scalar(select(Organisation).where(Organisation.personal_owner_user_id == 7))
            assert org is not None
            membership = db.scalar(select(Membership).where(Membership.org_id == org.id, Membership.user_id == 7))
            assert membership is not None and membership.role == "owner"
            scan = db.get(Scan, 41)
            event = db.get(Outbox, 19)
            assert scan.org_id == org.id
            assert event.org_id == org.id
            assert event.user_id == 7
            assert event.payload["user_id"] == 7
            assert event.status == "pending"

        monkeypatch.setattr(
            worker,
            "run_sandbox_scan",
            lambda *a, **kw: [{"id": "personal_data_field:src/app.py:1", "rule": "personal_data_field"}],
        )
        assert worker.process_one(factory, spool) is True
        with factory() as db:
            assert db.get(Scan, 41).status == "complete"
            assert db.get(Outbox, 19).status == "done"
    finally:
        engine.dispose()


def test_pre_auth_throttles_and_pre_csrf_schemas_migrate_without_data_loss(tmp_path):
    # Pre-auth-throttles (has lease cols, missing auth_throttles and sessions.csrf_token_hash).
    url1 = URL.create("sqlite", database=str(tmp_path / "pre-throttle.db")).render_as_string(hide_password=False)
    e1 = create_engine(url1)
    with e1.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(320) NOT NULL, "
            "password_hash VARCHAR(256) NOT NULL, created_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE sessions (token_hash VARCHAR(64) PRIMARY KEY, user_id INTEGER NOT NULL, "
            "expires_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, "
            "filename VARCHAR(255) NOT NULL, created_at DATETIME NOT NULL, status VARCHAR(32) NOT NULL, "
            "error TEXT, findings JSON NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE outbox (id INTEGER PRIMARY KEY, event_type VARCHAR(100) NOT NULL, payload JSON NOT NULL, "
            "scan_id INTEGER, user_id INTEGER, upload_id VARCHAR(32), created_at DATETIME NOT NULL, "
            "processed_at DATETIME, attempts INTEGER NOT NULL, status VARCHAR(16) NOT NULL, "
            "available_at DATETIME NOT NULL, claim_token VARCHAR(64), lease_expires_at DATETIME, finished_at DATETIME)"
        )
        conn.exec_driver_sql("INSERT INTO users VALUES (1, 't@example.test', 'h', '2026-01-01 00:00:00')")
        conn.exec_driver_sql("INSERT INTO scans VALUES (1, 1, 's.zip', '2026-01-01 00:00:00', 'complete', NULL, '[]')")
        conn.exec_driver_sql("INSERT INTO sessions VALUES ('tok', 1, '2027-01-01 00:00:00')")
    e1.dispose()

    migrate_database(url1, revision="head")
    e1 = make_engine(url1)
    try:
        verify_schema_at_head(e1)
        assert "auth_throttles" in set(inspect(e1).get_table_names())
        assert "csrf_token_hash" in {c["name"] for c in inspect(e1).get_columns("sessions")}
        with make_session_factory(e1)() as db:
            assert db.get(Scan, 1).filename == "s.zip"
    finally:
        e1.dispose()

    # Pre-CSRF (has auth_throttles, missing sessions.csrf_token_hash).
    url2 = URL.create("sqlite", database=str(tmp_path / "pre-csrf.db")).render_as_string(hide_password=False)
    migrate_database(url2, revision="0001_initial_schema")
    e2 = make_engine(url2)
    with e2.begin() as conn:
        conn.exec_driver_sql("INSERT INTO users VALUES (1, 'c@example.test', 'h', '2026-01-01 00:00:00')")
        conn.exec_driver_sql("INSERT INTO scans VALUES (1, 1, 'c.zip', '2026-01-01 00:00:00', 'complete', NULL, '[]')")
    e2.dispose()
    migrate_database(url2, revision="head")
    e2 = make_engine(url2)
    try:
        verify_schema_at_head(e2)
        with make_session_factory(e2)() as db:
            assert db.get(Scan, 1).filename == "c.zip"
            assert db.scalar(select(Organisation).where(Organisation.personal_owner_user_id == 1)) is not None
    finally:
        e2.dispose()


def test_mysql_migration_preserves_data_and_backfills_personal_org():
    mysql_url = os.getenv("DPDP_TEST_MYSQL_URL")
    if not mysql_url:
        pytest.skip("DPDP_TEST_MYSQL_URL is only set by the MySQL CI job")

    from sqlalchemy.engine import make_url

    parsed = make_url(mysql_url)
    temp_db = f"dpdp_mig_{uuid.uuid4().hex[:12]}"
    admin_engine = create_engine(parsed.set(database="mysql"))
    try:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"CREATE DATABASE `{temp_db}`")
        temp_url = parsed.set(database=temp_db).render_as_string(hide_password=False)
        migrate_database(temp_url, revision="0001_initial_schema")

        temp_engine = make_engine(temp_url)
        now = datetime.now(timezone.utc)
        with temp_engine.begin() as conn:
            conn.exec_driver_sql(
                "INSERT INTO users (id, email, password_hash, created_at) VALUES (5, 'my@example.test', 'h', %s)",
                (now,),
            )
            conn.exec_driver_sql(
                "INSERT INTO scans (id, user_id, filename, created_at, status, error, findings) "
                "VALUES (12, 5, 'mysql-keep.zip', %s, 'complete', NULL, '[]')",
                (now,),
            )
        temp_engine.dispose()

        migrate_database(temp_url, revision="head")

        temp_engine = make_engine(temp_url)
        try:
            verify_schema_at_head(temp_engine)
            with make_session_factory(temp_engine)() as db:
                user = db.get(User, 5)
                scan = db.get(Scan, 12)
                org = db.scalar(select(Organisation).where(Organisation.personal_owner_user_id == 5))
                assert user is not None and org is not None
                assert scan is not None and scan.org_id == org.id and scan.filename == "mysql-keep.zip"
        finally:
            temp_engine.dispose()
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"DROP DATABASE IF EXISTS `{temp_db}`")
        admin_engine.dispose()


def test_alembic_cli_upgrade_head_on_empty_and_legacy_sqlite(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]

    # Empty SQLite database.
    empty_url = URL.create("sqlite", database=str(tmp_path / "cli-empty.db")).render_as_string(hide_password=False)
    env = os.environ.copy()
    env["DPDP_DATABASE_URL"] = empty_url
    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, f"alembic CLI failed on empty SQLite:\n{res.stderr}"
    e_empty = make_engine(empty_url)
    try:
        verify_schema_at_head(e_empty)
    finally:
        e_empty.dispose()

    # Legacy SQLite database (no lease cols, no auth_throttles, no CSRF col).
    legacy_url = URL.create("sqlite", database=str(tmp_path / "cli-legacy.db")).render_as_string(hide_password=False)
    legacy_engine = create_engine(legacy_url)
    with legacy_engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(320) NOT NULL, "
            "password_hash VARCHAR(256) NOT NULL, created_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE sessions (token_hash VARCHAR(64) PRIMARY KEY, user_id INTEGER NOT NULL, "
            "expires_at DATETIME NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE scans (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, filename VARCHAR(255) NOT NULL, "
            "created_at DATETIME NOT NULL, status VARCHAR(32) NOT NULL, error TEXT, findings JSON NOT NULL)"
        )
        conn.exec_driver_sql(
            "CREATE TABLE outbox (id INTEGER PRIMARY KEY, event_type VARCHAR(100) NOT NULL, payload JSON NOT NULL, "
            "created_at DATETIME NOT NULL, processed_at DATETIME, attempts INTEGER NOT NULL)"
        )
        conn.exec_driver_sql("INSERT INTO users VALUES (1, 'cli@example.test', 'h', '2026-01-01 00:00:00')")
        conn.exec_driver_sql("INSERT INTO scans VALUES (1, 1, 'cli.zip', '2026-01-01 00:00:00', 'complete', NULL, '[]')")
    legacy_engine.dispose()

    env["DPDP_DATABASE_URL"] = legacy_url
    res2 = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res2.returncode == 0, f"alembic CLI failed on legacy SQLite:\n{res2.stderr}"
    e_legacy = make_engine(legacy_url)
    try:
        verify_schema_at_head(e_legacy)
        with make_session_factory(e_legacy)() as db:
            org = db.scalar(select(Organisation).where(Organisation.personal_owner_user_id == 1))
            assert org is not None
            assert db.get(Scan, 1).org_id == org.id
    finally:
        e_legacy.dispose()


def test_alembic_cli_upgrade_head_on_empty_and_legacy_mysql():
    import subprocess
    import sys
    from pathlib import Path
    from sqlalchemy.engine import make_url

    mysql_url = os.getenv("DPDP_TEST_MYSQL_URL")
    if not mysql_url:
        pytest.skip("DPDP_TEST_MYSQL_URL is only set by the MySQL CI job")

    root = Path(__file__).resolve().parents[1]
    parsed = make_url(mysql_url)
    admin_engine = create_engine(parsed.set(database="mysql"))
    empty_db = f"dpdp_cli_empty_{uuid.uuid4().hex[:10]}"
    legacy_db = f"dpdp_cli_legacy_{uuid.uuid4().hex[:10]}"
    try:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"CREATE DATABASE `{empty_db}`")
            conn.exec_driver_sql(f"CREATE DATABASE `{legacy_db}`")

        empty_url = parsed.set(database=empty_db).render_as_string(hide_password=False)
        env = os.environ.copy()
        env["DPDP_DATABASE_URL"] = empty_url
        res = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert res.returncode == 0, f"alembic CLI failed on empty MySQL:\n{res.stderr}"
        e_empty = make_engine(empty_url)
        try:
            verify_schema_at_head(e_empty)
        finally:
            e_empty.dispose()

        legacy_url = parsed.set(database=legacy_db).render_as_string(hide_password=False)
        legacy_engine = make_engine(legacy_url)
        with legacy_engine.begin() as conn:
            conn.exec_driver_sql(
                "CREATE TABLE users (id INT PRIMARY KEY AUTO_INCREMENT, email VARCHAR(320) NOT NULL, "
                "password_hash VARCHAR(256) NOT NULL, created_at DATETIME NOT NULL)"
            )
            conn.exec_driver_sql(
                "CREATE TABLE sessions (token_hash VARCHAR(64) PRIMARY KEY, user_id INT NOT NULL, "
                "expires_at DATETIME NOT NULL)"
            )
            conn.exec_driver_sql(
                "CREATE TABLE scans (id INT PRIMARY KEY AUTO_INCREMENT, user_id INT NOT NULL, "
                "filename VARCHAR(255) NOT NULL, created_at DATETIME NOT NULL, status VARCHAR(32) NOT NULL, "
                "error TEXT, findings JSON NOT NULL)"
            )
            conn.exec_driver_sql(
                "CREATE TABLE outbox (id INT PRIMARY KEY AUTO_INCREMENT, event_type VARCHAR(100) NOT NULL, "
                "payload JSON NOT NULL, created_at DATETIME NOT NULL, processed_at DATETIME NULL, "
                "attempts INT NOT NULL)"
            )
            conn.exec_driver_sql(
                "INSERT INTO users (id, email, password_hash, created_at) "
                "VALUES (3, 'mcli@example.test', 'h', '2026-01-01 00:00:00')"
            )
            conn.exec_driver_sql(
                "INSERT INTO scans (id, user_id, filename, created_at, status, error, findings) "
                "VALUES (9, 3, 'mcli.zip', '2026-01-01 00:00:00', 'complete', NULL, '[]')"
            )
        legacy_engine.dispose()

        env["DPDP_DATABASE_URL"] = legacy_url
        res2 = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert res2.returncode == 0, f"alembic CLI failed on legacy MySQL:\n{res2.stderr}"
        e_legacy = make_engine(legacy_url)
        try:
            verify_schema_at_head(e_legacy)
            with make_session_factory(e_legacy)() as db:
                org = db.scalar(select(Organisation).where(Organisation.personal_owner_user_id == 3))
                assert org is not None
                assert db.get(Scan, 9).org_id == org.id
        finally:
            e_legacy.dispose()
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"DROP DATABASE IF EXISTS `{empty_db}`")
            conn.exec_driver_sql(f"DROP DATABASE IF EXISTS `{legacy_db}`")
        admin_engine.dispose()


def test_mysql_audit_migration_requires_trigger_privilege_with_non_root_user():
    import subprocess
    import sys
    from pathlib import Path
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import OperationalError

    mysql_url = os.getenv("DPDP_TEST_MYSQL_URL")
    if not mysql_url:
        pytest.skip("DPDP_TEST_MYSQL_URL is only set by the MySQL CI job")

    root = Path(__file__).resolve().parents[1]
    parsed = make_url(mysql_url)
    admin_engine = create_engine(parsed.set(database="mysql"))
    db_name = f"dpdp_trig_{uuid.uuid4().hex[:10]}"
    user_name = f"u_{uuid.uuid4().hex[:10]}"
    user_pass = "NonRootTestPass!123"
    try:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"CREATE DATABASE `{db_name}`")
            conn.exec_driver_sql(f"CREATE USER '{user_name}'@'%%' IDENTIFIED BY '{user_pass}'")
            conn.exec_driver_sql(
                f"GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, INDEX, ALTER, REFERENCES "
                f"ON `{db_name}`.* TO '{user_name}'@'%%'"
            )

        db_root_url = parsed.set(database=db_name).render_as_string(hide_password=False)
        migrate_database(db_root_url, revision="0002_orgs_and_memberships")

        non_root_url = parsed.set(
            database=db_name, username=user_name, password=user_pass
        ).render_as_string(hide_password=False)
        env = os.environ.copy()
        env["DPDP_DATABASE_URL"] = non_root_url
        fail_res = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert fail_res.returncode != 0
        assert "TRIGGER" in fail_res.stderr
        check_engine = make_engine(db_root_url)
        try:
            assert "audit_log" not in set(inspect(check_engine).get_table_names())
        finally:
            check_engine.dispose()

        # Now grant TRIGGER (and trust function creators for this test instance if binlog is on).
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"GRANT TRIGGER ON `{db_name}`.* TO '{user_name}'@'%%'")
            try:
                conn.exec_driver_sql("SET GLOBAL log_bin_trust_function_creators = 1")
            except Exception:
                pass

        ok_res = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert ok_res.returncode == 0, f"non-root alembic upgrade failed:\n{ok_res.stderr}"

        check_engine = make_engine(db_root_url)
        try:
            verify_schema_at_head(check_engine)
            with check_engine.begin() as conn:
                conn.exec_driver_sql(
                    "INSERT INTO audit_log (org_id, actor_user_id, action, details, created_at) "
                    "VALUES (1, 1, 'test.event', '{}', '2026-01-01 00:00:00')"
                )
            with pytest.raises(OperationalError, match="append-only"):
                with check_engine.begin() as conn:
                    conn.exec_driver_sql("UPDATE audit_log SET action = 'tampered'")
            with pytest.raises(OperationalError, match="append-only"):
                with check_engine.begin() as conn:
                    conn.exec_driver_sql("DELETE FROM audit_log")
        finally:
            check_engine.dispose()
    finally:
        with admin_engine.begin() as conn:
            conn.exec_driver_sql(f"DROP USER IF EXISTS '{user_name}'@'%%'")
            conn.exec_driver_sql(f"DROP DATABASE IF EXISTS `{db_name}`")
        admin_engine.dispose()
