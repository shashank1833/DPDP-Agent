from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Lock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.engine import URL

from app.main import create_app
from app.db import AuthThrottle


@pytest.fixture(params=["sqlite", "mysql"])
def auth_client(request, tmp_path):
    if request.param == "sqlite":
        url = URL.create("sqlite", database=str(tmp_path / "auth-concurrency.db")).render_as_string(
            hide_password=False
        )
        spool = tmp_path / "scan_jobs"
    else:
        import os

        mysql_url = os.getenv("DPDP_TEST_MYSQL_URL")
        if not mysql_url:
            pytest.skip("DPDP_TEST_MYSQL_URL is not configured")
        url = mysql_url
        spool = tmp_path / "mysql_scan_jobs"
    from tests.conftest import migrate_database

    migrate_database(url)
    app = create_app(url, spool)
    with TestClient(app) as client:
        yield client


def test_parallel_wrong_logins_reserve_no_more_than_five_password_checks(auth_client, monkeypatch):
    import app.main as main

    email = f"parallel-{uuid4().hex}@example.test"
    assert auth_client.post("/api/auth/register", json={
        "email": email, "password": "a-very-long-test-password",
    }).status_code == 200

    calls = 0
    calls_lock = Lock()

    def counted_verify(password, encoded):
        nonlocal calls
        with calls_lock:
            calls += 1
        return False

    monkeypatch.setattr(main, "verify_password", counted_verify)

    def wrong_login(_):
        return auth_client.post("/api/auth/login", json={
            "email": email, "password": "wrong-password-123",
        }).status_code

    with ThreadPoolExecutor(max_workers=30) as pool:
        statuses = list(pool.map(wrong_login, range(30)))
    assert calls <= 5
    assert 500 not in statuses
    assert statuses.count(401) <= 5
    assert statuses.count(429) >= 25


def test_expired_block_escalates_after_another_five_attempts(auth_client):
    keys = [f"{uuid4().hex}{uuid4().hex}"[:64] for _ in range(2)]
    now = datetime.now(timezone.utc)
    with auth_client.app.state.session_factory() as db:
        for key in keys:
            db.add(AuthThrottle(scope_key=key, attempts=5,
                                window_started_at=now - timedelta(minutes=30),
                                blocked_until=now - timedelta(seconds=1), block_level=0))
        db.commit()

    for _ in range(5):
        with auth_client.app.state.session_factory() as db:
            assert main_reserve(db, keys) is None
    with auth_client.app.state.session_factory() as db:
        rows = db.query(AuthThrottle).filter(AuthThrottle.scope_key.in_(keys)).all()
        assert len(rows) == 2
        assert all(row.block_level == 1 and row.attempts == 5 for row in rows)
        assert all(row.blocked_until is not None for row in rows)
        remaining = min((row.blocked_until.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).total_seconds()
                        for row in rows)
        assert 1798 <= remaining <= 1800


def test_block_level_resets_after_24_hour_quiet_period(auth_client):
    keys = [f"{uuid4().hex}{uuid4().hex}"[:64] for _ in range(2)]
    now = datetime.now(timezone.utc)
    with auth_client.app.state.session_factory() as db:
        for key in keys:
            db.add(AuthThrottle(scope_key=key, attempts=5,
                                window_started_at=now - timedelta(hours=25),
                                blocked_until=now - timedelta(hours=24), block_level=4))
        db.commit()

    with auth_client.app.state.session_factory() as db:
        assert main_reserve(db, keys) is None
    with auth_client.app.state.session_factory() as db:
        rows = db.query(AuthThrottle).filter(AuthThrottle.scope_key.in_(keys)).all()
        assert len(rows) == 2
        assert all(row.block_level == 0 and row.attempts == 1 for row in rows)
        assert all(row.blocked_until is None for row in rows)


def main_reserve(db, keys):
    from app.main import _reserve_auth_attempt

    return _reserve_auth_attempt(db, keys)
