from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.engine import URL

from app.main import create_app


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
