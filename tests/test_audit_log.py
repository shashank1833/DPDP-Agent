"""Tests for append-only audit_log, privacy, immutability, CSRF report download, and personal-org auth privacy."""

from __future__ import annotations

import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError, OperationalError

from app.db import AuditLog, Organisation, Scan, User, make_engine, make_session_factory
from app.main import create_app
from tests.conftest import migrate_database

PASSWORD = "a-very-long-test-password"


def _csrf(client: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": client.cookies.get("dpdp_csrf", "")}


def _register(client: TestClient, email: str) -> dict:
    res = client.post("/api/auth/register", json={"email": email, "password": PASSWORD})
    assert res.status_code == 200, res.text
    return res.json()["user"]


def _make_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("src/app.py", "email = 'super-secret-source-value'\n")
    return buf.getvalue()


@pytest.fixture
def audit_app(tmp_path):
    url = URL.create("sqlite", database=str(tmp_path / "audit.db")).render_as_string(hide_password=False)
    migrate_database(url)
    return create_app(url, scan_spool_dir=tmp_path / "spool"), url


def test_audit_log_has_no_foreign_keys_and_users_orgs_use_autoincrement(audit_app):
    _, url = audit_app
    engine = make_engine(url)
    try:
        assert inspect(engine).get_foreign_keys("audit_log") == []
        with engine.connect() as conn:
            for table in ("users", "organisations", "scans"):
                ddl = conn.exec_driver_sql(
                    f"SELECT sql FROM sqlite_master WHERE type='table' AND name='{table}'"
                ).scalar_one()
                assert "AUTOINCREMENT" in ddl.upper(), f"{table} missing AUTOINCREMENT"
    finally:
        engine.dispose()


def test_all_ten_actions_recorded_without_sensitive_data(audit_app):
    app, _ = audit_app
    secret_filename = "client-john-doe-confidential.zip"
    secret_note = "Sensitive review note mentioning Aadhaar 1234"
    secret_explanation = "Unique finding explanation text"

    with TestClient(app, base_url="https://testserver") as owner_c, TestClient(
        app, base_url="https://testserver"
    ) as reviewer_c:
        owner = _register(owner_c, "audit-owner@example.test")
        _register(reviewer_c, "audit-rev@example.test")

        # Login failure (known user) + login success + logout
        assert owner_c.post(
            "/api/auth/login", json={"email": "audit-owner@example.test", "password": "wrong-password-999"}
        ).status_code == 401
        assert owner_c.post(
            "/api/auth/login", json={"email": "audit-owner@example.test", "password": PASSWORD}
        ).status_code == 200
        session_cookie = owner_c.cookies.get("dpdp_session")
        csrf_cookie = owner_c.cookies.get("dpdp_csrf")
        assert owner_c.post("/api/auth/logout", headers=_csrf(owner_c)).status_code == 200
        assert owner_c.post(
            "/api/auth/login", json={"email": "audit-owner@example.test", "password": PASSWORD}
        ).status_code == 200

        # Org create, member add/remove
        org = owner_c.post("/api/organisations", headers=_csrf(owner_c), json={"name": "Audit Team"}).json()
        added = owner_c.post(
            f"/api/organisations/{org['id']}/members",
            headers=_csrf(owner_c),
            json={"email": "audit-rev@example.test", "role": "reviewer"},
        )
        assert added.status_code == 201
        rev_id = added.json()["user_id"]

        # Scan upload, complete, review, POST report download, delete
        queued = owner_c.post(
            "/api/scans",
            headers=_csrf(owner_c),
            data={"org_id": str(org["id"])},
            files={"file": (secret_filename, _make_zip())},
        ).json()
        with app.state.session_factory() as db:
            scan = db.get(Scan, queued["id"])
            scan.status = "complete"
            scan.findings = [
                {
                    "id": "personal_data_field:src/app.py:1",
                    "rule": "personal_data_field",
                    "title": "Potential personal-data field",
                    "severity": "medium",
                    "file": "src/app.py",
                    "line": 1,
                    "explanation": secret_explanation,
                    "status": "needs_review",
                }
            ]
            db.commit()

        assert owner_c.patch(
            f"/api/scans/{queued['id']}/findings",
            headers=_csrf(owner_c),
            json={"finding_id": "personal_data_field:src/app.py:1", "status": "confirmed", "note": secret_note},
        ).status_code == 200

        # Report endpoint must be POST with CSRF.
        assert owner_c.get(f"/api/scans/{queued['id']}/report").status_code == 405
        assert owner_c.post(f"/api/scans/{queued['id']}/report").status_code == 403
        report_res = owner_c.post(f"/api/scans/{queued['id']}/report", headers=_csrf(owner_c))
        assert report_res.status_code == 200
        assert "attachment" in report_res.headers.get("content-disposition", "")
        assert report_res.json()["scan_id"] == queued["id"]

        assert owner_c.delete(f"/api/scans/{queued['id']}", headers=_csrf(owner_c)).status_code == 204
        assert owner_c.delete(
            f"/api/organisations/{org['id']}/members/{rev_id}", headers=_csrf(owner_c)
        ).status_code == 204

        # Check all 10 actions exist across personal + shared org logs.
        personal_actions = {
            e["action"] for e in owner_c.get(f"/api/organisations/{owner['personal_org_id']}/audit-log").json()["items"]
        }
        shared_actions = {
            e["action"] for e in owner_c.get(f"/api/organisations/{org['id']}/audit-log").json()["items"]
        }
        all_actions = personal_actions | shared_actions
        assert {
            "auth.login.failed",
            "auth.login.succeeded",
            "auth.logout",
            "org.created",
            "org.member.added",
            "org.member.removed",
            "scan.uploaded",
            "scan.finding.reviewed",
            "scan.report.downloaded",
            "scan.deleted",
        }.issubset(all_actions)

        # Ensure zero sensitive data appears anywhere in audit_log.
        with app.state.session_factory() as db:
            serialized = json.dumps(
                [
                    {"action": row.action, "details": row.details, "target_type": row.target_type}
                    for row in db.scalars(select(AuditLog)).all()
                ]
            )
        for forbidden in (
            PASSWORD,
            "wrong-password-999",
            session_cookie or "__none__",
            csrf_cookie or "__none__",
            "audit-owner@example.test",
            secret_filename,
            secret_note,
            secret_explanation,
            "super-secret-source-value",
        ):
            assert forbidden not in serialized, f"Sensitive value leaked into audit_log: {forbidden!r}"


def test_audit_log_is_immutable_via_http_orm_and_sql(audit_app):
    app, _ = audit_app
    with TestClient(app, base_url="https://testserver") as owner_c:
        owner = _register(owner_c, "immut@example.test")
        org = owner_c.post("/api/organisations", headers=_csrf(owner_c), json={"name": "Immut Org"}).json()
        url = f"/api/organisations/{org['id']}/audit-log"
        assert owner_c.post(url, headers=_csrf(owner_c), json={}).status_code == 405
        assert owner_c.put(url, headers=_csrf(owner_c), json={}).status_code == 405
        assert owner_c.patch(url, headers=_csrf(owner_c), json={}).status_code == 405
        assert owner_c.delete(url, headers=_csrf(owner_c)).status_code == 405

    with app.state.session_factory() as db:
        entry = db.scalar(select(AuditLog))
        assert entry is not None
        with pytest.raises(ValueError, match="append-only"):
            entry.action = "tampered"
            db.flush()
        db.rollback()

    with app.state.session_factory() as db:
        entry = db.scalar(select(AuditLog))
        with pytest.raises(ValueError, match="append-only"):
            db.delete(entry)
            db.flush()
        db.rollback()

    with app.state.session_factory() as db:
        with pytest.raises((OperationalError, IntegrityError), match="append-only"):
            db.connection().exec_driver_sql("UPDATE audit_log SET action = 'tampered'")
        db.rollback()

    with app.state.session_factory() as db:
        with pytest.raises((OperationalError, IntegrityError), match="append-only"):
            db.connection().exec_driver_sql("DELETE FROM audit_log")
        db.rollback()


def test_audit_log_pagination_isolation_and_personal_org_auth_privacy(audit_app):
    app, _ = audit_app
    with TestClient(app, base_url="https://testserver") as orig_c, TestClient(
        app, base_url="https://testserver"
    ) as co_c, TestClient(app, base_url="https://testserver") as rev_c, TestClient(
        app, base_url="https://testserver"
    ) as outsider_c:
        orig = _register(orig_c, "orig@example.test")
        _register(co_c, "co@example.test")
        _register(rev_c, "rev@example.test")
        _register(outsider_c, "out@example.test")
        personal_id = orig["personal_org_id"]

        # Generate login/logout/failed-login events for orig.
        orig_c.post("/api/auth/login", json={"email": "orig@example.test", "password": "wrong-password-123"})
        orig_c.post("/api/auth/logout", headers=_csrf(orig_c))
        orig_c.post("/api/auth/login", json={"email": "orig@example.test", "password": PASSWORD})

        # Add co-owner and reviewer to orig's personal org.
        orig_c.post(
            f"/api/organisations/{personal_id}/members",
            headers=_csrf(orig_c),
            json={"email": "co@example.test", "role": "owner"},
        )
        orig_c.post(
            f"/api/organisations/{personal_id}/members",
            headers=_csrf(orig_c),
            json={"email": "rev@example.test", "role": "reviewer"},
        )

        # Reviewer gets 403; outsider gets 404.
        assert rev_c.get(f"/api/organisations/{personal_id}/audit-log").status_code == 403
        assert outsider_c.get(f"/api/organisations/{personal_id}/audit-log").status_code == 404

        # Original owner sees auth events; co-owner sees non-auth events ONLY.
        orig_actions = {
            e["action"] for e in orig_c.get(f"/api/organisations/{personal_id}/audit-log?limit=50").json()["items"]
        }
        co_actions = {
            e["action"] for e in co_c.get(f"/api/organisations/{personal_id}/audit-log?limit=50").json()["items"]
        }
        assert {"auth.login.succeeded", "auth.login.failed", "auth.logout"}.issubset(orig_actions)
        assert not ({"auth.login.succeeded", "auth.login.failed", "auth.logout"} & co_actions)
        assert "org.member.added" in co_actions

        # Pagination works cleanly with limit & cursor.
        page1 = orig_c.get(f"/api/organisations/{personal_id}/audit-log?limit=2").json()
        assert len(page1["items"]) == 2
        assert page1["has_more"] is True
        assert page1["next_cursor"] is not None
        page2 = orig_c.get(
            f"/api/organisations/{personal_id}/audit-log?limit=2&cursor={page1['next_cursor']}"
        ).json()
        assert len(page2["items"]) >= 1
        assert all(item["id"] < page1["next_cursor"] for item in page2["items"])
