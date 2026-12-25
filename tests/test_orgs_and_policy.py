"""Organisation isolation, role enforcement, rate limiting, and concurrent last-owner tests."""

from __future__ import annotations

import io
import zipfile
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.engine import URL

from app.db import Membership
from app.main import create_app
from app.policy import has_permission
from tests.conftest import migrate_database

PASSWORD = "a-very-long-test-password"


def _make_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("src/a.py", "email = value\n")
    return buf.getvalue()


def _csrf(client: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": client.cookies.get("dpdp_csrf", "")}


def _register(client: TestClient, email: str) -> dict:
    res = client.post("/api/auth/register", json={"email": email, "password": PASSWORD})
    assert res.status_code == 200, res.text
    return res.json()["user"]


@pytest.fixture
def app_instance(tmp_path):
    url = URL.create("sqlite", database=str(tmp_path / "orgs.db")).render_as_string(hide_password=False)
    migrate_database(url)
    return create_app(url, scan_spool_dir=tmp_path / "spool")


def test_policy_denies_by_default_for_missing_or_unknown_roles():
    assert has_permission(None, "scan:read") is False
    assert has_permission("", "scan:read") is False
    assert has_permission("admin", "scan:read") is False
    assert has_permission("reviewer", "scan:delete") is False
    assert has_permission("reviewer", "scan:create") is False
    assert has_permission("owner", "scan:delete") is True


def test_non_members_get_404_not_403_across_all_org_and_scan_routes(app_instance):
    with TestClient(app_instance, base_url="https://testserver") as owner_client:
        owner = _register(owner_client, "org-owner@example.test")
        org = owner_client.post(
            "/api/organisations",
            headers=_csrf(owner_client),
            json={"name": "Private Org"},
        ).json()
        scan = owner_client.post(
            "/api/scans",
            headers=_csrf(owner_client),
            data={"org_id": str(org["id"])},
            files={"file": ("secret.zip", _make_zip())},
        ).json()

    with TestClient(app_instance, base_url="https://testserver") as outsider:
        _register(outsider, "outsider@example.test")
        h = _csrf(outsider)
        assert outsider.get(f"/api/scans?org_id={org['id']}").status_code == 404
        assert outsider.post(
            "/api/scans", headers=h, data={"org_id": str(org["id"])}, files={"file": ("x.zip", _make_zip())}
        ).status_code == 404
        assert outsider.get(f"/api/scans/{scan['id']}").status_code == 404
        assert outsider.patch(
            f"/api/scans/{scan['id']}/findings",
            headers=h,
            json={"finding_id": "x", "status": "confirmed", "note": "no"},
        ).status_code == 404
        assert outsider.delete(f"/api/scans/{scan['id']}", headers=h).status_code == 404
        assert outsider.get(f"/api/organisations/{org['id']}/members").status_code == 404
        assert outsider.post(
            f"/api/organisations/{org['id']}/members",
            headers=h,
            json={"email": "outsider@example.test", "role": "owner"},
        ).status_code == 404
        assert outsider.delete(
            f"/api/organisations/{org['id']}/members/{owner['id']}", headers=h
        ).status_code == 404


def test_reviewer_can_read_and_review_but_cannot_upload_delete_or_manage_members(app_instance):
    from app.db import Scan

    with TestClient(app_instance, base_url="https://testserver") as owner_client, TestClient(
        app_instance, base_url="https://testserver"
    ) as reviewer_client:
        _register(owner_client, "owner-r@example.test")
        _register(reviewer_client, "reviewer-r@example.test")
        org = owner_client.post(
            "/api/organisations", headers=_csrf(owner_client), json={"name": "Shared Org"}
        ).json()
        added = owner_client.post(
            f"/api/organisations/{org['id']}/members",
            headers=_csrf(owner_client),
            json={"email": "reviewer-r@example.test", "role": "reviewer"},
        )
        assert added.status_code == 201

        scan = owner_client.post(
            "/api/scans",
            headers=_csrf(owner_client),
            data={"org_id": str(org["id"])},
            files={"file": ("shared.zip", _make_zip())},
        ).json()
        with app_instance.state.session_factory() as db:
            record = db.get(Scan, scan["id"])
            record.status = "complete"
            record.findings = [
                {
                    "id": "f1",
                    "rule": "personal_data_field",
                    "title": "Potential personal-data field",
                    "severity": "medium",
                    "file": "src/a.py",
                    "line": 1,
                    "explanation": "Check field.",
                    "status": "needs_review",
                }
            ]
            db.commit()

        rh = _csrf(reviewer_client)
        assert len(reviewer_client.get(f"/api/scans?org_id={org['id']}").json()) == 1
        assert reviewer_client.get(f"/api/scans/{scan['id']}").status_code == 200
        assert reviewer_client.patch(
            f"/api/scans/{scan['id']}/findings",
            headers=rh,
            json={"finding_id": "f1", "status": "confirmed", "note": "Reviewed"},
        ).status_code == 200
        assert reviewer_client.get(f"/api/organisations/{org['id']}/members").status_code == 200

        # Forbidden actions for reviewer:
        assert reviewer_client.post(
            "/api/scans", headers=rh, data={"org_id": str(org["id"])}, files={"file": ("x.zip", _make_zip())}
        ).status_code == 403
        assert reviewer_client.delete(f"/api/scans/{scan['id']}", headers=rh).status_code == 403
        assert reviewer_client.post(
            f"/api/organisations/{org['id']}/members",
            headers=rh,
            json={"email": "owner-r@example.test", "role": "reviewer"},
        ).status_code == 403
        assert reviewer_client.delete(
            f"/api/organisations/{org['id']}/members/{added.json()['user_id']}", headers=rh
        ).status_code == 403


def test_adding_members_is_rate_limited(app_instance):
    with TestClient(app_instance, base_url="https://testserver") as owner_client:
        _register(owner_client, "rl-owner@example.test")
        org = owner_client.post(
            "/api/organisations", headers=_csrf(owner_client), json={"name": "Rate Limit Org"}
        ).json()
        for i in range(5):
            res = owner_client.post(
                f"/api/organisations/{org['id']}/members",
                headers=_csrf(owner_client),
                json={"email": f"missing-{i}@example.test", "role": "reviewer"},
            )
            assert res.status_code == 404
        limited = owner_client.post(
            f"/api/organisations/{org['id']}/members",
            headers=_csrf(owner_client),
            json={"email": "missing-5@example.test", "role": "reviewer"},
        )
        assert limited.status_code == 429
        assert "retry-after" in limited.headers


def test_last_owner_cannot_be_removed_concurrently(app_instance):
    with TestClient(app_instance, base_url="https://testserver") as c1, TestClient(
        app_instance, base_url="https://testserver"
    ) as c2:
        u1 = _register(c1, "co-owner-1@example.test")
        u2 = _register(c2, "co-owner-2@example.test")
        org = c1.post("/api/organisations", headers=_csrf(c1), json={"name": "Two Owners"}).json()
        assert c1.post(
            f"/api/organisations/{org['id']}/members",
            headers=_csrf(c1),
            json={"email": "co-owner-2@example.test", "role": "owner"},
        ).status_code == 201

        def remove_peer(args):
            client, target_id = args
            return client.delete(
                f"/api/organisations/{org['id']}/members/{target_id}",
                headers=_csrf(client),
            ).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(remove_peer, [(c1, u2["id"]), (c2, u1["id"])]))

        assert statuses.count(204) == 1
        assert any(code in (403, 404, 409) for code in statuses)
        with app_instance.state.session_factory() as db:
            remaining_owners = db.scalar(
                select(func.count(Membership.id)).where(
                    Membership.org_id == org["id"], Membership.role == "owner"
                )
            )
            assert remaining_owners == 1


def test_personal_org_original_owner_cannot_be_removed_by_anyone(app_instance):
    with TestClient(app_instance, base_url="https://testserver") as owner_client, TestClient(
        app_instance, base_url="https://testserver"
    ) as co_owner_client:
        owner = _register(owner_client, "personal-orig@example.test")
        co_owner = _register(co_owner_client, "personal-co@example.test")
        personal_org_id = owner["personal_org_id"]

        # Add a second owner to the personal organisation.
        assert owner_client.post(
            f"/api/organisations/{personal_org_id}/members",
            headers=_csrf(owner_client),
            json={"email": "personal-co@example.test", "role": "owner"},
        ).status_code == 201

        members = owner_client.get(f"/api/organisations/{personal_org_id}/members").json()
        orig_member = next(m for m in members if m["user_id"] == owner["id"])
        co_member = next(m for m in members if m["user_id"] == co_owner["id"])
        assert orig_member["is_personal_owner"] is True
        assert co_member["is_personal_owner"] is False

        # Neither the original owner themselves nor another owner can remove the original owner.
        self_remove = owner_client.delete(
            f"/api/organisations/{personal_org_id}/members/{owner['id']}",
            headers=_csrf(owner_client),
        )
        assert self_remove.status_code == 409
        other_remove = co_owner_client.delete(
            f"/api/organisations/{personal_org_id}/members/{owner['id']}",
            headers=_csrf(co_owner_client),
        )
        assert other_remove.status_code == 409

        # The added co-owner can still be removed normally.
        assert owner_client.delete(
            f"/api/organisations/{personal_org_id}/members/{co_owner['id']}",
            headers=_csrf(owner_client),
        ).status_code == 204
