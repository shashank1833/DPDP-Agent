"""Mocked GitHub App integration, OAuth state, webhook, redirect, and archive tests."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import stat
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.engine import URL

import app.github_client as gh
import app.main as main_module
import app.worker as worker
from app.db import AuditLog, GitHubInstallation, GitHubOAuthState, Outbox, Repository, Scan, WebhookDelivery
from app.main import create_app
from app.sandbox_runner import ArchiveValidationError, extract_zip_safely, main as runner_main
from tests.conftest import migrate_database

PASSWORD = "a-very-long-test-password"
FAKE_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
WEBHOOK_SECRET = "test-webhook-secret-123"


def _csrf(client: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": client.cookies.get("dpdp_csrf", "")}


def _register(client: TestClient, email: str) -> dict:
    res = client.post("/api/auth/register", json={"email": email, "password": PASSWORD})
    assert res.status_code == 200, res.text
    return res.json()["user"]


def _sign(body: bytes, secret: str = WEBHOOK_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _make_github_zip_with_symlink(path: Path) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("acme-repo-abc1234/src/app.py", "email = user_input\n")
        sym = zipfile.ZipInfo("acme-repo-abc1234/bad_link")
        sym.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(sym, "/etc/passwd")


@pytest.fixture
def gh_env(tmp_path, monkeypatch):
    url = URL.create("sqlite", database=str(tmp_path / "gh.db")).render_as_string(hide_password=False)
    migrate_database(url)
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_APP_SLUG", "dpdp-fixer-test")
    monkeypatch.setenv("GITHUB_CLIENT_ID", "client-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setenv("GITHUB_OAUTH_REDIRECT_URI", "http://127.0.0.1:5173/orgs")
    app = create_app(url, scan_spool_dir=tmp_path / "spool")
    return app, tmp_path / "spool"


def test_registration_logs_org_created_and_0003_no_system_variables_admin(gh_env):
    app, _ = gh_env
    with TestClient(app, base_url="https://testserver") as c:
        user = _register(c, "reg-audit@example.test")
        events = c.get(f"/api/organisations/{user['personal_org_id']}/audit-log").json()["items"]
        assert any(e["action"] == "org.created" and e["target_id"] == user["personal_org_id"] for e in events)

    mig_text = (Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0003_audit_log.py").read_text(
        encoding="utf-8"
    )
    assert "SYSTEM_VARIABLES_ADMIN" not in mig_text


def test_oauth_state_is_single_use_expiring_and_bound_to_session_and_org(gh_env, monkeypatch):
    app, _ = gh_env
    monkeypatch.setattr(main_module, "exchange_oauth_code", lambda code, cfg: "ghu_secret_user_token")
    monkeypatch.setattr(
        main_module,
        "list_user_installations",
        lambda token, cfg: [{"id": 777, "account": {"login": "acme"}}],
    )

    with TestClient(app, base_url="https://testserver") as c1, TestClient(
        app, base_url="https://testserver"
    ) as c2:
        u1 = _register(c1, "state-1@example.test")
        _register(c2, "state-2@example.test")
        org_a = c1.post("/api/organisations", headers=_csrf(c1), json={"name": "Org A"}).json()
        org_b = c1.post("/api/organisations", headers=_csrf(c1), json={"name": "Org B"}).json()

        state_a = c1.post(f"/api/organisations/{org_a['id']}/github/oauth/start", headers=_csrf(c1)).json()["state"]

        # Wrong org refused.
        assert c1.post(
            f"/api/organisations/{org_b['id']}/github/installations",
            headers=_csrf(c1),
            json={"installation_id": 777, "code": "abc", "state": state_a},
        ).status_code == 400

        # Wrong session refused.
        assert c2.post(
            f"/api/organisations/{org_a['id']}/github/installations",
            headers=_csrf(c2),
            json={"installation_id": 777, "code": "abc", "state": state_a},
        ).status_code == 404

        # Valid call succeeds.
        ok = c1.post(
            f"/api/organisations/{org_a['id']}/github/installations",
            headers=_csrf(c1),
            json={"installation_id": 777, "code": "abc", "state": state_a},
        )
        assert ok.status_code == 201

        # Reused state refused.
        assert c1.post(
            f"/api/organisations/{org_a['id']}/github/installations",
            headers=_csrf(c1),
            json={"installation_id": 777, "code": "abc", "state": state_a},
        ).status_code == 400

        # Expired state refused.
        state_exp = c1.post(f"/api/organisations/{org_a['id']}/github/oauth/start", headers=_csrf(c1)).json()["state"]
        with app.state.session_factory() as db:
            row = db.scalar(select(GitHubOAuthState).where(GitHubOAuthState.used_at.is_(None)))
            row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.commit()
        assert c1.post(
            f"/api/organisations/{org_a['id']}/github/installations",
            headers=_csrf(c1),
            json={"installation_id": 778, "code": "abc", "state": state_exp},
        ).status_code == 400

        # Ensure OAuth user token is never persisted in audit_log.
        with app.state.session_factory() as db:
            blob = json.dumps([r.details for r in db.scalars(select(AuditLog)).all()])
        assert "ghu_secret_user_token" not in blob
        assert u1["id"] > 0


def test_installation_and_repo_access_verified_with_user_token_and_server_sha(gh_env, monkeypatch):
    app, _ = gh_env
    monkeypatch.setattr(main_module, "exchange_oauth_code", lambda code, cfg: "ghu_user_token")
    monkeypatch.setattr(
        main_module,
        "list_user_installations",
        lambda token, cfg: [{"id": 500, "account": {"login": "acme"}}],
    )
    # User can access repo 101, NOT repo 202 even though both are in installation 500.
    monkeypatch.setattr(
        main_module,
        "list_user_installation_repositories",
        lambda token, inst_id, cfg: [{"id": 101, "full_name": "acme/allowed", "default_branch": "main"}],
    )
    monkeypatch.setattr(main_module, "create_installation_token", lambda inst_id, cfg: "ghs_ephemeral_token")
    monkeypatch.setattr(main_module, "resolve_branch_commit_sha", lambda token, fn, br, cfg: FAKE_SHA)

    with TestClient(app, base_url="https://testserver") as owner_c, TestClient(
        app, base_url="https://testserver"
    ) as rev_c:
        _register(owner_c, "gh-owner@example.test")
        _register(rev_c, "gh-rev@example.test")
        org = owner_c.post("/api/organisations", headers=_csrf(owner_c), json={"name": "GH Org"}).json()
        owner_c.post(
            f"/api/organisations/{org['id']}/members",
            headers=_csrf(owner_c),
            json={"email": "gh-rev@example.test", "role": "reviewer"},
        )

        # Reviewer cannot start OAuth or connect installations.
        assert rev_c.post(f"/api/organisations/{org['id']}/github/oauth/start", headers=_csrf(rev_c)).status_code == 403

        # Installation not accessible to user is rejected (403).
        s1 = owner_c.post(f"/api/organisations/{org['id']}/github/oauth/start", headers=_csrf(owner_c)).json()["state"]
        assert owner_c.post(
            f"/api/organisations/{org['id']}/github/installations",
            headers=_csrf(owner_c),
            json={"installation_id": 999, "code": "c", "state": s1},
        ).status_code == 403

        # Accessible installation succeeds.
        s2 = owner_c.post(f"/api/organisations/{org['id']}/github/oauth/start", headers=_csrf(owner_c)).json()["state"]
        assert owner_c.post(
            f"/api/organisations/{org['id']}/github/installations",
            headers=_csrf(owner_c),
            json={"installation_id": 500, "code": "c", "state": s2},
        ).status_code == 201

        # Repo 202 (in same installation, not accessible to user) is REFUSED (403).
        s3 = owner_c.post(f"/api/organisations/{org['id']}/github/oauth/start", headers=_csrf(owner_c)).json()["state"]
        assert owner_c.post(
            f"/api/organisations/{org['id']}/repositories",
            headers=_csrf(owner_c),
            json={"installation_id": 500, "github_repo_id": 202, "code": "c", "state": s3},
        ).status_code == 403

        # Repo 101 succeeds.
        s4 = owner_c.post(f"/api/organisations/{org['id']}/github/oauth/start", headers=_csrf(owner_c)).json()["state"]
        repo_res = owner_c.post(
            f"/api/organisations/{org['id']}/repositories",
            headers=_csrf(owner_c),
            json={"installation_id": 500, "github_repo_id": 101, "code": "c", "state": s4},
        )
        assert repo_res.status_code == 201
        repo_id = repo_res.json()["id"]

        # Client cannot supply commit_sha (422 extra forbidden).
        assert owner_c.post(
            f"/api/repositories/{repo_id}/scans",
            headers=_csrf(owner_c),
            json={"branch": "main", "commit_sha": FAKE_SHA},
        ).status_code == 422

        # Server resolves branch to pinned commit SHA.
        scan_res = owner_c.post(
            f"/api/repositories/{repo_id}/scans",
            headers=_csrf(owner_c),
            json={"branch": "main"},
        )
        assert scan_res.status_code == 202
        assert scan_res.json()["commit_sha"] == FAKE_SHA

        # Ephemeral token must never be persisted anywhere in DB.
        with app.state.session_factory() as db:
            outbox_dump = json.dumps([e.payload for e in db.scalars(select(Outbox)).all()])
            audit_dump = json.dumps([a.details for a in db.scalars(select(AuditLog)).all()])
        assert "ghs_ephemeral_token" not in outbox_dump
        assert "ghs_ephemeral_token" not in audit_dump


def test_download_redirect_checks_github_host_and_drops_auth_header(tmp_path, monkeypatch):
    seen_requests: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((str(request.url), request.headers.get("authorization")))
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/repo/legacy.zip/abc"})
        if request.url.host == "codeload.github.com":
            return httpx.Response(200, content=b"PK\x03\x04fake")
        return httpx.Response(404)

    monkeypatch.setattr(gh, "_client", lambda timeout=30.0: httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False))
    cfg = gh.load_github_config()
    dest = tmp_path / "repo.zip"
    gh.download_repository_zipball("ghs_secret_tok", "acme/repo", FAKE_SHA, dest, cfg)
    assert dest.read_bytes() == b"PK\x03\x04fake"
    assert seen_requests[0][1] == "Bearer ghs_secret_tok"
    # Token MUST NOT be forwarded to codeload.github.com!
    assert seen_requests[1][0].startswith("https://codeload.github.com/")
    assert seen_requests[1][1] is None

    # Redirect to non-GitHub host must be refused.
    def evil_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.example/steal.zip"})

    monkeypatch.setattr(gh, "_client", lambda timeout=30.0: httpx.Client(transport=httpx.MockTransport(evil_handler), follow_redirects=False))
    evil_dest = tmp_path / "evil.zip"
    with pytest.raises(gh.GitHubAccessError, match="non-GitHub"):
        gh.download_repository_zipball("ghs_secret_tok", "acme/repo", FAKE_SHA, evil_dest, cfg)
    assert not evil_dest.exists()


def test_github_archive_skips_symlinks_and_strips_top_level_dir(tmp_path, capsys):
    zip_path = tmp_path / "gh.zip"
    _make_github_zip_with_symlink(zip_path)

    # Normal upload (github_archive=False) still REJECTS symlinks.
    dest_strict = tmp_path / "strict"
    dest_strict.mkdir()
    with pytest.raises(ArchiveValidationError, match="symbolic link"):
        extract_zip_safely(zip_path, dest_strict, github_archive=False)

    # Server-selected GitHub mode strips top-level folder and skips/reports symlinks.
    exit_code = runner_main(["--github-archive", str(zip_path)])
    assert exit_code == 0
    captured = json.loads(capsys.readouterr().out)
    findings = captured["findings"]
    assert any(f["file"] == "src/app.py" and f["rule"] == "personal_data_field" for f in findings)
    assert any(f["rule"] == "scanner_skipped_symlinks" for f in findings)


def test_webhook_hmac_size_cap_dedupe_and_scan_cancellation(gh_env):
    app, _ = gh_env
    with TestClient(app, base_url="https://testserver") as c:
        u = _register(c, "wh@example.test")
        with app.state.session_factory() as db:
            inst = GitHubInstallation(org_id=u["personal_org_id"], installation_id=888, account_login="acme", status="active")
            db.add(inst)
            db.flush()
            repo = Repository(org_id=u["personal_org_id"], installation_row_id=inst.id, github_repo_id=55, full_name="acme/r", default_branch="main")
            db.add(repo)
            db.flush()
            scan = Scan(user_id=u["id"], org_id=u["personal_org_id"], repository_id=repo.id, commit_sha=FAKE_SHA, filename="r.zip", status="queued", findings=[])
            db.add(scan)
            db.flush()
            event = Outbox(event_type="repo_scan.requested", scan_id=scan.id, user_id=u["id"], org_id=u["personal_org_id"], upload_id="a" * 32, payload={"scan_id": scan.id})
            db.add(event)
            db.commit()
            scan_id, event_id, repo_id = scan.id, event.id, repo.id

        # Bad signature -> 401.
        body = json.dumps({"action": "removed", "installation": {"id": 888}, "repositories_removed": [{"id": 55}]}).encode("utf-8")
        assert c.post(
            "/api/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "installation_repositories", "X-GitHub-Delivery": "del-1", "X-Hub-Signature-256": "sha256=bad"},
        ).status_code == 401

        # Oversized body -> 413.
        big = b"x" * (1 * 1024 * 1024 + 10)
        assert c.post(
            "/api/webhooks/github",
            content=big,
            headers={"X-GitHub-Event": "ping", "X-GitHub-Delivery": "del-big", "X-Hub-Signature-256": _sign(big)},
        ).status_code == 413

        # Valid removal webhook cancels queued scan & removes repo.
        ok = c.post(
            "/api/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "installation_repositories", "X-GitHub-Delivery": "del-1", "X-Hub-Signature-256": _sign(body)},
        )
        assert ok.status_code == 200 and ok.json() == {"status": "accepted"}
        with app.state.session_factory() as db:
            assert db.get(Repository, repo_id) is None
            assert db.get(Scan, scan_id).status == "failed"
            assert db.get(Outbox, event_id).status == "cancelled"
            assert db.get(WebhookDelivery, "del-1") is not None

        # Duplicate delivery ID is ignored cleanly.
        dup = c.post(
            "/api/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "installation_repositories", "X-GitHub-Delivery": "del-1", "X-Hub-Signature-256": _sign(body)},
        )
        assert dup.status_code == 200 and dup.json() == {"status": "duplicate"}


def test_worker_github_outage_keeps_queued_and_access_error_fails_permanently(gh_env, monkeypatch):
    app, spool = gh_env
    with TestClient(app, base_url="https://testserver") as c:
        u = _register(c, "gh-worker@example.test")
        with app.state.session_factory() as db:
            scan = Scan(user_id=u["id"], org_id=u["personal_org_id"], commit_sha=FAKE_SHA, filename="r.zip", status="queued", findings=[])
            db.add(scan)
            db.flush()
            event = Outbox(
                event_type="repo_scan.requested",
                scan_id=scan.id,
                user_id=u["id"],
                org_id=u["personal_org_id"],
                upload_id="b" * 32,
                payload={
                    "scan_id": scan.id,
                    "user_id": u["id"],
                    "org_id": u["personal_org_id"],
                    "upload_id": "b" * 32,
                    "source_type": "github",
                    "installation_id": 1,
                    "full_name": "acme/r",
                    "commit_sha": FAKE_SHA,
                },
            )
            db.add(event)
            db.commit()
            scan_id, event_id = scan.id, event.id

    # Outage / rate limit does not consume an attempt.
    monkeypatch.setattr(worker, "create_installation_token", lambda inst_id, cfg: (_ for _ in ()).throw(gh.GitHubUnavailableError("HTTP 429")))
    assert worker.process_one(app.state.session_factory, spool) is True
    with app.state.session_factory() as db:
        assert db.get(Outbox, event_id).status == "pending"
        assert db.get(Outbox, event_id).attempts == 0
        assert db.get(Scan, scan_id).status == "queued"

    # Make it immediately eligible again and simulate oversized repo -> permanent failure.
    with app.state.session_factory() as db:
        db.get(Outbox, event_id).available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    monkeypatch.setattr(worker, "create_installation_token", lambda inst_id, cfg: "ghs_tok")
    monkeypatch.setattr(
        worker,
        "download_repository_zipball",
        lambda *a, **kw: (_ for _ in ()).throw(gh.GitHubArchiveTooLargeError("Repository archive exceeds the 10 MB download limit.")),
    )
    assert worker.process_one(app.state.session_factory, spool) is True
    with app.state.session_factory() as db:
        assert db.get(Outbox, event_id).status == "dead"
        assert db.get(Outbox, event_id).attempts == 1
        assert "10 MB" in db.get(Scan, scan_id).error
