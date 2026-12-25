"""Real-container Docker sandbox tests.

Run with DPDP_TEST_DOCKER=1 after building Dockerfile.scanner as dpdp-scanner:latest
(or let the module fixture build the image automatically when DPDP_TEST_DOCKER=1).
"""

from __future__ import annotations

import io
import os
import stat
import subprocess
import threading
import time
import uuid
import zipfile
from pathlib import Path

import pytest

import app.sandbox as sandbox

DOCKER_ENABLED = os.getenv("DPDP_TEST_DOCKER") == "1"
pytestmark = pytest.mark.skipif(not DOCKER_ENABLED, reason="DPDP_TEST_DOCKER=1 is required for real container tests")
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def scanner_image() -> str:
    tag = f"dpdp-scanner-test:{uuid.uuid4().hex[:8]}"
    result = subprocess.run(
        ["docker", "build", "-f", str(ROOT / "Dockerfile.scanner"), "-t", tag, str(ROOT)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, f"docker build failed:\n{result.stderr}"
    try:
        yield tag
    finally:
        subprocess.run(["docker", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _write_zip(spool: Path, entries: list[tuple[str, bytes, int | None]]) -> str:
    upload_id = uuid.uuid4().hex
    zip_path = spool / f"{upload_id}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content, mode in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode is not None:
                info.external_attr = mode << 16
            archive.writestr(info, content)
    zip_path.chmod(0o644)
    return upload_id


def _container_exists(name: str) -> bool:
    result = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name=^/{name}$", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return name in result.stdout.splitlines()


def test_real_container_scans_valid_zip(tmp_path, scanner_image):
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = _write_zip(spool, [("src/app.py", b"email = user_input\nlogger.info(email)\n", None)])
    cfg = sandbox.SandboxConfig(image=scanner_image, timeout_seconds=30)

    findings = sandbox.run_sandbox_scan(spool, upload_id, config=cfg)
    assert findings
    rules = {item["rule"] for item in findings}
    assert "personal_data_field" in rules
    assert "personal_data_logging" in rules
    assert all(item["status"] == "needs_review" for item in findings)
    assert all("user_input" not in item["explanation"] for item in findings)


def test_container_blocks_network_root_writes_and_secrets(tmp_path, scanner_image, monkeypatch):
    monkeypatch.setenv("TOP_SECRET_API_KEY", "should-never-enter-container")
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = _write_zip(spool, [("a.py", b"x = 1\n", None)])
    zip_path = spool / f"{upload_id}.zip"
    cfg = sandbox.SandboxConfig(image=scanner_image, timeout_seconds=20, tmpfs_size="16m")
    name = f"dpdp-scan-{uuid.uuid4().hex}"
    probe = (
        "import os, socket, json; "
        "res = {'uid': os.getuid(), 'secret_leaked': 'TOP_SECRET_API_KEY' in os.environ}; "
        "\ntry:\n s = socket.create_connection(('1.1.1.1', 53), timeout=2); s.close(); res['network'] = 'open'\n"
        "except OSError:\n res['network'] = 'blocked'\n"
        "for label, path in [('root', '/evil'), ('app', '/app/evil'), ('zip', '/input/source.zip')]:\n"
        " try:\n  open(path, 'wb').write(b'x'); res[label] = 'writable'\n"
        " except OSError:\n  res[label] = 'readonly'\n"
        "try:\n"
        " with open('/tmp/fill', 'wb') as f:\n"
        "  for _ in range(40): f.write(b'0' * (1024 * 1024))\n"
        " res['tmpfs_cap'] = 'exceeded'\n"
        "except OSError:\n res['tmpfs_cap'] = 'enforced'\n"
        "print(json.dumps(res))"
    )
    cmd = sandbox._build_docker_run_command(cfg, name, zip_path, entrypoint_override=["python", "-c", probe])
    code, stdout, stderr = sandbox._run_container_raw(cfg, cmd, name)
    assert code == 0, stderr.decode("utf-8", errors="replace")
    import json

    result = json.loads(stdout.decode("utf-8"))
    assert result["uid"] == 65534
    assert result["secret_leaked"] is False
    assert result["network"] == "blocked"
    assert result["root"] == "readonly"
    assert result["app"] == "readonly"
    assert result["zip"] == "readonly"
    assert result["tmpfs_cap"] == "enforced"
    assert not _container_exists(name)


def test_container_enforces_memory_limit(tmp_path, scanner_image):
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = _write_zip(spool, [("a.py", b"x = 1\n", None)])
    zip_path = spool / f"{upload_id}.zip"
    cfg = sandbox.SandboxConfig(image=scanner_image, memory="64m", timeout_seconds=20)
    name = f"dpdp-scan-{uuid.uuid4().hex}"
    hog = "chunks = [bytearray(8 * 1024 * 1024) for _ in range(30)]"
    cmd = sandbox._build_docker_run_command(cfg, name, zip_path, entrypoint_override=["python", "-c", hog])
    code, _, _ = sandbox._run_container_raw(cfg, cmd, name)
    assert code != 0
    assert not _container_exists(name)


def test_container_enforces_pid_limit(tmp_path, scanner_image):
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = _write_zip(spool, [("a.py", b"x = 1\n", None)])
    zip_path = spool / f"{upload_id}.zip"
    cfg = sandbox.SandboxConfig(image=scanner_image, pids_limit=16, timeout_seconds=20)
    name = f"dpdp-scan-{uuid.uuid4().hex}"
    forker = (
        "import subprocess, sys\n"
        "procs = []\n"
        "failed = False\n"
        "try:\n"
        " for _ in range(40):\n"
        "  procs.append(subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)']))\n"
        "except OSError:\n"
        " failed = True\n"
        "finally:\n"
        " for p in procs: p.kill()\n"
        " for p in procs: p.wait()\n"
        "print('limited' if failed else 'unlimited')\n"
    )
    cmd = sandbox._build_docker_run_command(cfg, name, zip_path, entrypoint_override=["python", "-c", forker])
    code, stdout, stderr = sandbox._run_container_raw(cfg, cmd, name)
    assert code == 0, stderr.decode("utf-8", errors="replace")
    assert stdout.decode("utf-8").strip() == "limited"
    assert not _container_exists(name)


def test_container_timeout_kills_and_removes_container(tmp_path, scanner_image):
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = _write_zip(spool, [("a.py", b"x = 1\n", None)])
    zip_path = spool / f"{upload_id}.zip"
    cfg = sandbox.SandboxConfig(image=scanner_image, timeout_seconds=1.5)
    name = f"dpdp-scan-{uuid.uuid4().hex}"
    cmd = sandbox._build_docker_run_command(
        cfg, name, zip_path, entrypoint_override=["python", "-c", "import time; time.sleep(30)"]
    )
    start = time.monotonic()
    with pytest.raises(sandbox.SandboxExecutionError, match="timed out"):
        sandbox._run_container_raw(cfg, cmd, name)
    elapsed = time.monotonic() - start
    assert elapsed < 10
    assert not _container_exists(name)


def test_lost_lease_abort_kills_and_removes_container(tmp_path, scanner_image):
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = _write_zip(spool, [("a.py", b"x = 1\n", None)])
    zip_path = spool / f"{upload_id}.zip"
    cfg = sandbox.SandboxConfig(image=scanner_image, timeout_seconds=30)
    name = f"dpdp-scan-{uuid.uuid4().hex}"
    cmd = sandbox._build_docker_run_command(
        cfg, name, zip_path, entrypoint_override=["python", "-c", "import time; time.sleep(30)"]
    )
    abort = threading.Event()
    timer = threading.Timer(0.6, abort.set)
    timer.start()
    start = time.monotonic()
    try:
        with pytest.raises(sandbox.SandboxAbortedError):
            sandbox._run_container_raw(cfg, cmd, name, abort=abort)
    finally:
        timer.cancel()
    assert time.monotonic() - start < 10
    assert not _container_exists(name)


def test_zip_bomb_and_unsafe_archives_rejected_permanently(tmp_path, scanner_image):
    spool = tmp_path / "spool"
    spool.mkdir()
    cfg = sandbox.SandboxConfig(image=scanner_image, timeout_seconds=30, tmpfs_size="128m")

    # 1. Zip bomb: 60 MB of zeros compresses down to ~60 KB.
    bomb_id = _write_zip(spool, [("bomb.py", b"0" * (60 * 1024 * 1024), None)])
    assert (spool / f"{bomb_id}.zip").stat().st_size < 1_000_000
    with pytest.raises(sandbox.PermanentScanError, match="50 MB|disk limit"):
        sandbox.run_sandbox_scan(spool, bomb_id, config=cfg)

    # 2. Symlink entry.
    sym_id = _write_zip(spool, [("link.py", b"/etc/passwd", stat.S_IFLNK | 0o777)])
    with pytest.raises(sandbox.PermanentScanError, match="symbolic link"):
        sandbox.run_sandbox_scan(spool, sym_id, config=cfg)

    # 3. Path traversal entry.
    trav_id = _write_zip(spool, [("../escape.py", b"email = 1\n", None)])
    with pytest.raises(sandbox.PermanentScanError, match="unsafe file path"):
        sandbox.run_sandbox_scan(spool, trav_id, config=cfg)

    # 4. Corrupt ZIP.
    corrupt_id = uuid.uuid4().hex
    corrupt_path = spool / f"{corrupt_id}.zip"
    corrupt_path.write_bytes(b"definitely not a zip file")
    corrupt_path.chmod(0o644)
    with pytest.raises(sandbox.PermanentScanError, match="not a valid ZIP"):
        sandbox.run_sandbox_scan(spool, corrupt_id, config=cfg)

    # 5. Too many entries (> 3000).
    many_id = _write_zip(spool, [(f"f{i}.py", b"", None) for i in range(3005)])
    with pytest.raises(sandbox.PermanentScanError, match="3000"):
        sandbox.run_sandbox_scan(spool, many_id, config=cfg)


def test_cleanup_removes_leftover_sandbox_containers(scanner_image):
    worker_id = f"test-worker-{uuid.uuid4().hex[:8]}"
    name = f"dpdp-scan-{uuid.uuid4().hex}"
    cfg = sandbox.SandboxConfig(image=scanner_image, worker_id=worker_id, stale_after_seconds=60)
    started = subprocess.run(
        [
            "docker", "run", "-d",
            "--name", name,
            "--network=none",
            "--label", "dpdp.sandbox=true",
            "--label", f"dpdp.worker={worker_id}",
            "--label", f"dpdp.created_at={int(time.time()) - 3600}",
            "--entrypoint", "python",
            scanner_image,
            "-c", "import time; time.sleep(60)",
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    assert started.returncode == 0
    assert _container_exists(name)
    try:
        removed = sandbox.cleanup_stale_containers(cfg)
        assert removed >= 1
        assert not _container_exists(name)
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def test_upload_under_umask_077_is_readable_by_real_container(tmp_path, scanner_image):
    from fastapi.testclient import TestClient

    from app.db import Outbox
    from app.main import create_app

    spool = tmp_path / "spool"
    db_path = tmp_path / "api.db"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("src/app.py", "email = user_input\n")

    old_umask = os.umask(0o077)
    try:
        from tests.conftest import migrate_database

        url = f"sqlite:///{db_path}"
        migrate_database(url)
        app = create_app(url, scan_spool_dir=spool)
        with TestClient(app, base_url="https://testserver") as client:
            reg = client.post(
                "/api/auth/register",
                json={"email": "umask@example.test", "password": "a-very-long-test-password"},
            )
            assert reg.status_code == 200
            csrf = client.cookies.get("dpdp_csrf", "")
            resp = client.post(
                "/api/scans",
                headers={"X-CSRF-Token": csrf},
                files={"file": ("source.zip", buf.getvalue(), "application/zip")},
            )
            assert resp.status_code == 202
            with app.state.session_factory() as db:
                event = db.query(Outbox).one()
                upload_id = event.upload_id
    finally:
        os.umask(old_umask)

    zip_path = spool / f"{upload_id}.zip"
    if os.name == "posix":
        assert stat.S_IMODE(spool.stat().st_mode) == 0o700
        assert stat.S_IMODE(zip_path.stat().st_mode) == 0o644

    cfg = sandbox.SandboxConfig(image=scanner_image, timeout_seconds=30)
    findings = sandbox.run_sandbox_scan(spool, upload_id, config=cfg)
    assert any(item["rule"] == "personal_data_field" for item in findings)


def test_real_container_handles_long_file_paths_without_failing(tmp_path, scanner_image):
    spool = tmp_path / "spool"
    spool.mkdir()
    ok_long = ("a/" * 220) + "ok.py"       # ~445 chars (>400, <=1024)
    too_long = ("b/" * 540) + "too.py"     # ~1086 chars (>1024)
    upload_id = _write_zip(
        spool,
        [
            (ok_long, b"email = value\n", None),
            (too_long, b"email = value\n", None),
        ],
    )
    cfg = sandbox.SandboxConfig(image=scanner_image, timeout_seconds=30)
    findings = sandbox.run_sandbox_scan(spool, upload_id, config=cfg)
    assert any(item["rule"] == "personal_data_field" and item["file"] == ok_long for item in findings)
    assert any(item["rule"] == "scanner_skipped_findings" for item in findings)


def test_dead_docker_socket_raises_sandbox_unavailable(tmp_path, scanner_image, monkeypatch):
    spool = tmp_path / "spool"
    spool.mkdir()
    upload_id = _write_zip(spool, [("src/app.py", b"email = value\n", None)])
    dead_socket = tmp_path / "nonexistent-docker.sock"
    monkeypatch.setenv("DOCKER_HOST", f"unix://{dead_socket}")
    cfg = sandbox.SandboxConfig(image=scanner_image, timeout_seconds=10)
    with pytest.raises(sandbox.SandboxUnavailableError):
        sandbox.run_sandbox_scan(spool, upload_id, config=cfg)
