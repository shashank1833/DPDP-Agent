"""E2E test backend running the real FastAPI app with an in-process scan worker.

Uses DPDP_COOKIE_SECURE=false solely for localhost HTTP Playwright tests.
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ["DPDP_COOKIE_SECURE"] = "false"

import uvicorn
from sqlalchemy import select

from app.db import Outbox, Scan
from app.main import create_app
from app.sandbox_runner import extract_zip_safely
from app.scanner import scan_directory


def _run_e2e_worker(app, spool: Path, stop_event: threading.Event) -> None:
    factory = app.state.session_factory
    while not stop_event.is_set():
        try:
            with factory() as db:
                event = db.scalar(
                    select(Outbox).where(Outbox.status == "pending").order_by(Outbox.id).limit(1)
                )
                if event is None:
                    time.sleep(0.1)
                    continue
                scan = db.get(Scan, event.scan_id)
                if scan is None:
                    event.status = "cancelled"
                    db.commit()
                    continue
                zip_path = spool / f"{event.upload_id}.zip"
                if not zip_path.is_file():
                    event.status = "dead"
                    scan.status = "failed"
                    scan.error = "The scan upload is missing."
                    db.commit()
                    continue

                with zipfile.ZipFile(zip_path) as archive:
                    names = set(archive.namelist())

                if "wait-marker.txt" in names:
                    # Keep queued with the exact scanner-unavailable status message.
                    scan.status = "queued"
                    scan.error = "Scanner is temporarily unavailable; waiting to retry."
                    event.status = "done"
                    db.commit()
                    continue

                with tempfile.TemporaryDirectory(prefix="dpdp-e2e-scan-") as temp_dir:
                    source_root = Path(temp_dir) / "source"
                    source_root.mkdir()
                    extract_zip_safely(zip_path, source_root)
                    findings = scan_directory(source_root)

                if "skipped-marker.txt" in names:
                    findings.append({
                        "id": "scanner_skipped_findings:summary:1",
                        "rule": "scanner_skipped_findings",
                        "title": "1 finding(s) skipped due to path length limit",
                        "severity": "low",
                        "file": "(scan-summary)",
                        "line": 1,
                        "explanation": "Skipped 1 finding(s) whose relative path exceeded 1024 characters.",
                        "status": "needs_review",
                    })

                scan.findings = findings
                scan.status = "complete"
                scan.error = None
                event.status = "done"
                db.commit()
        except Exception:
            time.sleep(0.2)


def main() -> None:
    temp_dir = tempfile.TemporaryDirectory(prefix="dpdp-e2e-")
    db_path = Path(temp_dir.name) / "e2e.db"
    spool_dir = Path(temp_dir.name) / "spool"
    db_url = f"sqlite:///{db_path}"
    from tests.conftest import migrate_database

    migrate_database(db_url)
    app = create_app(db_url, scan_spool_dir=spool_dir)

    stop_event = threading.Event()
    worker_thread = threading.Thread(target=_run_e2e_worker, args=(app, spool_dir, stop_event), daemon=True)
    worker_thread.start()
    try:
        uvicorn.run(app, host="127.0.0.1", port=8001, log_level="warning")
    finally:
        stop_event.set()
        worker_thread.join(timeout=2)
        temp_dir.cleanup()


if __name__ == "__main__":
    main()
