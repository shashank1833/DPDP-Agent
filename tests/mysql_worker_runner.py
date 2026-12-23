"""Child-process entry point used by the MySQL two-worker integration tests."""

import os
import time
from pathlib import Path

import app.worker as worker
from app.db import Outbox, make_engine, make_session_factory
from app.scanner import scan_directory


def fake_sandbox_scan(spool_dir: Path, upload_id: str, *, abort=None, config=None):
    import zipfile
    import tempfile

    delay = float(os.environ.get("DPDP_TEST_SCAN_DELAY", "0"))
    if delay > 0:
        time.sleep(delay)
    zip_path = spool_dir / f"{upload_id}.zip"
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        with zipfile.ZipFile(zip_path) as archive:
            archive.extractall(root)
        return scan_directory(root)


worker.run_sandbox_scan = fake_sandbox_scan

if os.environ.get("DPDP_TEST_DISABLE_HEARTBEAT") == "1":
    def disabled_heartbeat(factory, claim, stop, lost):
        return

    worker._heartbeat = disabled_heartbeat

start_at = float(os.environ.get("DPDP_WORKER_START_AT", "0"))
while time.time() < start_at:
    time.sleep(0.005)

database_url = os.environ["DPDP_DATABASE_URL"]
spool_dir = Path(os.environ["DPDP_SCAN_SPOOL"])
result_path = Path(os.environ["DPDP_WORKER_RESULT_FILE"])
wait_event_id_raw = os.environ.get("DPDP_WORKER_WAIT_EVENT_ID", "").strip()
wait_event_id = int(wait_event_id_raw) if wait_event_id_raw else None
wait_deadline = time.monotonic() + float(os.environ.get("DPDP_WORKER_WAIT_TIMEOUT", "20"))
expect_work = os.environ.get("DPDP_WORKER_EXPECT_WORK", "1") == "1"

engine = make_engine(database_url)
try:
    factory = make_session_factory(engine)
    processed = 0
    if wait_event_id is None:
        while worker.process_one(factory, spool_dir):
            processed += 1
    else:
        while time.monotonic() < wait_deadline:
            if worker.process_one(factory, spool_dir):
                processed += 1
            with factory() as db:
                event = db.get(Outbox, wait_event_id)
                if event is None or event.status in ("done", "dead", "cancelled"):
                    break
            time.sleep(0.05)
    result_path.write_text(str(processed), encoding="ascii")
    if expect_work and processed == 0:
        raise SystemExit(3)
finally:
    engine.dispose()
