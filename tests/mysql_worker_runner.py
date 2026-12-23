"""Child-process entry point used by the MySQL two-worker integration test."""

import os
import time
from pathlib import Path

import app.worker as worker
from app.db import make_engine, make_session_factory


real_scan = worker.scan_directory


def delayed_scan(root):
    time.sleep(float(os.environ.get("DPDP_TEST_SCAN_DELAY", "0")))
    return real_scan(root)


worker.scan_directory = delayed_scan
start_at = float(os.environ.get("DPDP_WORKER_START_AT", "0"))
while time.time() < start_at:
    time.sleep(0.005)
database_url = os.environ["DPDP_DATABASE_URL"]
spool_dir = Path(os.environ["DPDP_SCAN_SPOOL"])
result_path = Path(os.environ["DPDP_WORKER_RESULT_FILE"])
engine = make_engine(database_url)
try:
    factory = make_session_factory(engine)
    processed = 0
    while worker.process_one(factory, spool_dir):
        processed += 1
    result_path.write_text(str(processed), encoding="ascii")
    if processed == 0:
        raise SystemExit(3)
finally:
    engine.dispose()
