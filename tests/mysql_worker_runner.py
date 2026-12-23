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
database_url = os.environ["DPDP_DATABASE_URL"]
spool_dir = Path(os.environ["DPDP_SCAN_SPOOL"])
engine = make_engine(database_url)
try:
    if not worker.process_one(make_session_factory(engine), spool_dir):
        raise SystemExit(3)
finally:
    engine.dispose()
