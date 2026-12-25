"""Shared test helpers for running Alembic migrations on test databases."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config

ROOT = Path(__file__).resolve().parents[1]


def migrate_database(database_url: str, revision: str = "head") -> None:
    """Run Alembic upgrade explicitly against database_url."""
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    config.attributes["skip_logging_config"] = True
    command.upgrade(config, revision)
