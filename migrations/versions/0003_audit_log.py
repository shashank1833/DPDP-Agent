"""Add append-only audit_log (no foreign keys) and SQLite AUTOINCREMENT on users/organisations.

MySQL note:
  Creating BEFORE UPDATE / BEFORE DELETE triggers requires the TRIGGER privilege on
  the target database. When binary logging is enabled (log_bin=1) and
  log_bin_trust_function_creators=0, MySQL also requires SUPER (or equivalent
  privilege). This migration checks privileges before making any schema change.

Retention purge:
  Purging audit_log entries older than 1 year must be run as a separate privileged
  maintenance job using a dedicated admin DB user. The application DB user must not
  hold DROP TRIGGER or DELETE privileges on audit_log.

Revision ID: 0003_audit_log
Revises: 0002_orgs_and_memberships
Create Date: 2026-12-25
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME as MySQLDateTime

revision = "0003_audit_log"
down_revision = "0002_orgs_and_memberships"
branch_labels = None
depends_on = None


def _utc_dt():
    return sa.DateTime(timezone=True).with_variant(MySQLDateTime(fsp=6), "mysql")


def _check_mysql_trigger_privileges(bind) -> None:
    """Fail with a clear message before making any DDL change if MySQL trigger privileges are missing."""
    grants = bind.exec_driver_sql("SHOW GRANTS FOR CURRENT_USER()").scalars().all()
    grants_upper = "\n".join(str(g).upper() for g in grants)

    has_all_global = "GRANT ALL PRIVILEGES ON *.*" in grants_upper
    current_db = str(bind.exec_driver_sql("SELECT DATABASE()").scalar() or "").upper()
    has_all_db = bool(current_db) and (
        f"GRANT ALL PRIVILEGES ON `{current_db}`.*" in grants_upper
        or f"GRANT ALL PRIVILEGES ON {current_db}.*" in grants_upper
    )
    has_trigger = has_all_global or has_all_db or "TRIGGER" in grants_upper
    if not has_trigger:
        raise RuntimeError(
            "MySQL migration aborted before changing the schema: the current database user lacks "
            "the TRIGGER privilege required to create append-only triggers on audit_log. "
            "Grant TRIGGER on this database (and set log_bin_trust_function_creators=1 if binary "
            "logging is enabled), then re-run: alembic upgrade head"
        )

    log_bin = bind.exec_driver_sql("SELECT @@log_bin").scalar()
    trust_creators = bind.exec_driver_sql("SELECT @@log_bin_trust_function_creators").scalar()
    has_super = has_all_global or "SUPER" in grants_upper or "SYSTEM_VARIABLES_ADMIN" in grants_upper
    if int(log_bin or 0) == 1 and int(trust_creators or 0) == 0 and not has_super:
        raise RuntimeError(
            "MySQL migration aborted before changing the schema: binary logging is enabled with "
            "log_bin_trust_function_creators=0 and the current user lacks SUPER privilege to create "
            "triggers on audit_log. Set log_bin_trust_function_creators=1 or run the migration with "
            "a privileged admin account, then re-run: alembic upgrade head"
        )


def _sqlite_preserve_autoincrement_rebuild(bind, table_name: str, create_sql: str, columns: str, indexes: list[tuple[str, list[str], bool]]) -> None:
    """Rebuild a SQLite table with AUTOINCREMENT while preserving sqlite_sequence."""
    ddl = bind.exec_driver_sql(
        f"SELECT sql FROM sqlite_master WHERE type='table' AND name='{table_name}'"
    ).scalar()
    if ddl and "AUTOINCREMENT" in ddl.upper():
        return

    old_seq = 0
    has_seq_table = bind.exec_driver_sql(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
    ).first() is not None
    if has_seq_table:
        seq_val = bind.exec_driver_sql(
            f"SELECT seq FROM sqlite_sequence WHERE name='{table_name}'"
        ).scalar()
        old_seq = int(seq_val or 0)
    max_id = int(bind.exec_driver_sql(f"SELECT COALESCE(MAX(id), 0) FROM {table_name}").scalar() or 0)
    target_seq = max(old_seq, max_id)

    bind.exec_driver_sql("PRAGMA foreign_keys=OFF")
    try:
        bind.exec_driver_sql(f"DROP TABLE IF EXISTS {table_name}_new")
        bind.exec_driver_sql(create_sql)
        bind.exec_driver_sql(
            f"INSERT INTO {table_name}_new ({columns}) SELECT {columns} FROM {table_name}"
        )
        bind.exec_driver_sql(f"DROP TABLE {table_name}")
        bind.exec_driver_sql(f"ALTER TABLE {table_name}_new RENAME TO {table_name}")
        for idx_name, idx_cols, unique in indexes:
            op.create_index(idx_name, table_name, idx_cols, unique=unique)
        if target_seq > 0:
            existing_seq = bind.exec_driver_sql(
                f"SELECT seq FROM sqlite_sequence WHERE name='{table_name}'"
            ).scalar()
            if existing_seq is None:
                bind.execute(
                    sa.text("INSERT INTO sqlite_sequence (name, seq) VALUES (:name, :seq)"),
                    {"name": table_name, "seq": target_seq},
                )
            elif int(existing_seq) < target_seq:
                bind.execute(
                    sa.text("UPDATE sqlite_sequence SET seq = :seq WHERE name = :name"),
                    {"name": table_name, "seq": target_seq},
                )
    finally:
        bind.exec_driver_sql("PRAGMA foreign_keys=ON")


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    # Check MySQL trigger privileges BEFORE altering any table.
    if dialect == "mysql":
        _check_mysql_trigger_privileges(bind)

    if dialect == "sqlite":
        _sqlite_preserve_autoincrement_rebuild(
            bind,
            "users",
            (
                "CREATE TABLE users_new ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "email VARCHAR(320) NOT NULL, "
                "password_hash VARCHAR(256) NOT NULL, "
                "created_at DATETIME NOT NULL)"
            ),
            "id, email, password_hash, created_at",
            [("ix_users_email", ["email"], True)],
        )
        _sqlite_preserve_autoincrement_rebuild(
            bind,
            "organisations",
            (
                "CREATE TABLE organisations_new ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(200) NOT NULL, "
                "personal_owner_user_id INTEGER UNIQUE, "
                "created_at DATETIME NOT NULL, "
                "FOREIGN KEY(personal_owner_user_id) REFERENCES users(id) ON DELETE SET NULL)"
            ),
            "id, name, personal_owner_user_id, created_at",
            [("ix_organisations_personal_owner_user_id", ["personal_owner_user_id"], True)],
        )

    # Create append-only audit_log with NO foreign keys (plain immutable integers).
    tables = set(sa.inspect(bind).get_table_names())
    if "audit_log" not in tables:
        op.create_table(
            "audit_log",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("org_id", sa.Integer(), nullable=True),
            sa.Column("actor_user_id", sa.Integer(), nullable=True),
            sa.Column("action", sa.String(length=64), nullable=False),
            sa.Column("target_type", sa.String(length=64), nullable=True),
            sa.Column("target_id", sa.Integer(), nullable=True),
            sa.Column("details", sa.JSON(), nullable=False),
            sa.Column("created_at", _utc_dt(), nullable=False),
        )
        op.create_index("ix_audit_log_org_id", "audit_log", ["org_id"])
        op.create_index("ix_audit_log_actor_user_id", "audit_log", ["actor_user_id"])
        op.create_index("ix_audit_log_action", "audit_log", ["action"])
        op.create_index("ix_audit_log_created_at", "audit_log", ["created_at"])
        op.create_index("ix_audit_log_org_created", "audit_log", ["org_id", "created_at"])
        op.create_index("ix_audit_log_org_id_id", "audit_log", ["org_id", "id"])

    if dialect == "sqlite":
        bind.exec_driver_sql(
            "CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update "
            "BEFORE UPDATE ON audit_log "
            "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
        )
        bind.exec_driver_sql(
            "CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete "
            "BEFORE DELETE ON audit_log "
            "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
        )
    elif dialect == "mysql":
        bind.exec_driver_sql("DROP TRIGGER IF EXISTS trg_audit_log_no_update")
        bind.exec_driver_sql("DROP TRIGGER IF EXISTS trg_audit_log_no_delete")
        bind.exec_driver_sql(
            "CREATE TRIGGER trg_audit_log_no_update "
            "BEFORE UPDATE ON audit_log FOR EACH ROW "
            "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only'"
        )
        bind.exec_driver_sql(
            "CREATE TRIGGER trg_audit_log_no_delete "
            "BEFORE DELETE ON audit_log FOR EACH ROW "
            "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only'"
        )


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    if dialect in ("sqlite", "mysql"):
        bind.exec_driver_sql("DROP TRIGGER IF EXISTS trg_audit_log_no_update")
        bind.exec_driver_sql("DROP TRIGGER IF EXISTS trg_audit_log_no_delete")
    if "audit_log" in set(sa.inspect(bind).get_table_names()):
        op.drop_table("audit_log")
