"""Add organisations and memberships, upgrade any legacy schema, preserve SQLite AUTOINCREMENT.

Back up your database before running this migration in production. On MySQL, DDL
statements commit implicitly and a failed migration can leave the schema partially applied.

Revision ID: 0002_orgs_and_memberships
Revises: 0001_initial_schema
Create Date: 2026-12-25
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME as MySQLDateTime

revision = "0002_orgs_and_memberships"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def _utc_dt():
    return sa.DateTime(timezone=True).with_variant(MySQLDateTime(fsp=6), "mysql")


def _index_names(bind, table: str) -> set[str]:
    return {idx["name"] for idx in sa.inspect(bind).get_indexes(table) if idx.get("name")}


def _column_names(bind, table: str) -> set[str]:
    return {col["name"] for col in sa.inspect(bind).get_columns(table)}


def _upgrade_legacy_tables(bind) -> None:
    """Bring databases from any earlier commit (pre-leases, pre-auth-throttles, pre-CSRF) up to baseline."""
    dialect = bind.dialect.name
    tables = set(sa.inspect(bind).get_table_names())

    if "auth_throttles" not in tables:
        op.create_table(
            "auth_throttles",
            sa.Column("scope_key", sa.String(length=64), primary_key=True),
            sa.Column("attempts", sa.Integer(), nullable=False),
            sa.Column("window_started_at", _utc_dt(), nullable=False),
            sa.Column("blocked_until", _utc_dt(), nullable=True),
            sa.Column("block_level", sa.Integer(), nullable=False),
        )

    if "sessions" in tables and "csrf_token_hash" not in _column_names(bind, "sessions"):
        op.add_column("sessions", sa.Column("csrf_token_hash", sa.String(length=64), nullable=True))

    if "outbox" in tables:
        existing = _column_names(bind, "outbox")
        dt_sql = "DATETIME(6)" if dialect == "mysql" else "DATETIME"
        additions = {
            "scan_id": "INTEGER",
            "user_id": "INTEGER",
            "upload_id": "VARCHAR(32)",
            "status": "VARCHAR(16)",
            "available_at": dt_sql,
            "claim_token": "VARCHAR(64)",
            "lease_expires_at": dt_sql,
            "finished_at": dt_sql,
        }
        for name, sql_type in additions.items():
            if name not in existing:
                bind.exec_driver_sql(f"ALTER TABLE outbox ADD COLUMN {name} {sql_type}")

        bind.exec_driver_sql(
            "UPDATE outbox SET status = CASE WHEN processed_at IS NULL THEN 'pending' ELSE 'done' END "
            "WHERE status IS NULL"
        )
        bind.exec_driver_sql("UPDATE outbox SET available_at = created_at WHERE available_at IS NULL")
        bind.exec_driver_sql(
            "UPDATE outbox SET finished_at = processed_at "
            "WHERE status = 'done' AND finished_at IS NULL AND processed_at IS NOT NULL"
        )

        # Backfill scan_id, user_id, upload_id and payload.user_id for pre-lease queued scans.
        rows = bind.execute(
            sa.text("SELECT id, payload, scan_id, user_id, upload_id, status FROM outbox WHERE scan_id IS NULL OR user_id IS NULL OR upload_id IS NULL")
        ).mappings().all()
        now = datetime.now(timezone.utc)
        for row in rows:
            raw_payload = row["payload"]
            payload = dict(raw_payload) if isinstance(raw_payload, dict) else json.loads(raw_payload or "{}")
            scan_id = row["scan_id"] if row["scan_id"] is not None else payload.get("scan_id")
            try:
                scan_id = int(scan_id) if scan_id is not None else None
            except (TypeError, ValueError):
                scan_id = None
            upload_id = row["upload_id"] or payload.get("upload_id")
            upload_id = upload_id if isinstance(upload_id, str) and len(upload_id) == 32 else None
            user_id = row["user_id"]

            scan_row = None
            if scan_id is not None and "scans" in tables:
                scan_row = bind.execute(
                    sa.text("SELECT id, user_id FROM scans WHERE id = :scan_id"),
                    {"scan_id": scan_id},
                ).mappings().first()
            if scan_row is not None:
                user_id = scan_row["user_id"]
                payload["scan_id"] = scan_row["id"]
                payload["user_id"] = scan_row["user_id"]
                if upload_id is not None:
                    payload["upload_id"] = upload_id
            elif user_id is None:
                user_id = payload.get("user_id")

            status = row["status"]
            finished_at = None
            processed_at = None
            if status in ("pending", "processing") and (scan_row is None or upload_id is None or user_id is None):
                status = "cancelled"
                finished_at = now
                processed_at = now

            if finished_at is not None:
                bind.execute(
                    sa.text(
                        "UPDATE outbox SET scan_id = :scan_id, user_id = :user_id, upload_id = :upload_id, "
                        "payload = :payload, status = :status, processed_at = :processed_at, "
                        "finished_at = :finished_at, claim_token = NULL, lease_expires_at = NULL "
                        "WHERE id = :id"
                    ),
                    {
                        "id": row["id"],
                        "scan_id": scan_id,
                        "user_id": user_id,
                        "upload_id": upload_id,
                        "payload": json.dumps(payload),
                        "status": status,
                        "processed_at": processed_at,
                        "finished_at": finished_at,
                    },
                )
            else:
                bind.execute(
                    sa.text(
                        "UPDATE outbox SET scan_id = :scan_id, user_id = :user_id, upload_id = :upload_id, "
                        "payload = :payload WHERE id = :id"
                    ),
                    {
                        "id": row["id"],
                        "scan_id": scan_id,
                        "user_id": user_id,
                        "upload_id": upload_id,
                        "payload": json.dumps(payload),
                    },
                )

        if dialect == "mysql":
            bind.exec_driver_sql("ALTER TABLE outbox MODIFY COLUMN status VARCHAR(16) NOT NULL")
            bind.exec_driver_sql("ALTER TABLE outbox MODIFY COLUMN available_at DATETIME(6) NOT NULL")
            bind.exec_driver_sql("ALTER TABLE outbox MODIFY COLUMN lease_expires_at DATETIME(6) NULL")
            bind.exec_driver_sql("ALTER TABLE outbox MODIFY COLUMN finished_at DATETIME(6) NULL")

        existing_indexes = _index_names(bind, "outbox")
        for col in (
            "event_type", "scan_id", "user_id", "upload_id", "created_at",
            "status", "available_at", "claim_token", "lease_expires_at", "finished_at",
        ):
            idx_name = f"ix_outbox_{col}"
            if idx_name not in existing_indexes:
                op.create_index(idx_name, "outbox", [col])


def _rebuild_sqlite_scans_with_autoincrement(bind) -> None:
    """Explicitly rebuild SQLite scans preserving AUTOINCREMENT and sqlite_sequence."""
    old_seq = 0
    has_seq_table = bind.exec_driver_sql(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
    ).first() is not None
    if has_seq_table:
        seq_val = bind.exec_driver_sql(
            "SELECT seq FROM sqlite_sequence WHERE name='scans'"
        ).scalar()
        old_seq = int(seq_val or 0)
    max_id = int(bind.exec_driver_sql("SELECT COALESCE(MAX(id), 0) FROM scans").scalar() or 0)
    target_seq = max(old_seq, max_id)

    bind.exec_driver_sql("DROP TABLE IF EXISTS scans_new")
    bind.exec_driver_sql(
        "CREATE TABLE scans_new ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "user_id INTEGER NOT NULL, "
        "org_id INTEGER NOT NULL, "
        "filename VARCHAR(255) NOT NULL, "
        "created_at DATETIME NOT NULL, "
        "status VARCHAR(32) NOT NULL, "
        "error TEXT, "
        "findings JSON NOT NULL, "
        "FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE, "
        "FOREIGN KEY(org_id) REFERENCES organisations(id) ON DELETE CASCADE)"
    )
    bind.exec_driver_sql(
        "INSERT INTO scans_new (id, user_id, org_id, filename, created_at, status, error, findings) "
        "SELECT id, user_id, org_id, filename, created_at, status, error, findings FROM scans"
    )
    bind.exec_driver_sql("DROP TABLE scans")
    bind.exec_driver_sql("ALTER TABLE scans_new RENAME TO scans")

    op.create_index("ix_scans_user_id", "scans", ["user_id"])
    op.create_index("ix_scans_org_id", "scans", ["org_id"])
    op.create_index("ix_scans_created_at", "scans", ["created_at"])
    op.create_index("ix_scans_status", "scans", ["status"])
    op.create_index("ix_scans_org_created", "scans", ["org_id", "created_at"])
    op.create_index("ix_scans_org_status", "scans", ["org_id", "status"])

    if target_seq > 0:
        existing_seq = bind.exec_driver_sql(
            "SELECT seq FROM sqlite_sequence WHERE name='scans'"
        ).scalar()
        if existing_seq is None:
            bind.execute(
                sa.text("INSERT INTO sqlite_sequence (name, seq) VALUES ('scans', :seq)"),
                {"seq": target_seq},
            )
        elif int(existing_seq) < target_seq:
            bind.execute(
                sa.text("UPDATE sqlite_sequence SET seq = :seq WHERE name='scans'"),
                {"seq": target_seq},
            )


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    _upgrade_legacy_tables(bind)

    tables = set(sa.inspect(bind).get_table_names())
    if "organisations" not in tables:
        op.create_table(
            "organisations",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(length=200), nullable=False),
            sa.Column(
                "personal_owner_user_id",
                sa.Integer(),
                sa.ForeignKey("users.id", ondelete="SET NULL"),
                nullable=True,
                unique=True,
            ),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_organisations_personal_owner_user_id", "organisations", ["personal_owner_user_id"], unique=True)

    if "memberships" not in tables:
        op.create_table(
            "memberships",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("org_id", sa.Integer(), sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("role", sa.String(length=32), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("org_id", "user_id", name="uq_memberships_org_user"),
        )
        op.create_index("ix_memberships_org_id", "memberships", ["org_id"])
        op.create_index("ix_memberships_user_id", "memberships", ["user_id"])

    if "org_id" not in _column_names(bind, "scans"):
        op.add_column("scans", sa.Column("org_id", sa.Integer(), nullable=True))
    if "org_id" not in _column_names(bind, "outbox"):
        op.add_column("outbox", sa.Column("org_id", sa.Integer(), nullable=True))

    # Backfill one personal organisation and owner membership per existing user.
    now = datetime.now(timezone.utc)
    users = bind.execute(sa.text("SELECT id, email FROM users ORDER BY id")).mappings().all()
    personal_org_by_user: dict[int, int] = {}
    for user in users:
        uid = user["id"]
        existing_org_id = bind.execute(
            sa.text("SELECT id FROM organisations WHERE personal_owner_user_id = :uid"),
            {"uid": uid},
        ).scalar()
        if existing_org_id is None:
            org_name = f"Personal workspace ({user['email']})"[:200]
            bind.execute(
                sa.text(
                    "INSERT INTO organisations (name, personal_owner_user_id, created_at) "
                    "VALUES (:name, :uid, :created_at)"
                ),
                {"name": org_name, "uid": uid, "created_at": now},
            )
            existing_org_id = bind.execute(
                sa.text("SELECT id FROM organisations WHERE personal_owner_user_id = :uid"),
                {"uid": uid},
            ).scalar()
        personal_org_by_user[uid] = int(existing_org_id)

        existing_membership = bind.execute(
            sa.text("SELECT id FROM memberships WHERE org_id = :oid AND user_id = :uid"),
            {"oid": existing_org_id, "uid": uid},
        ).scalar()
        if existing_membership is None:
            bind.execute(
                sa.text(
                    "INSERT INTO memberships (org_id, user_id, role, created_at) "
                    "VALUES (:oid, :uid, 'owner', :created_at)"
                ),
                {"oid": existing_org_id, "uid": uid, "created_at": now},
            )

    # Move existing scans and outbox rows into each owner's personal organisation.
    for uid, oid in personal_org_by_user.items():
        bind.execute(
            sa.text("UPDATE scans SET org_id = :oid WHERE user_id = :uid AND org_id IS NULL"),
            {"oid": oid, "uid": uid},
        )
        bind.execute(
            sa.text("UPDATE outbox SET org_id = :oid WHERE user_id = :uid AND org_id IS NULL"),
            {"oid": oid, "uid": uid},
        )

    if dialect == "sqlite":
        _rebuild_sqlite_scans_with_autoincrement(bind)
        if "ix_outbox_org_id" not in _index_names(bind, "outbox"):
            op.create_index("ix_outbox_org_id", "outbox", ["org_id"])
    else:
        if dialect == "mysql":
            bind.exec_driver_sql("ALTER TABLE scans MODIFY COLUMN org_id INT NOT NULL")
        else:
            op.alter_column("scans", "org_id", existing_type=sa.Integer(), nullable=False)

        scan_indexes = _index_names(bind, "scans")
        if "ix_scans_org_id" not in scan_indexes:
            op.create_index("ix_scans_org_id", "scans", ["org_id"])
        if "ix_scans_org_created" not in scan_indexes:
            op.create_index("ix_scans_org_created", "scans", ["org_id", "created_at"])
        if "ix_scans_org_status" not in scan_indexes:
            op.create_index("ix_scans_org_status", "scans", ["org_id", "status"])

        scan_fks = {fk["name"] for fk in sa.inspect(bind).get_foreign_keys("scans") if fk.get("name")}
        if "fk_scans_org_id" not in scan_fks:
            op.create_foreign_key(
                "fk_scans_org_id", "scans", "organisations", ["org_id"], ["id"], ondelete="CASCADE"
            )

        outbox_indexes = _index_names(bind, "outbox")
        if "ix_outbox_org_id" not in outbox_indexes:
            op.create_index("ix_outbox_org_id", "outbox", ["org_id"])
        outbox_fks = {fk["name"] for fk in sa.inspect(bind).get_foreign_keys("outbox") if fk.get("name")}
        if "fk_outbox_org_id" not in outbox_fks:
            op.create_foreign_key(
                "fk_outbox_org_id", "outbox", "organisations", ["org_id"], ["id"], ondelete="CASCADE"
            )


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    if dialect == "sqlite":
        op.drop_table("memberships")
        op.drop_table("organisations")
    else:
        for fk in ("fk_outbox_org_id",):
            try:
                op.drop_constraint(fk, "outbox", type_="foreignkey")
            except Exception:
                pass
        for fk in ("fk_scans_org_id",):
            try:
                op.drop_constraint(fk, "scans", type_="foreignkey")
            except Exception:
                pass
        op.drop_column("outbox", "org_id")
        op.drop_column("scans", "org_id")
        op.drop_table("memberships")
        op.drop_table("organisations")
