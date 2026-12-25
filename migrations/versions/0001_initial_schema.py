"""Baseline schema matching the pre-organisations application tables.

Existing pre-Alembic databases from any earlier commit are left intact here and
brought forward cleanly by revision 0002.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-25
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME as MySQLDateTime

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def _utc_dt():
    return sa.DateTime(timezone=True).with_variant(MySQLDateTime(fsp=6), "mysql")


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    if "users" not in tables:
        op.create_table(
            "users",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("email", sa.String(length=320), nullable=False),
            sa.Column("password_hash", sa.String(length=256), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_users_email", "users", ["email"], unique=True)

    if "sessions" not in tables:
        op.create_table(
            "sessions",
            sa.Column("token_hash", sa.String(length=64), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("csrf_token_hash", sa.String(length=64), nullable=True),
        )
        op.create_index("ix_sessions_user_id", "sessions", ["user_id"])
        op.create_index("ix_sessions_expires_at", "sessions", ["expires_at"])

    if "auth_throttles" not in tables:
        op.create_table(
            "auth_throttles",
            sa.Column("scope_key", sa.String(length=64), primary_key=True),
            sa.Column("attempts", sa.Integer(), nullable=False),
            sa.Column("window_started_at", _utc_dt(), nullable=False),
            sa.Column("blocked_until", _utc_dt(), nullable=True),
            sa.Column("block_level", sa.Integer(), nullable=False),
        )

    if "scans" not in tables:
        op.create_table(
            "scans",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("filename", sa.String(length=255), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False),
            sa.Column("error", sa.Text(), nullable=True),
            sa.Column("findings", sa.JSON(), nullable=False),
            sqlite_autoincrement=True,
        )
        op.create_index("ix_scans_user_id", "scans", ["user_id"])
        op.create_index("ix_scans_created_at", "scans", ["created_at"])
        op.create_index("ix_scans_status", "scans", ["status"])

    if "outbox" not in tables:
        op.create_table(
            "outbox",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("event_type", sa.String(length=100), nullable=False),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("scan_id", sa.Integer(), nullable=True),
            sa.Column("user_id", sa.Integer(), nullable=True),
            sa.Column("upload_id", sa.String(length=32), nullable=True),
            sa.Column("created_at", _utc_dt(), nullable=False),
            sa.Column("processed_at", _utc_dt(), nullable=True),
            sa.Column("attempts", sa.Integer(), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False),
            sa.Column("available_at", _utc_dt(), nullable=False),
            sa.Column("claim_token", sa.String(length=64), nullable=True),
            sa.Column("lease_expires_at", _utc_dt(), nullable=True),
            sa.Column("finished_at", _utc_dt(), nullable=True),
        )
        for col in (
            "event_type", "scan_id", "user_id", "upload_id", "created_at",
            "status", "available_at", "claim_token", "lease_expires_at", "finished_at",
        ):
            op.create_index(f"ix_outbox_{col}", "outbox", [col])


def downgrade() -> None:
    for table in ("outbox", "scans", "auth_throttles", "sessions", "users"):
        if table in set(sa.inspect(op.get_bind()).get_table_names()):
            op.drop_table(table)
