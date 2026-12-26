"""Add GitHub App installations, OAuth states, repositories, webhook deliveries, and scan commit metadata.

Revision ID: 0004_github_integration
Revises: 0003_audit_log
Create Date: 2026-12-25
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.mysql import DATETIME as MySQLDateTime

revision = "0004_github_integration"
down_revision = "0003_audit_log"
branch_labels = None
depends_on = None


def _utc_dt():
    return sa.DateTime(timezone=True).with_variant(MySQLDateTime(fsp=6), "mysql")


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())

    if "github_oauth_states" not in tables:
        op.create_table(
            "github_oauth_states",
            sa.Column("state_hash", sa.String(length=64), primary_key=True),
            sa.Column("org_id", sa.Integer(), sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("session_token_hash", sa.String(length=64), nullable=False),
            sa.Column("expires_at", _utc_dt(), nullable=False),
            sa.Column("used_at", _utc_dt(), nullable=True),
            sa.Column("created_at", _utc_dt(), nullable=False),
        )
        for col in ("org_id", "user_id", "session_token_hash", "expires_at"):
            op.create_index(f"ix_github_oauth_states_{col}", "github_oauth_states", [col])

    if "github_installations" not in tables:
        op.create_table(
            "github_installations",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("org_id", sa.Integer(), sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("installation_id", sa.BigInteger(), nullable=False, unique=True),
            sa.Column("account_login", sa.String(length=200), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False),
            sa.Column("created_by_user_id", sa.Integer(), nullable=True),
            sa.Column("created_at", _utc_dt(), nullable=False),
        )
        op.create_index("ix_github_installations_org_id", "github_installations", ["org_id"])
        op.create_index("ix_github_installations_installation_id", "github_installations", ["installation_id"], unique=True)
        op.create_index("ix_github_installations_status", "github_installations", ["status"])

    if "repositories" not in tables:
        op.create_table(
            "repositories",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("org_id", sa.Integer(), sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
            sa.Column(
                "installation_row_id",
                sa.Integer(),
                sa.ForeignKey("github_installations.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("github_repo_id", sa.BigInteger(), nullable=False),
            sa.Column("full_name", sa.String(length=300), nullable=False),
            sa.Column("default_branch", sa.String(length=200), nullable=False),
            sa.Column("created_at", _utc_dt(), nullable=False),
            sa.UniqueConstraint("org_id", "github_repo_id", name="uq_repositories_org_gh_id"),
        )
        op.create_index("ix_repositories_org_id", "repositories", ["org_id"])
        op.create_index("ix_repositories_installation_row_id", "repositories", ["installation_row_id"])
        op.create_index("ix_repositories_github_repo_id", "repositories", ["github_repo_id"])

    if "webhook_deliveries" not in tables:
        op.create_table(
            "webhook_deliveries",
            sa.Column("delivery_id", sa.String(length=128), primary_key=True),
            sa.Column("event_type", sa.String(length=64), nullable=False),
            sa.Column("received_at", _utc_dt(), nullable=False),
        )
        op.create_index("ix_webhook_deliveries_event_type", "webhook_deliveries", ["event_type"])

    scan_cols = {c["name"] for c in sa.inspect(bind).get_columns("scans")}
    if "repository_id" not in scan_cols:
        op.add_column("scans", sa.Column("repository_id", sa.Integer(), nullable=True))
        op.create_index("ix_scans_repository_id", "scans", ["repository_id"])
    if "commit_sha" not in scan_cols:
        op.add_column("scans", sa.Column("commit_sha", sa.String(length=40), nullable=True))


def downgrade() -> None:
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())
    for table in ("webhook_deliveries", "repositories", "github_installations", "github_oauth_states"):
        if table in tables:
            op.drop_table(table)
