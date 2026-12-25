"""Database models for local accounts, revocable sessions and scan records."""

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, String, Text, create_engine, inspect, select
from sqlalchemy.dialects.mysql import DATETIME as MySQLDateTime
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


def utc_datetime_type():
    """Keep lease comparisons precise on MySQL, whose default DATETIME has second precision."""
    return DateTime(timezone=True).with_variant(MySQLDateTime(fsp=6), "mysql")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Session(Base):
    __tablename__ = "sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    csrf_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AuthThrottle(Base):
    """Persistent per-scope authentication throttles shared by API processes."""
    __tablename__ = "auth_throttles"

    scope_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    window_started_at: Mapped[datetime] = mapped_column(utc_datetime_type())
    blocked_until: Mapped[datetime | None] = mapped_column(utc_datetime_type(), nullable=True)
    block_level: Mapped[int] = mapped_column(Integer, default=0)


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings: Mapped[list[dict]] = mapped_column(JSON, default=list)


class Outbox(Base):
    __tablename__ = "outbox"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_type: Mapped[str] = mapped_column(String(100), index=True)
    payload: Mapped[dict] = mapped_column(JSON)
    scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    upload_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(utc_datetime_type(), default=lambda: datetime.now(timezone.utc), index=True)
    processed_at: Mapped[datetime | None] = mapped_column(utc_datetime_type(), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    available_at: Mapped[datetime] = mapped_column(utc_datetime_type(), default=lambda: datetime.now(timezone.utc), index=True)
    claim_token: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(utc_datetime_type(), nullable=True, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(utc_datetime_type(), nullable=True, index=True)


def make_engine(database_url: str):
    if database_url.startswith("sqlite"):
        return create_engine(database_url, connect_args={"check_same_thread": False, "timeout": 30})
    return create_engine(database_url, pool_pre_ping=True)


def make_session_factory(engine):
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


def upgrade_session_schema(engine) -> None:
    """Add CSRF token hash column to existing sessions tables."""
    if not inspect(engine).has_table("sessions"):
        return
    existing = {column["name"] for column in inspect(engine).get_columns("sessions")}
    if "csrf_token_hash" not in existing:
        with engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE sessions ADD COLUMN csrf_token_hash VARCHAR(64) NULL")


def upgrade_outbox_schema(engine) -> None:
    """Add lease columns to databases created by the first local outbox version."""
    if not inspect(engine).has_table("outbox"):
        return
    existing = {column["name"] for column in inspect(engine).get_columns("outbox")}
    additions = {
        "scan_id": "INTEGER",
        "user_id": "INTEGER",
        "upload_id": "VARCHAR(32)",
        "status": "VARCHAR(16)",
        "available_at": "DATETIME",
        "claim_token": "VARCHAR(64)",
        "lease_expires_at": "DATETIME",
        "finished_at": "DATETIME",
    }
    with engine.begin() as connection:
        for name, sql_type in additions.items():
            if name not in existing:
                if name in {"available_at", "lease_expires_at", "finished_at"} and engine.dialect.name == "mysql":
                    sql_type = "DATETIME(6)"
                connection.exec_driver_sql(f"ALTER TABLE outbox ADD COLUMN {name} {sql_type}")
        connection.exec_driver_sql(
            "UPDATE outbox SET status = CASE WHEN processed_at IS NULL THEN 'pending' ELSE 'done' END "
            "WHERE status IS NULL"
        )
        connection.exec_driver_sql("UPDATE outbox SET available_at = created_at WHERE available_at IS NULL")
        connection.exec_driver_sql(
            "UPDATE outbox SET finished_at = processed_at "
            "WHERE status = 'done' AND finished_at IS NULL AND processed_at IS NOT NULL"
        )

    factory = make_session_factory(engine)
    has_scans = inspect(engine).has_table("scans")
    with factory() as db:
        for event in db.scalars(select(Outbox).where(Outbox.scan_id.is_(None))).all():
            payload = dict(event.payload) if isinstance(event.payload, dict) else {}
            scan_id = payload.get("scan_id")
            upload_id = payload.get("upload_id")
            try:
                scan_id = int(scan_id)
            except (TypeError, ValueError):
                scan_id = None
            scan = db.get(Scan, scan_id) if scan_id is not None and has_scans else None
            event.scan_id = scan_id
            event.upload_id = upload_id if isinstance(upload_id, str) and len(upload_id) == 32 else None
            if scan is not None:
                # Use the persisted scan owner as the authority for legacy events.
                event.user_id = scan.user_id
                payload["scan_id"] = scan.id
                payload["user_id"] = scan.user_id
                if event.upload_id is not None:
                    payload["upload_id"] = event.upload_id
                event.payload = payload
            else:
                event.user_id = payload.get("user_id")
            if event.status in {"pending", "processing"} and (scan is None or event.upload_id is None or event.user_id is None):
                event.status = "cancelled"
                event.processed_at = datetime.now(timezone.utc)
                event.finished_at = event.processed_at
                event.claim_token = None
                event.lease_expires_at = None
        db.commit()

    if engine.dialect.name == "mysql":
        # Keep short leases and retry timestamps precise across MySQL round trips.
        with engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE outbox MODIFY COLUMN status VARCHAR(16) NOT NULL")
            connection.exec_driver_sql("ALTER TABLE outbox MODIFY COLUMN available_at DATETIME(6) NOT NULL")
            connection.exec_driver_sql("ALTER TABLE outbox MODIFY COLUMN lease_expires_at DATETIME(6) NULL")
            connection.exec_driver_sql("ALTER TABLE outbox MODIFY COLUMN finished_at DATETIME(6) NULL")
    for index in Outbox.__table__.indexes:
        index.create(engine, checkfirst=True)


def upgrade_scan_ids(engine) -> None:
    """Rebuild legacy SQLite scans tables with AUTOINCREMENT while preserving rows/indexes."""
    if engine.dialect.name != "sqlite" or not inspect(engine).has_table("scans"):
        return
    with engine.begin() as connection:
        table_sql = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'"
        ).scalar_one()
        if "AUTOINCREMENT" in table_sql.upper():
            return
        indexes = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name='scans' AND sql IS NOT NULL"
        ).scalars().all()
        connection.exec_driver_sql("DROP TABLE IF EXISTS scans_upgrade")
        connection.exec_driver_sql(
            "CREATE TABLE scans_upgrade ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, filename VARCHAR(255) NOT NULL, "
            "created_at DATETIME NOT NULL, status VARCHAR(32) NOT NULL, error TEXT, findings JSON NOT NULL, "
            "FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)"
        )
        connection.exec_driver_sql(
            "INSERT INTO scans_upgrade (id, user_id, filename, created_at, status, error, findings) "
            "SELECT id, user_id, filename, created_at, status, error, findings FROM scans"
        )
        connection.exec_driver_sql("DROP TABLE scans")
        connection.exec_driver_sql("ALTER TABLE scans_upgrade RENAME TO scans")
        for statement in indexes:
            connection.exec_driver_sql(statement)
