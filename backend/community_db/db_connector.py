"""
backend/community_db/db_connector.py
======================================
SQLAlchemy engine, session factory, and lifecycle management for
Tabbas's community PostgreSQL database.

This module is the single source of truth for the database connection.
All other modules (models.py, queries.py, Flask route handlers) import
from here — never create their own engines.

Architecture
------------
  engine          — SQLAlchemy Engine with QueuePool, created once at import.
  SessionLocal    — sessionmaker factory bound to engine.
  get_db()        — context manager for Flask routes; auto-commits on success,
                    rolls back on exception, always closes.
  init_db()       — creates all ORM-mapped tables on first run.
  ping_db()       — lightweight health check (SELECT 1).

Availability
------------
The engine connects on demand with a short timeout and pool_pre_ping=True, so
the application starts without a database and recovers when it returns.
Callers see SQLAlchemyError while it is down; the API answers 503.

Usage in Flask routes
---------------------
    from backend.community_db.db_connector import get_db

    @app.route("/api/v1/scan/url", methods=["POST"])
    def scan_url():
        with get_db() as session:
            record = save_scan_record(session, ...)
        return jsonify(record)
"""

import select
import time
from contextlib import contextmanager
from typing import Generator

from psycopg2 import OperationalError, extensions
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from sqlalchemy.pool import QueuePool

from config.settings import settings
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Limits that keep requests from hanging when the database is unreachable
# ---------------------------------------------------------------------------
CONNECT_TIMEOUT_SECONDS: int = 3
POOL_TIMEOUT_SECONDS: int = 10
ANSWER_TIMEOUT_SECONDS: int = 12     # longer than the lock_timeout in init_db()

# PostgreSQL advisory lock held while tables are created or migrated
SCHEMA_LOCK_ID: int = 7_446_021

# ---------------------------------------------------------------------------
# Declarative base
# All ORM model classes in models.py inherit from Base so that
# init_db() → Base.metadata.create_all() discovers them automatically.
# ---------------------------------------------------------------------------
Base = declarative_base()


class SchemaOutdatedError(RuntimeError):
    """The database was created by an older version and needs migrating."""


# ---------------------------------------------------------------------------
# Engine
# create_engine() does not connect, so importing this module is fast and works
# while the database is down.  Connections are opened on demand, which lets the
# application recover by itself once the database is reachable again.
# ---------------------------------------------------------------------------
engine = create_engine(
    settings.DATABASE_URL,
    poolclass=QueuePool,
    pool_size=5,          # persistent connections kept open
    max_overflow=10,      # burst capacity beyond pool_size
    pool_timeout=POOL_TIMEOUT_SECONDS,
    pool_recycle=1800,    # recycle connections every 30 min
    pool_pre_ping=True,   # test each connection before use
    connect_args={"connect_timeout": CONNECT_TIMEOUT_SECONDS},
    echo=settings.FLASK_DEBUG,  # log SQL only when debugging
    hide_parameters=True,       # never put submitted values in logs or errors
    future=True,                # SQLAlchemy 2.x API
)


def _wait(conn) -> None:
    """Called by psycopg2 whenever it waits for the server.  An exception closes the connection."""
    is_new = conn.status == extensions.STATUS_SETUP
    limit = CONNECT_TIMEOUT_SECONDS if is_new else ANSWER_TIMEOUT_SECONDS
    until = time.monotonic() + limit
    while (state := conn.poll()) != extensions.POLL_OK:
        waiting = select.poll()
        waiting.register(conn.fileno(), select.POLLIN if state == extensions.POLL_READ else select.POLLOUT)
        if not waiting.poll(max(0.0, until - time.monotonic()) * 1000):
            raise OperationalError(f"The database did not answer within {limit} seconds.")


def limit_waiting() -> None:
    """
    Give up on a database that keeps the connection open and says nothing.

    PostgreSQL's own time limits do not help then, and each request would keep a worker for
    good.  create_app() calls this.  The scripts do not: a migration may take long.
    """
    extensions.set_wait_callback(_wait)


# ---------------------------------------------------------------------------
# Session factory
# ---------------------------------------------------------------------------
SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,    # explicit commit required
    autoflush=True,      # flush pending changes before queries
    expire_on_commit=False,  # objects stay accessible after commit
    class_=Session,
)


# ---------------------------------------------------------------------------
# Connection lifecycle events (debug logging)
# ---------------------------------------------------------------------------
@event.listens_for(engine, "connect")
def _on_connect(dbapi_conn, connection_record) -> None:
    log.debug("Pool: new physical connection opened.")


@event.listens_for(engine, "checkout")
def _on_checkout(dbapi_conn, connection_record, connection_proxy) -> None:
    log.debug("Pool: connection checked out for request.")


@event.listens_for(engine, "checkin")
def _on_checkin(dbapi_conn, connection_record) -> None:
    log.debug("Pool: connection returned to pool.")


# ---------------------------------------------------------------------------
# get_db() — context manager for Flask route handlers
# ---------------------------------------------------------------------------

@contextmanager
def get_db() -> Generator[Session, None, None]:
    """
    Yield a SQLAlchemy Session for use in a Flask route or query function.

    Behaviour:
      - Opens a session from SessionLocal.
      - Yields the session to the caller (``with get_db() as session:``).
      - Commits automatically when the ``with`` block exits cleanly.
      - Rolls back automatically if any exception is raised inside the block.
      - Always closes the session in the ``finally`` clause, returning the
        underlying connection to the pool.

    Raises:
        SQLAlchemyError: Propagated after rollback for the caller to handle.

    Example:
        from backend.community_db.db_connector import get_db
        from backend.community_db.queries import save_scan_record

        with get_db() as session:
            record_id = save_scan_record(session, payload)
    """
    session: Session = SessionLocal()
    try:
        yield session
        session.commit()
        log.debug("Session committed successfully.")
    except Exception as exc:
        session.rollback()
        log.error("Transaction rolled back: %s", describe_exception(exc))
        raise
    finally:
        session.close()
        log.debug("Session closed.")


# ---------------------------------------------------------------------------
# init_db() — create tables on first run
# ---------------------------------------------------------------------------

def _refuse_outdated_tables(conn) -> None:
    """create_all() never alters existing tables, so older ones are detected here."""
    existing = inspect(conn)
    names = set(existing.get_table_names())
    for table in Base.metadata.sorted_tables:
        if table.name not in names:
            continue
        present = {column["name"] for column in existing.get_columns(table.name)}
        if set(table.columns.keys()) - present:
            raise SchemaOutdatedError(
                f"Table {table.name} is out of date. Run scripts/migrate_database.py."
            )


def init_db() -> None:
    """
    Create all ORM-mapped tables in the connected PostgreSQL database.

    Safe to call multiple times — SQLAlchemy issues ``CREATE TABLE IF NOT EXISTS``
    so existing data is never dropped.

    Imports community_db.models as a side effect so that all Table definitions
    are registered on Base.metadata before create_all() runs.
    Any future model modules must also be imported here.

    Raises:
        SchemaOutdatedError: If an older schema still needs the migration.  Nothing is
                             changed then.
        SQLAlchemyError: If table creation fails.
    """
    # Side-effect import: registers all ORM classes on Base.metadata
    import backend.community_db.models  # noqa: F401

    log.info("Initialising database schema on: %s:%s/%s",
             settings.DB_HOST, settings.DB_PORT, settings.DB_NAME)

    try:
        with engine.begin() as conn:
            # Several workers may start at once; only one may create tables
            conn.execute(text("SET LOCAL lock_timeout = '10s'"))
            conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
            # Before anything is created: a database that needs the migration stays as it is
            _refuse_outdated_tables(conn)
            Base.metadata.create_all(bind=conn)
    except SQLAlchemyError as exc:
        log.error("init_db() failed: %s", describe_exception(exc))
        raise

    log.info("Database tables created (or already exist).")


# ---------------------------------------------------------------------------
# ping_db() — lightweight health check
# ---------------------------------------------------------------------------

def ping_db() -> bool:
    """
    Check whether the database is reachable by executing ``SELECT 1``.

    Returns:
        True  if the database responds correctly.
        False if any error occurs (connection refused, timeout, etc.).

    Used by the ``GET /api/v1/health`` endpoint.
    """
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError as exc:
        log.error("ping_db() failed: %s", describe_exception(exc))
        return False
