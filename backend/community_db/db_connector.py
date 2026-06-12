"""
backend/community_db/db_connector.py
======================================
SQLAlchemy engine, session factory, and lifecycle management for
PhishGuard Pro's community PostgreSQL database.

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

Retry logic
-----------
The engine is created with pool_pre_ping=True so SQLAlchemy tests each
connection before handing it to a session.  On top of that, connect_with_retry()
wraps the initial engine creation with up to MAX_RETRIES attempts, backing
off exponentially.  This handles the common "database not yet ready" race
condition during Docker / CI start-up.

Usage in Flask routes
---------------------
    from backend.community_db.db_connector import get_db

    @app.route("/api/v1/scan/url", methods=["POST"])
    def scan_url():
        with get_db() as session:
            record = save_scan_record(session, ...)
        return jsonify(record)
"""

import time
from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, text, event
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from sqlalchemy.pool import QueuePool

from config.settings import settings
from backend.utils.logger import get_logger

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Retry configuration for initial engine / connection creation
# ---------------------------------------------------------------------------
MAX_RETRIES: int = 5
RETRY_BACKOFF_BASE: float = 1.5   # seconds; doubles each attempt: 1.5, 3, 6, 12, 24

# ---------------------------------------------------------------------------
# Declarative base
# All ORM model classes in models.py inherit from Base so that
# init_db() → Base.metadata.create_all() discovers them automatically.
# ---------------------------------------------------------------------------
Base = declarative_base()


# ---------------------------------------------------------------------------
# Engine factory with retry
# ---------------------------------------------------------------------------

def _create_engine_with_retry() -> object:
    """
    Attempt to create a SQLAlchemy Engine, retrying on OperationalError.

    Retries are useful when the application starts before PostgreSQL is
    fully ready (Docker Compose, CI pipelines, fresh VM boot).

    Returns:
        A connected SQLAlchemy Engine instance.

    Raises:
        OperationalError: If all retry attempts are exhausted.
    """
    last_exc: Exception | None = None

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            engine = create_engine(
                settings.DATABASE_URL,
                # ── Connection pool ──────────────────────────────────────────
                poolclass=QueuePool,
                pool_size=5,          # persistent connections kept open
                max_overflow=10,      # burst capacity beyond pool_size
                pool_timeout=30,      # seconds to wait for a free connection
                pool_recycle=1800,    # recycle connections every 30 min
                pool_pre_ping=True,   # test each connection before use
                # ── Behaviour ────────────────────────────────────────────────
                echo=settings.FLASK_DEBUG,  # log SQL only in dev mode
                future=True,                # SQLAlchemy 2.x API
            )

            # Verify the connection is actually reachable
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))

            log.info(
                "Database engine created successfully on attempt %d/%d — %s",
                attempt, MAX_RETRIES, settings.DB_HOST,
            )
            return engine

        except OperationalError as exc:
            last_exc = exc
            wait = RETRY_BACKOFF_BASE ** attempt
            log.warning(
                "DB connection attempt %d/%d failed: %s. Retrying in %.1fs…",
                attempt, MAX_RETRIES, exc.orig, wait,
            )
            time.sleep(wait)

    log.error(
        "All %d DB connection attempts exhausted. Last error: %s",
        MAX_RETRIES, last_exc,
    )
    raise last_exc  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Engine — created once at module import time
# ---------------------------------------------------------------------------
try:
    engine = _create_engine_with_retry()
except OperationalError as exc:
    # Non-fatal at import time: let the app start in a degraded state.
    # Routes that use get_db() will fail individually rather than crashing
    # the entire application on start-up (useful for running tests without
    # a live database).
    log.error(
        "FATAL: Could not connect to database: %s\n"
        "PhishGuard will start but all DB operations will fail.\n"
        "Check DB_HOST / DB_PASSWORD in your .env file.",
        exc,
    )
    engine = None  # type: ignore[assignment]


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
if engine is not None:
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
        RuntimeError: If the engine is None (DB unreachable at startup).
        SQLAlchemyError: Propagated after rollback for the caller to handle.

    Example:
        from backend.community_db.db_connector import get_db
        from backend.community_db.queries import save_scan_record

        with get_db() as session:
            record_id = save_scan_record(session, payload)
    """
    if engine is None:
        raise RuntimeError(
            "Database engine is not available. "
            "Check your .env configuration and PostgreSQL status."
        )

    session: Session = SessionLocal()
    try:
        yield session
        session.commit()
        log.debug("Session committed successfully.")
    except SQLAlchemyError as exc:
        session.rollback()
        log.error(
            "SQLAlchemyError — transaction rolled back: %s",
            exc, exc_info=True,
        )
        raise
    except Exception as exc:
        session.rollback()
        log.error(
            "Unexpected error — transaction rolled back: %s",
            exc, exc_info=True,
        )
        raise
    finally:
        session.close()
        log.debug("Session closed.")


# ---------------------------------------------------------------------------
# init_db() — create tables on first run
# ---------------------------------------------------------------------------

def init_db() -> None:
    """
    Create all ORM-mapped tables in the connected PostgreSQL database.

    Safe to call multiple times — SQLAlchemy issues ``CREATE TABLE IF NOT EXISTS``
    so existing data is never dropped.

    Imports community_db.models as a side effect so that all Table definitions
    are registered on Base.metadata before create_all() runs.
    Any future model modules must also be imported here.

    Raises:
        RuntimeError: If the engine is not available.
        SQLAlchemyError: If table creation fails.
    """
    if engine is None:
        raise RuntimeError("Cannot init_db — database engine is not available.")

    # Side-effect import: registers all ORM classes on Base.metadata
    import backend.community_db.models  # noqa: F401

    log.info("Initialising database schema on: %s:%s/%s",
             settings.DB_HOST, settings.DB_PORT, settings.DB_NAME)

    try:
        Base.metadata.create_all(bind=engine)
        log.info("Database tables created (or already exist).")
    except SQLAlchemyError as exc:
        log.error("init_db() failed: %s", exc, exc_info=True)
        raise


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
    if engine is None:
        return False
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError as exc:
        log.error("ping_db() failed: %s", exc)
        return False
