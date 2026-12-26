"""
config/db_config.py
===================
SQLAlchemy engine, session factory, and table-creation helper for PhishGuard Pro.

All connection parameters are sourced from config/settings.py, which in turn
reads them from the .env file.  No credentials appear anywhere in this file.

Typical usage
-------------
# In any backend module that needs the database:
from config.db_config import get_session, Base

with get_session() as session:
    results = session.execute(text("SELECT 1")).fetchall()

# In scripts/seed_database.py — create all ORM-mapped tables:
from config.db_config import create_all_tables
create_all_tables()
"""

import logging
from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from sqlalchemy.pool import QueuePool
from sqlalchemy.exc import SQLAlchemyError

from config.settings import settings

# ---------------------------------------------------------------------------
# Module-level logger (uses the root logger until logger.py configures it)
# ---------------------------------------------------------------------------
log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Declarative base
# All ORM model classes in community_db/models.py inherit from this Base so
# that create_all_tables() can discover them automatically.
# ---------------------------------------------------------------------------
Base = declarative_base()

# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
# Pool settings tuned for a single-process Flask development server.
# For production (gunicorn with multiple workers) consider NullPool or
# reducing pool_size to avoid exceeding PostgreSQL's max_connections.
engine = create_engine(
    settings.DATABASE_URL,
    # ── Connection pool ──────────────────────────────────────────────────────
    poolclass=QueuePool,
    pool_size=5,          # number of persistent connections kept open
    max_overflow=10,      # extra connections allowed beyond pool_size under load
    pool_timeout=30,      # seconds to wait for a free connection before raising
    pool_recycle=1800,    # recycle connections after 30 min to avoid stale ones
    pool_pre_ping=True,   # issue a cheap SELECT 1 before using a connection
                          # (catches dropped connections without an app-level error)
    # ── Query behaviour ──────────────────────────────────────────────────────
    echo=settings.FLASK_DEBUG,   # log all SQL to stdout only when debugging
    hide_parameters=True,         # never put submitted values in logs or errors
    connect_args={"connect_timeout": 3},
    future=True,                  # use the SQLAlchemy 2.x API style
)

# ---------------------------------------------------------------------------
# Optional: emit a log line each time a new physical connection is checked out
# Useful during development to track connection lifecycle.
# ---------------------------------------------------------------------------
@event.listens_for(engine, "connect")
def _on_connect(dbapi_connection, connection_record) -> None:
    log.debug("New DB connection established: %s", connection_record)


@event.listens_for(engine, "checkout")
def _on_checkout(dbapi_connection, connection_record, connection_proxy) -> None:
    log.debug("DB connection checked out from pool")


# ---------------------------------------------------------------------------
# Session factory
# autocommit=False  — changes are only persisted when session.commit() is called
# autoflush=True    — pending ORM changes are flushed before any query (default)
# expire_on_commit  — ORM objects stay usable after commit without a re-fetch
# ---------------------------------------------------------------------------
SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=True,
    expire_on_commit=False,
    class_=Session,
)


# ---------------------------------------------------------------------------
# Session context manager
# Preferred way to obtain a session in route handlers and query functions.
# Guarantees the session is always closed — even if an exception is raised.
#
# Usage:
#   with get_session() as session:
#       session.add(some_record)
#       session.commit()
# ---------------------------------------------------------------------------
@contextmanager
def get_session() -> Generator[Session, None, None]:
    """Yield a SQLAlchemy session and handle commit/rollback/close automatically."""
    session: Session = SessionLocal()
    try:
        yield session
        session.commit()
    except SQLAlchemyError as exc:
        session.rollback()
        log.error("Database error — transaction rolled back: %s", type(exc).__name__)
        raise
    except Exception as exc:
        session.rollback()
        log.error("Unexpected error — transaction rolled back: %s", type(exc).__name__)
        raise
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Table creation helper
# Imports all ORM model modules so their classes are registered on Base.metadata
# before create_all() is called.  Add any new model module imports here.
# ---------------------------------------------------------------------------
def create_all_tables() -> None:
    """
    Create every table defined in community_db/models.py if it does not exist.
    Safe to call multiple times — SQLAlchemy uses CREATE TABLE IF NOT EXISTS.
    Run this once from scripts/seed_database.py on a fresh database.
    """
    # Import models so their Table definitions are attached to Base.metadata
    import backend.community_db.models  # noqa: F401  (side-effect import)

    log.info("Creating database tables on: %s:%s/%s",
             settings.DB_HOST, settings.DB_PORT, settings.DB_NAME)
    Base.metadata.create_all(bind=engine)
    log.info("All tables created (or already exist).")


# ---------------------------------------------------------------------------
# Health-check helper
# Called by the /api/v1/health endpoint to verify the DB is reachable.
# ---------------------------------------------------------------------------
def ping_database() -> bool:
    """Return True if the database responds to a SELECT 1, False otherwise."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError as exc:
        log.error("Database ping failed: %s", type(exc).__name__)
        return False
