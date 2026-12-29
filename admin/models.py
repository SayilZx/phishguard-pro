"""
admin/models.py
===============
Tables of the admin site, and the protection of its action log.

They have a base of their own, so init_db() of the public app never makes them.  Only
scripts/migrate_database.py does.

The action log can only grow.  Triggers refuse to change, delete or empty it, also in a
session that calls itself a replica.  The site checks before every use that they are there
and unchanged.  Whoever owns the table or is a superuser can still switch them off or drop the
table: this keeps the log from mistakes and from a break-in through the site, not from them.

The log has no foreign keys.  Its entries must stay when what they are about is gone.
"""

from __future__ import annotations

from sqlalchemy import (
    BigInteger, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint, func, text,
)
from sqlalchemy.engine import Connection
from sqlalchemy.orm import declarative_base

AdminBase = declarative_base()

TOTP = "totp"


def _now_column() -> Column:
    return Column(DateTime(timezone=True), nullable=False, server_default=func.now())


def _admin_column(table: str) -> Column:
    return Column(Integer, ForeignKey("admins.id", ondelete="CASCADE", name=f"fk_{table}_admin_id"),
                  nullable=False)


class Admin(AdminBase):
    __tablename__ = "admins"

    id            = Column(Integer, primary_key=True, autoincrement=True)
    name          = Column(String(64), nullable=False)
    password_hash = Column(String(255), nullable=False)
    is_active     = Column(Boolean, nullable=False, server_default=text("true"))
    created_at    = _now_column()

    # "Ada" and "ada" are one name
    __table_args__ = (Index("uq_admins_name", func.lower(name), unique=True),)

    def __repr__(self) -> str:
        return f"<Admin id={self.id}>"


class AdminAuthenticator(AdminBase):
    """
    What an admin signs in with besides the password.  ``kind`` leaves room for passkeys.

    ``last_step`` is the time step of the newest code that was used: no code works twice.
    """

    __tablename__ = "admin_authenticators"
    __table_args__ = (UniqueConstraint("admin_id", "kind", name="uq_admin_authenticators_admin_kind"),)

    id               = Column(Integer, primary_key=True, autoincrement=True)
    admin_id         = _admin_column("admin_authenticators")
    kind             = Column(String(16), nullable=False, server_default=TOTP)
    secret_encrypted = Column(String(255), nullable=False)
    last_step        = Column(BigInteger, nullable=False, server_default=text("0"))
    created_at       = _now_column()


class AdminRecoveryCode(AdminBase):
    __tablename__ = "admin_recovery_codes"
    __table_args__ = (UniqueConstraint("admin_id", "code_hash", name="uq_admin_recovery_codes_code"),)

    id        = Column(Integer, primary_key=True, autoincrement=True)
    admin_id  = _admin_column("admin_recovery_codes")
    code_hash = Column(String(64), nullable=False)
    used_at   = Column(DateTime(timezone=True), nullable=True)


class AdminSession(AdminBase):
    """A signed-in browser, and the account that was found with a search and is open in it."""

    __tablename__ = "admin_sessions"
    __table_args__ = (UniqueConstraint("id_hash", name="uq_admin_sessions_id_hash"),
                      Index("ix_admin_sessions_admin_id", "admin_id"))

    id           = Column(Integer, primary_key=True, autoincrement=True)
    id_hash      = Column(String(64), nullable=False)
    admin_id     = _admin_column("admin_sessions")
    created_at   = _now_column()
    last_used_at = _now_column()
    expires_at   = Column(DateTime(timezone=True), nullable=False)
    open_user_id = Column(Integer, nullable=True)
    open_until   = Column(DateTime(timezone=True), nullable=True)


class AdminLog(AdminBase):
    """Who did what, to what and why.  Never an email address, a link, a code or a key."""

    __tablename__ = "admin_log"
    __table_args__ = (Index("ix_admin_log_at", "at"),)

    id          = Column(Integer, primary_key=True, autoincrement=True)
    at          = _now_column()
    admin_id    = Column(Integer, nullable=True)
    action      = Column(String(32), nullable=False)
    target_type = Column(String(16), nullable=True, comment='"account" | "key" | "report" | "genuine" | "correction" | "invitation" | "admin"')
    target_id   = Column(Integer, nullable=True)
    detail      = Column(String(100), nullable=True)
    reason      = Column(String(200), nullable=True)


# --- The triggers ---------------------------------------------------------------

LOG_FUNCTION = "admin_log_only_grows"
_FUNCTION_SOURCE = "BEGIN RAISE EXCEPTION 'The action log can only grow.'; END"
# name -> (what CREATE TRIGGER says, the same as pg_trigger.tgtype)
_TRIGGERS = {
    "admin_log_no_change": ("BEFORE UPDATE OR DELETE ON admin_log FOR EACH ROW", 1 | 2 | 8 | 16),
    "admin_log_no_truncate": ("BEFORE TRUNCATE ON admin_log FOR EACH STATEMENT", 2 | 32),
}


def create_admin_tables(connection: Connection) -> None:
    """Safe to repeat.  Also puts the triggers back if somebody changed them."""
    AdminBase.metadata.create_all(bind=connection)
    connection.execute(text(f"CREATE OR REPLACE FUNCTION {LOG_FUNCTION}() RETURNS trigger LANGUAGE plpgsql "
                            f"AS $body${_FUNCTION_SOURCE}$body$"))
    for name, (when, _) in _TRIGGERS.items():
        connection.execute(text(f"DROP TRIGGER IF EXISTS {name} ON admin_log"))
        connection.execute(text(f"CREATE TRIGGER {name} {when} EXECUTE FUNCTION {LOG_FUNCTION}()"))
        connection.execute(text(f"ALTER TABLE admin_log ENABLE ALWAYS TRIGGER {name}"))


def drop_admin_tables(connection: Connection) -> None:
    for table in reversed(AdminBase.metadata.sorted_tables):
        connection.execute(text(f"DROP TABLE IF EXISTS {table.name}"))
    connection.execute(text(f"DROP FUNCTION IF EXISTS {LOG_FUNCTION}()"))


# Any other trigger, rule or policy could swallow an entry or keep it from being seen, so there
# must be none.
_PROTECTION = text("""
    SELECT c.relkind = 'r' AND NOT c.relrowsecurity
               AND NOT EXISTS (SELECT 1 FROM pg_rewrite r WHERE r.ev_class = c.oid) AS is_plain,
           t.tgname AS name, t.tgenabled = 'A' AND t.tgqual IS NULL AND t.tgattr::text = '' AS is_on,
           t.tgtype::int AS type, p.prosrc AS source, l.lanname AS language, p.proconfig IS NULL AS is_unset
    FROM pg_class c
    LEFT JOIN pg_trigger t ON t.tgrelid = c.oid AND NOT t.tgisinternal
    LEFT JOIN pg_proc p ON p.oid = t.tgfoid
    LEFT JOIN pg_language l ON l.oid = p.prolang
    WHERE c.oid = to_regclass('admin_log')
""")


def log_is_protected(connection) -> bool:
    """True if nothing can change the log.  Works with a connection and with a session."""
    rows = connection.execute(_PROTECTION).mappings().all()
    found = {row["name"]: row["type"] for row in rows
             if row["is_plain"] and row["is_on"] and row["is_unset"]
             and row["source"] == _FUNCTION_SOURCE and row["language"] == "plpgsql"}
    return len(rows) == len(_TRIGGERS) and found == {name: kind for name, (_, kind) in _TRIGGERS.items()}
