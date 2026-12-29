"""
admin/changes.py
================
Every change that an admin makes goes through run(), in one transaction with its log entry.
No entry, no change.

The order is: lock the admin and the session, check everything, use up the fresh code, make
the change, write the entry.  So a code is never lost to a mistake in another field.

Locks are taken in the order admins, admin_sessions, users, and then as in
backend/accounts/store.py.  admin_authenticators and admin_recovery_codes may come later,
because nobody touches them without the lock on their admin.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Callable, NamedTuple, Optional

from flask import g
from sqlalchemy import func, insert, select
from sqlalchemy.orm import Session

from admin import codes, sessions, tries
from admin.models import Admin, AdminLog, log_is_protected
from backend.accounts import passwords
from backend.accounts.errors import Unavailable
from backend.community_db.db_connector import get_db
from backend.utils.logger import get_logger

log = get_logger(__name__)

# What the log calls each action -> the words for people
ACTIONS = {
    "sign-in": "Signed in",
    "sign-in-recovery": "Signed in with a recovery code",
    "sign-in-failed": "Sign-in failed",
    "wrong-code": "Entered a wrong code",
    "sign-out": "Signed out",
    "search": "Opened an account",
    "search-none": "Searched for an account that doesn't exist",
    "pause": "Paused an account",
    "unpause": "Ended a pause",
    "sign-out-all": "Signed a person out everywhere",
    "token-off": "Turned off a token",
    "account-limit": "Changed the limit of an account",
    "account-day-limit": "Changed the daily limit of an account",
    "account-delete": "Deleted an account",
    "key-create": "Made a key",
    "key-limit": "Changed the limit of a key",
    "key-day-limit": "Changed the daily limit of a key",
    "key-off": "Turned off a key",
    "feedback-reviewed": "Marked a report as reviewed",
    "report-remove": "Removed a report",
    "correction-make": "Made a correction",
    "correction-end": "Ended a correction",
    "invite-create": "Made an invitation",
    "invite-cancel": "Cancelled an invitation",
    "admin-create": "Made an admin",
    "admin-password": "Gave an admin a new password",
    "admin-phone": "Gave an admin a new authenticator",
    "admin-off": "Turned off an admin",
}

# Anybody can type names that do not exist, and the log can never be emptied
UNKNOWN_NAMES_PER_DAY = 500

# Whoever causes this entry knows a password.  The overview counts them.
RIGHT_PASSWORD = "right password, wrong code"

WRONG_CODE = "That code isn't right, or it was used already. Wait for the next one."


class Refused(Exception):
    """The change is not possible.  ``errors`` goes to the page."""

    def __init__(self, **errors: str) -> None:
        super().__init__("Refused")
        self.errors = errors


class SessionOver(Exception):
    """The session ended before or during the request."""


class Entry(NamedTuple):
    action: str
    target_type: Optional[str] = None
    target_id: Optional[int] = None
    detail: Optional[str] = None
    reason: Optional[str] = None


def write(session: Session, admin_id: Optional[int], entry: Entry) -> None:
    """Add an entry to the log.  Raises if it was not saved."""
    if entry.action not in ACTIONS:
        raise ValueError("Unknown action.")
    session.execute(insert(AdminLog).values(admin_id=admin_id, **entry._asdict())
                    .returning(AdminLog.id)).scalar_one()


def need_log(session: Session) -> None:
    if not log_is_protected(session):
        raise Unavailable("The action log is not protected. Run scripts/migrate_database.py.")


# Checks everything while the session is locked and changes nothing.  Returns what makes the change.
Prepare = Callable[[Session, sessions.SignedIn], Callable[[], Entry]]


def run(prepare: Prepare, code: Optional[str] = None, code_key: str = "form") -> dict[str, str]:
    """
    Make a change with its entry.

    Args:
        prepare:  See above.  It raises Refused if the change is not possible.
        code:     What was typed as a fresh code.  None if this change needs none.
        code_key: Where the page shows that the code is wrong.

    Returns:
        The mistakes, {} if the change was made.

    Raises:
        SessionOver: If the session has ended, or ends now because of too many wrong codes.
    """
    errors, is_over = {}, False
    with get_db() as session:
        me = sessions.lock(session, g.admin)
        if me is None:
            is_over = True
        else:
            need_log(session)
            try:
                change = prepare(session, me)
            except Refused as refused:
                session.rollback()
                return refused.errors
            if code is not None:
                if wait := tries.wait_for_code(me.id):
                    session.rollback()
                    g.retry_after = wait
                    return {"form": f"Too many wrong codes. Please wait {wait_text(wait)}, then try again."}
                if codes.use(session, me.id, code, allow_recovery=False) is None:
                    # Counted before the lock is gone, so that many tries at once count as many
                    is_over = tries.wrong_code(me.id)
                    session.rollback()
                    write(session, me.id, Entry("wrong-code"))
                    if is_over:
                        sessions.end(session, me.session_id)
                    errors = {code_key: WRONG_CODE}
            if not errors:
                try:
                    entry = change()
                except Refused as refused:      # somebody else was faster
                    session.rollback()
                    return refused.errors
                write(session, me.id, entry)
    if is_over:
        raise SessionOver
    return errors


def wait_text(seconds: int) -> str:
    if seconds < 90:
        return f"{seconds} second{'' if seconds == 1 else 's'}"
    return f"{-(-seconds // 60)} minutes"


# --- Signing in -----------------------------------------------------------------------

def _note_failure(session: Session, admin_id: Optional[int], detail: Optional[str]) -> None:
    """The same statements for every name.  Past the cap the entry for an unknown one is taken back."""
    already = session.scalar(select(func.count(AdminLog.id)).where(
        AdminLog.at > func.now() - timedelta(days=1),
        AdminLog.action == "sign-in-failed", AdminLog.admin_id.is_(None)))
    entry = session.begin_nested()
    write(session, admin_id, Entry("sign-in-failed", detail=detail))
    if admin_id is None and already >= UNKNOWN_NAMES_PER_DAY:
        entry.rollback()
    else:
        entry.commit()


def sign_in(name: str, password: str, code: str, old_session_id: Optional[str]) -> Optional[str]:
    """
    The id of a new session, or None.  Every failure takes the same steps, and only the log
    says what was wrong.  A code is used up only together with the right password.
    """
    with get_db() as session:
        need_log(session)
        admin = session.execute(select(Admin.id, Admin.password_hash, Admin.is_active)
                                .where(func.lower(Admin.name) == name)).first()
    is_right = passwords.is_right(password, admin.password_hash if admin else None)
    with get_db() as session:
        need_log(session)
        locked = session.scalar(select(Admin.id).where(
            Admin.id == (admin.id if is_right else 0), Admin.is_active.is_(True),
            Admin.password_hash == (admin.password_hash if admin else "")).with_for_update())
        used = codes.use(session, locked or 0, code, allow_recovery=True)
        if used is None:
            _note_failure(session, admin.id if admin else None,
                          RIGHT_PASSWORD if locked else None)
            return None
        sessions.end(session, old_session_id)
        session_id = sessions.create(session, locked)
        write(session, locked, Entry("sign-in-recovery", detail=f"recovery codes left: {used.left}")
              if used.is_recovery else Entry("sign-in"))
    log.info("Admin #%d signed in.", locked)
    return session_id


def sign_out(session_id: str, admin_id: int) -> None:
    with get_db() as session:
        sessions.end(session, session_id)
        write(session, admin_id, Entry("sign-out"))
