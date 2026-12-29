"""
backend/accounts/sessions.py
============================
Signed-in browsers.  The cookie holds a random id, the database only its hash.
All times are those of the database.
"""

from __future__ import annotations

from datetime import timedelta
from typing import NamedTuple, Optional

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from backend.accounts import cookies
from backend.accounts.keyed import digest, keyed_hash, new_secret
from backend.community_db.models import User, UserSession

IDLE = timedelta(days=7)
TOTAL = timedelta(days=30)
TOUCH_AFTER = timedelta(minutes=10)     # "last used" is not written on every request


class SignedIn(NamedTuple):
    """Who sent this request."""

    user_id: int
    email: str
    limit_key: str          # see User.counted_as()
    session_id: str         # the secret from the cookie: never log or show it
    is_paused: bool = False                     # an admin paused the account
    checks_per_minute: Optional[int] = None     # set by an admin, None = the standard
    checks_per_day: Optional[int] = None

    def __repr__(self) -> str:
        return f"<SignedIn user_id={self.user_id}>"

    @property
    def tag(self) -> str:
        """Lets a page notice that somebody else is signed in now.  Gives no access."""
        return keyed_hash("session-tag", self.session_id)[:32]

    @property
    def account_tag(self) -> str:
        """The same for the account, whatever the session.  It does not tell its number."""
        return keyed_hash("account-tag", str(self.user_id))[:32]


def create(session: Session, user_id: int) -> str:
    """Returns the new session id for the cookie."""
    session_id = new_secret()
    session.add(UserSession(id_hash=digest(session_id), user_id=user_id,
                            expires_at=func.now() + TOTAL))
    session.flush()
    return session_id


def find(session: Session, session_id: Optional[str]) -> Optional[SignedIn]:
    """The account of a session that is still valid."""
    if not session_id:
        return None
    row = session.execute(
        select(UserSession.id, User.id, User.email, User.counted_as(),
               UserSession.last_used_at < func.now() - TOUCH_AFTER,
               User.paused_at.is_not(None), User.checks_per_minute, User.checks_per_day)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.id_hash == digest(session_id), UserSession.expires_at > func.now(),
               UserSession.last_used_at > func.now() - IDLE, User.confirmed_at.is_not(None))
    ).first()
    if row is None:
        return None
    if row[4]:
        session.execute(update(UserSession).where(UserSession.id == row[0])
                        .values(last_used_at=func.now())
                        .execution_options(synchronize_session=False))
    return SignedIn(row[1], row[2], row[3], session_id, *row[5:])


def is_open(session: Session, session_id: str, user_id: int) -> bool:
    """True if this session of this account has not been ended meanwhile."""
    return session.scalar(select(UserSession.id).where(
        UserSession.id_hash == digest(session_id), UserSession.user_id == user_id)) is not None


def end(session: Session, session_id: Optional[str]) -> bool:
    """End one session.  True if there was one."""
    if not session_id:
        return False
    result = session.execute(delete(UserSession).where(UserSession.id_hash == digest(session_id))
                             .execution_options(synchronize_session=False))
    return result.rowcount == 1


def end_all(session: Session, user_id: int) -> None:
    session.execute(delete(UserSession).where(UserSession.user_id == user_id)
                    .execution_options(synchronize_session=False))


def set_cookie(response, session_id: str) -> None:
    cookies.write(response, cookies.SESSION, session_id, int(TOTAL.total_seconds()))
