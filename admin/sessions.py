"""
Signed-in browsers of admins.  The cookie holds a random id, the database only its hash.
All times are those of the database.
"""

from __future__ import annotations

from datetime import timedelta
from typing import NamedTuple, Optional

from sqlalchemy import and_, case, delete, func, or_, select, update
from sqlalchemy.orm import Session

from admin.models import Admin, AdminSession
from backend.accounts.keyed import digest, new_secret

IDLE = timedelta(minutes=30)
TOTAL = timedelta(hours=8)
TOUCH_AFTER = timedelta(minutes=1)      # "last used" is not written on every request
ACCOUNT_OPEN = timedelta(minutes=10)

_NO_SYNC = {"synchronize_session": False}


class SignedIn(NamedTuple):
    id: int
    name: str
    session_id: str                     # the secret from the cookie: never log or show it
    open_user_id: Optional[int]         # the account that is open now

    def __repr__(self) -> str:
        return f"<SignedIn admin_id={self.id}>"


def _is_live():
    return and_(AdminSession.expires_at > func.now(), AdminSession.last_used_at > func.now() - IDLE)


def _query(session_id: str):
    is_open = AdminSession.open_until > func.now()
    return (select(Admin.id, Admin.name, case((is_open, AdminSession.open_user_id)).label("open_user_id"),
                   (AdminSession.last_used_at < func.now() - TOUCH_AFTER).label("is_old"))
            .join(AdminSession, Admin.id == AdminSession.admin_id)
            .where(AdminSession.id_hash == digest(session_id), _is_live(), Admin.is_active.is_(True)))


def find(session: Session, session_id: Optional[str]) -> Optional[SignedIn]:
    """The admin of a session that is still valid."""
    row = session.execute(_query(session_id)).first() if session_id else None
    if row is None:
        return None
    if row.is_old:
        session.execute(update(AdminSession).where(AdminSession.id_hash == digest(session_id))
                        .values(last_used_at=func.now()).execution_options(**_NO_SYNC))
    return SignedIn(row.id, row.name, session_id, row.open_user_id)


def lock(session: Session, me: SignedIn) -> Optional[SignedIn]:
    """
    The same again inside a change, with the admin and the session locked until it ends.
    None if either ended meanwhile.  The admin comes first, as everywhere.
    """
    session.execute(select(Admin.id).where(Admin.id == me.id).with_for_update())
    session.execute(select(AdminSession.id).where(AdminSession.id_hash == digest(me.session_id))
                    .with_for_update())
    row = session.execute(_query(me.session_id).where(Admin.id == me.id)).first()
    return SignedIn(row.id, row.name, me.session_id, row.open_user_id) if row else None


def create(session: Session, admin_id: int) -> str:
    """Returns the new session id for the cookie.  Also removes sessions that are over."""
    session.execute(delete(AdminSession).where(
        AdminSession.admin_id == admin_id,
        or_(AdminSession.expires_at <= func.now(), AdminSession.last_used_at <= func.now() - IDLE)
    ).execution_options(**_NO_SYNC))
    session_id = new_secret()
    session.add(AdminSession(id_hash=digest(session_id), admin_id=admin_id, expires_at=func.now() + TOTAL))
    session.flush()
    return session_id


def end(session: Session, session_id: Optional[str]) -> None:
    if session_id:
        session.execute(delete(AdminSession).where(AdminSession.id_hash == digest(session_id))
                        .execution_options(**_NO_SYNC))


def end_all(session: Session, admin_id: int) -> None:
    session.execute(delete(AdminSession).where(AdminSession.admin_id == admin_id)
                    .execution_options(**_NO_SYNC))


def open_account(session: Session, me: SignedIn, user_id: Optional[int]) -> None:
    """Open an account for ACCOUNT_OPEN, or close the one that is open."""
    session.execute(update(AdminSession).where(AdminSession.id_hash == digest(me.session_id))
                    .values(open_user_id=user_id, open_until=func.now() + ACCOUNT_OPEN if user_id else None)
                    .execution_options(**_NO_SYNC))
