"""
backend/accounts/invitations.py
===============================
Signing up by invitation only, for as long as settings.SIGN_UP is "invite".

An admin makes an invitation, and its link is shown once.  Whoever signs up with it reserves it
for the address they typed.  It is used up when that address is confirmed, in the same
transaction, so one invitation makes at most one account.

Whether an address has an account changes nothing here: reserving looks only at the invitation.
An invitation that was reserved for an address with an account is free again after a day.

Every step is one UPDATE that names all its conditions.  Of two requests at the same moment the
second one waits, looks again and finds nothing left.

The caller commits, see get_db().
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.accounts.keyed import digest, keyed_hash, new_secret
from backend.community_db.models import Invitation
from backend.utils.logger import describe_exception, get_logger
from config.settings import settings

log = get_logger(__name__)

LIFE = timedelta(days=7)
RESERVED_FOR = timedelta(hours=24)      # signing up again does not make it longer

_NO_SYNC = {"synchronize_session": False}

_IS_OPEN = and_(Invitation.used_at.is_(None), Invitation.cancelled_at.is_(None))
_IS_RESERVED = and_(Invitation.reserved_hash.is_not(None), Invitation.reserved_until > func.now())

# Also what an admin sees.  Never for whom it is reserved.
STATE = case((Invitation.used_at.is_not(None), "used"), (Invitation.cancelled_at.is_not(None), "cancelled"),
             (_IS_RESERVED, "reserved"), (Invitation.expires_at <= func.now(), "expired"), else_="open")


def are_needed() -> bool:
    return settings.SIGN_UP == "invite"


def link(code: str) -> str:
    # After a "#", so that browsers send the code to nobody and no server log can hold it
    return f"{settings.site_origin}/sign-up#{code}"


def code_in(typed: str) -> str:
    """The code itself, also if somebody pasted the whole link."""
    return typed.strip().rpartition("#")[2].strip()


def _hash_of(email: str) -> str:
    return keyed_hash("invitation", email)


def create(session: Session) -> tuple[int, str]:
    """(number, code).  The code is kept nowhere."""
    code = new_secret()
    row = Invitation(code_hash=digest(code), expires_at=func.now() + LIFE)
    session.add(row)
    session.flush()
    return row.id, code


def cancel(session: Session, invitation_id: int) -> bool:
    """False if it was used or cancelled already.  Whoever reserved it can't confirm with it any more."""
    return session.execute(update(Invitation).where(Invitation.id == invitation_id, _IS_OPEN)
                           .values(cancelled_at=func.now(), reserved_hash=None, reserved_until=None)
                           .execution_options(**_NO_SYNC)).rowcount == 1


def reserve(session: Session, code: str, email: str) -> bool:
    """
    Keep the invitation for this address.

    Again for the same address is fine, and the day goes on from the first time.  Otherwise
    somebody could hold an invitation for as long as it lives.
    """
    owner = _hash_of(email)
    return session.execute(
        update(Invitation).where(
            Invitation.code_hash == digest(code), _IS_OPEN, Invitation.expires_at > func.now(),
            or_(Invitation.reserved_hash.is_(None), Invitation.reserved_until <= func.now(),
                Invitation.reserved_hash == owner))
        .values(reserved_hash=owner,
                reserved_until=case((_IS_RESERVED, Invitation.reserved_until), else_=func.now() + RESERVED_FOR))
        .execution_options(**_NO_SYNC)).rowcount == 1


def use(session: Session, email: str) -> bool:
    """
    Use up one invitation that is reserved for this address, however many there are.

    It may have passed its own end meanwhile: what counts is that it was reserved in time.
    Lock the account first, so that one address can't use two at once.
    """
    fits = and_(_IS_OPEN, _IS_RESERVED, Invitation.reserved_hash == _hash_of(email))
    # FOR UPDATE: if this one is being cancelled right now, the next one is taken
    one = select(Invitation.id).where(fits).order_by(Invitation.id).limit(1).with_for_update().scalar_subquery()
    return session.execute(update(Invitation).where(Invitation.id == one, fits)
                           .values(used_at=func.now(), reserved_hash=None, reserved_until=None)
                           .execution_options(**_NO_SYNC)).rowcount == 1


def use_if_there(session: Session, email: str) -> None:
    """
    The same while everybody can sign up: a reservation is used up, and nothing here can fail.

    Otherwise the invitation would be free for a second account after a change back to "invite".
    """
    try:
        with session.begin_nested():
            use(session, email)
    except SQLAlchemyError as exc:
        log.warning("Could not look for a reserved invitation: %s", describe_exception(exc))


def forget_addresses():
    """For the clean-up: the keyed hash of an address goes when the reservation is over.  The row stays."""
    return update(Invitation).where(
        Invitation.reserved_hash.is_not(None),
        or_(Invitation.reserved_until <= func.now(), Invitation.used_at.is_not(None),
            Invitation.cancelled_at.is_not(None))
    ).values(reserved_hash=None, reserved_until=None)
