"""
backend/accounts/store.py
=========================
Everything the accounts read from and write to the database, except sessions.

Functions that change an account lock its row first, so two requests about one account
wait for each other.  A password is checked before the lock, because that takes long;
``lock_user`` then makes sure that it is still the password of the account.

Transactions touch the tables in the order users, reported links (feedback.py), user_sessions,
email_links, known_browsers, invitations, given_up_addresses, so that none waits for another one that
waits for it.  Only the link that is used comes earlier.

Given-up addresses
------------------
The limits of an account are counted under its own number, see User.counted_as().  Somebody
who changes the address or deletes the account could sign up again and start with new limits.
So for GIVEN_UP_LIFE a keyed hash of the address leads to what its account was counted under.
Whoever confirms the address in that time goes on with that count: for good if no account
uses it any more, otherwise only until the entry ends.  Every count ends within a day, so
2 days are enough, and nobody stays tied to the account of somebody else.

The caller commits, see get_db().
"""

from __future__ import annotations

from datetime import timedelta
from typing import NamedTuple, Optional

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.accounts import invitations, sessions
from backend.accounts.errors import Unavailable
from backend.accounts.keyed import digest, keyed_hash, new_secret
from backend.community_db import feedback
from backend.community_db.models import (
    APIConsumer, EmailLink, GivenUpAddress, KnownBrowser, ScanRecord, User, UserSession,
)
from backend.community_db.queries import create_api_consumer

CONFIRM, RESET, CHANGE = "confirm", "reset", "change"
LINK_LIFE = timedelta(hours=1)
BROWSER_LIFE = timedelta(days=90)
UNCONFIRMED_LIFE = timedelta(days=7)
GIVEN_UP_LIFE = timedelta(days=2)       # longer than any limit counts, see limits.py
MAX_TOKENS = 10

# Keeps these lock keys apart from other uses of advisory locks
_LIMIT_KEY_LOCK_SEED = 5_082

_NO_SYNC = {"synchronize_session": False}


class LinkOwner(NamedTuple):
    user_id: int
    email: str
    password_hash: str
    new_email: Optional[str]        # only for a change of the address

    def __repr__(self) -> str:
        return f"<LinkOwner user_id={self.user_id}>"


# --- Accounts ----------------------------------------------------------------

def find_user(session: Session, email: str) -> Optional[User]:
    return session.scalars(select(User).where(User.email == email)).first()


def password_hash_of(session: Session, user_id: int) -> Optional[str]:
    return session.scalar(select(User.password_hash).where(User.id == user_id))


def lock_user(session: Session, user_id: int, password_hash: Optional[str] = None) -> Optional[User]:
    """
    The account, locked until the transaction ends.  None if it is gone, or if its password
    is not the one with this hash any more.
    """
    user = session.scalars(select(User).where(User.id == user_id).with_for_update()
                           .execution_options(populate_existing=True)).first()
    if user is None or (password_hash is not None and user.password_hash != password_hash):
        return None
    return user


def lock_user_of(session: Session, email: str) -> Optional[User]:
    """
    The account of an address, locked.  None if there is none, also if it got another address
    while this waited for the lock: a link must never go to an address that was given up.
    """
    found = find_user(session, email)
    user = lock_user(session, found.id) if found else None
    return user if user is not None and user.email == email else None


def lock_signed_in(session: Session, session_id: str, user_id: int, password_hash: str) -> Optional[User]:
    """The same for somebody who is signed in.  Also None if the session has ended meanwhile."""
    user = lock_user(session, user_id, password_hash)
    return user if user is not None and sessions.is_open(session, session_id, user_id) else None


def save_sign_up(session: Session, email: str, password_hash: str) -> tuple[User, bool]:
    """
    Make the account, or replace the password of one that nobody has confirmed.

    Returns:
        (account, True), or (account, False) if it is confirmed already: then nothing changed.
    """
    for _ in range(5):
        session.execute(insert(User).values(email=email, password_hash=password_hash)
                        .on_conflict_do_nothing(index_elements=[User.email]))
        user = session.scalars(select(User).where(User.email == email).with_for_update()
                               .execution_options(populate_existing=True)).first()
        if user is not None:
            break
        # An account with this address lost it, or got it, while this waited: look again
    else:
        raise Unavailable("The account of an address keeps changing.")
    if user.confirmed_at is not None:
        return user, False
    user.password_hash, user.created_at = password_hash, func.now()
    session.flush()
    return user, True


def set_password(session: Session, user: User, password_hash: str, keep_reset: bool = False) -> None:
    """
    Also ends every session and every link.

    With ``keep_reset`` a link to reset the password still works.  Otherwise somebody who
    knows the password could ask for all the reset emails of an hour and then make them
    useless, and the owner could not do what our notices say: choose "Forgot password".
    """
    user.password_hash = password_hash
    session.flush()
    sessions.end_all(session, user.id)
    for purpose in (CONFIRM, CHANGE) if keep_reset else (CONFIRM, CHANGE, RESET):
        cancel_links(session, user.id, purpose)


def delete_scans(session: Session, user_id: int) -> int:
    """Lock the account first.  What it said about links does not count any more."""
    feedback.take_back_all(session, user_id)
    return session.execute(delete(ScanRecord).where(ScanRecord.user_id == user_id)
                           .execution_options(**_NO_SYNC)).rowcount


def delete_user(session: Session, user: User) -> None:
    """
    Lock the account first.  Its scans, tokens, sessions, links and known browsers go with it
    (ON DELETE CASCADE), and what it said about links does not count any more.
    """
    email, limit_key = user.email, _limit_key_of(session, user)
    feedback.take_back_all(session, user.id)
    session.execute(delete(User).where(User.id == user.id).execution_options(**_NO_SYNC))
    _give_up(session, email, limit_key)


def confirm_user(session: Session, user: User) -> None:
    """The owner of the address has shown that it is theirs."""
    user.confirmed_at = func.now()
    session.flush()
    _take_over_limits(session, user)


def confirm_with_invitation(session: Session, user: User) -> bool:
    """
    The same, and an invitation that is reserved for the address is used up.

    Returns:
        False if one is needed and there is none.  Then the caller has to roll everything back.
    """
    if not invitations.are_needed():
        invitations.use_if_there(session, user.email)
    elif not invitations.use(session, user.email):
        return False
    confirm_user(session, user)
    return True


def change_email(session: Session, user: User, code: str, new_email: str) -> bool:
    """
    Give the locked account the new address, and end every session and every link.

    Returns:
        False if the link was used up or if somebody has the address: then nothing changed.
    """
    old_email, limit_key = user.email, _limit_key_of(session, user)
    try:
        with session.begin_nested():
            holder = find_user(session, new_email)
            if holder is not None and holder.confirmed_at is not None:
                return False
            if not use_link(session, code, CHANGE, user.id):
                return False
            # Anybody can sign up with any address.  Without a confirmation that keeps nobody
            # from using it.  If it is confirmed right now, it stays and the next step fails.
            session.execute(delete(User).where(User.email == new_email, User.confirmed_at.is_(None))
                            .execution_options(**_NO_SYNC))
            user.email = new_email
            session.flush()
    except IntegrityError:
        return False            # somebody else got the address at the same moment
    sessions.end_all(session, user.id)
    cancel_links(session, user.id)
    _give_up(session, old_email, limit_key)
    return True


# --- Given-up addresses, see above -------------------------------------------

def _hash_of(email: str) -> str:
    return keyed_hash("given-up-address", email)


def _limit_key_of(session: Session, user: User) -> str:
    return session.scalar(select(User.counted_as()).where(User.id == user.id))


def _give_up(session: Session, email: str, limit_key: str) -> None:
    values = {"limit_key": limit_key, "expires_at": func.now() + GIVEN_UP_LIFE}
    session.execute(insert(GivenUpAddress).values(address_hash=_hash_of(email), **values)
                    .on_conflict_do_update(index_elements=[GivenUpAddress.address_hash], set_=values))


def _take_over_limits(session: Session, user: User) -> None:
    """Go on with the count of an account that had this address less than GIVEN_UP_LIFE ago."""
    entry = session.scalars(select(GivenUpAddress).where(
        GivenUpAddress.address_hash == _hash_of(user.email), GivenUpAddress.expires_at > func.now())).first()
    if entry is None:
        return
    # Two addresses can lead to one count: the second account must see that the first has it
    session.execute(select(func.pg_advisory_xact_lock(
        func.hashtextextended(entry.limit_key, _LIMIT_KEY_LOCK_SEED))))
    is_used = session.scalar(select(User.id).where(
        User.id != user.id, User.counted_as() == entry.limit_key).limit(1)) is not None
    user.limit_key = entry.limit_key
    user.limit_key_until = entry.expires_at if is_used else None
    if not is_used:
        session.delete(entry)
    session.flush()


# --- Email links -------------------------------------------------------------

def cancel_links(session: Session, user_id: int, purpose: Optional[str] = None) -> None:
    query = delete(EmailLink).where(EmailLink.user_id == user_id)
    if purpose:
        query = query.where(EmailLink.purpose == purpose)
    session.execute(query.execution_options(**_NO_SYNC))


def has_open_change(session: Session, user_id: int, new_email: str) -> bool:
    """True if a link that works leads to this new address."""
    return session.scalar(select(EmailLink.id).where(
        EmailLink.user_id == user_id, EmailLink.purpose == CHANGE, EmailLink.new_email == new_email,
        EmailLink.used_at.is_(None), EmailLink.expires_at > func.now()).limit(1)) is not None


def new_link(session: Session, user_id: int, purpose: str, new_email: Optional[str] = None) -> str:
    """Returns the code for the email.  Older links for the same purpose stop working."""
    cancel_links(session, user_id, purpose)
    code = new_secret()
    session.add(EmailLink(code_hash=digest(code), user_id=user_id, purpose=purpose, new_email=new_email,
                          expires_at=func.now() + LINK_LIFE))
    session.flush()
    return code


def _usable(code: str, purpose: str):
    return and_(EmailLink.code_hash == digest(code), EmailLink.purpose == purpose,
                EmailLink.used_at.is_(None), EmailLink.expires_at > func.now())


def find_link(session: Session, code: str, purpose: str) -> Optional[LinkOwner]:
    """Whose link this is, without using it up."""
    row = session.execute(select(User.id, User.email, User.password_hash, EmailLink.new_email)
                          .join(EmailLink, EmailLink.user_id == User.id)
                          .where(_usable(code, purpose))).first()
    return LinkOwner(*row) if row else None


def use_link(session: Session, code: str, purpose: str, user_id: int) -> bool:
    """One UPDATE, so of several requests only one gets True."""
    return session.execute(update(EmailLink).where(_usable(code, purpose), EmailLink.user_id == user_id)
                           .values(used_at=func.now()).execution_options(**_NO_SYNC)).rowcount == 1


# --- Known browsers ----------------------------------------------------------

def is_known_browser(session: Session, user_id: Optional[int], browser_id: Optional[str]) -> bool:
    return session.scalar(select(KnownBrowser.id).where(
        KnownBrowser.user_id == (user_id or 0), KnownBrowser.id_hash == digest(browser_id or ""),
        KnownBrowser.expires_at > func.now())) is not None


def remember_browser(session: Session, user_id: int, browser_id: Optional[str]) -> str:
    """
    Returns the id for the cookie.  An id that the browser brought is only kept if it came
    from here.
    """
    if not browser_id or session.scalar(select(KnownBrowser.id).where(
            KnownBrowser.id_hash == digest(browser_id)).limit(1)) is None:
        browser_id = new_secret()
    expires = func.now() + BROWSER_LIFE
    session.execute(insert(KnownBrowser).values(
        user_id=user_id, id_hash=digest(browser_id), expires_at=expires
    ).on_conflict_do_update(constraint="uq_known_browsers_user_id_hash", set_={"expires_at": expires}))
    return browser_id


def forget_browsers(session: Session, user_id: int) -> None:
    session.execute(delete(KnownBrowser).where(KnownBrowser.user_id == user_id)
                    .execution_options(**_NO_SYNC))


# --- API tokens --------------------------------------------------------------

def _active_tokens(user_id: int):
    return and_(APIConsumer.user_id == user_id, APIConsumer.is_active.is_(True))


def list_tokens(session: Session, user_id: int) -> list[dict]:
    rows = session.scalars(select(APIConsumer).where(_active_tokens(user_id)).order_by(APIConsumer.id))
    return [{"id": row.id, "name": row.org_name, "created_at": row.created_at,
             "last_used_at": row.last_seen_at} for row in rows]


def add_token(session: Session, user_id: int, name: str) -> Optional[tuple[APIConsumer, str]]:
    """(row, token), or None if the account has as many as it may.  Lock the account first."""
    if session.scalar(select(func.count(APIConsumer.id)).where(_active_tokens(user_id))) >= MAX_TOKENS:
        return None
    return create_api_consumer(session, org_name=name, user_id=user_id)


def turn_off_token(session: Session, user_id: int, token_id: int) -> bool:
    return session.execute(update(APIConsumer).where(APIConsumer.id == token_id, _active_tokens(user_id))
                           .values(is_active=False).execution_options(**_NO_SYNC)).rowcount == 1


def turn_off_all_tokens(session: Session, user_id: int) -> int:
    return session.execute(update(APIConsumer).where(_active_tokens(user_id))
                           .values(is_active=False).execution_options(**_NO_SYNC)).rowcount


# --- Cleaning up -------------------------------------------------------------

def purge(session: Session) -> None:
    """Remove what has expired, and accounts that nobody confirmed for a week."""
    now = func.now()
    for query in (
        update(User).where(User.limit_key_until <= now).values(limit_key=None, limit_key_until=None),
        delete(User).where(User.confirmed_at.is_(None), User.created_at < now - UNCONFIRMED_LIFE),
        delete(UserSession).where(or_(UserSession.expires_at <= now,
                                      UserSession.last_used_at <= now - sessions.IDLE)),
        delete(EmailLink).where(EmailLink.expires_at <= now),
        delete(KnownBrowser).where(KnownBrowser.expires_at <= now),
        invitations.forget_addresses(),
        delete(GivenUpAddress).where(GivenUpAddress.expires_at <= now),
    ):
        session.execute(query.execution_options(**_NO_SYNC))
