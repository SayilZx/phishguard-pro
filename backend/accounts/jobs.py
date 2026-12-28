"""
backend/accounts/jobs.py
========================
What happens after "check your email" was shown.

These run in the background (background.py) and end in different emails, or in none.  The
person who filled in the form cannot see which.
"""

from __future__ import annotations

import time

from limits.errors import StorageError

from backend.accounts import background, limits, mail, store
from backend.community_db.db_connector import get_db
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

PURGE_EVERY_SECONDS = 3600.0
_last_purge = float("-inf")


def _may_send(kind: str, email: str) -> bool:
    try:
        return limits.may_send(kind, email)
    except StorageError:
        log.error("An email was not sent (%s): the limits cannot be counted.", kind)
        return False


def _new_link(session, user, purpose: str):
    """
    An email with a new link, or None if this address got enough of them for now.  Then the
    last link keeps working.
    """
    if not _may_send(purpose, user.email):
        return None
    code = store.new_link(session, user.id, purpose)
    return mail.confirm_address(code) if purpose == store.CONFIRM else mail.reset_password(code)


def _note(email: str):
    return mail.has_account_already() if _may_send("exists", email) else None


def _send(email: str, message) -> None:
    """After the commit, so that a link that arrives always works."""
    if message:
        mail.send(email, message)


def sign_up(email: str, password_hash: str) -> None:
    with get_db() as session:
        user, is_open = store.save_sign_up(session, email, password_hash)
        # Without a new email the new password still counts, together with the last link
        message = _new_link(session, user, store.CONFIRM) if is_open else _note(email)
    _send(email, message)


def resend_confirmation(email: str) -> None:
    message = None
    with get_db() as session:
        user = store.lock_user_of(session, email)
        if user is not None:
            message = _new_link(session, user, store.CONFIRM) if user.confirmed_at is None else _note(email)
    _send(email, message)


def forgot_password(email: str) -> None:
    message = None
    with get_db() as session:
        user = store.lock_user_of(session, email)
        if user is not None:
            message = _new_link(session, user, store.RESET)
    _send(email, message)


def change_email(user_id: int, session_id: str, password_hash: str, email: str, new_email: str) -> None:
    """
    Send the link to the new address, if the account is still as it was when this was asked
    for: with the same session, password and address.

    The newest request counts, so an earlier link stops working in any case.  Only if the
    new address got enough emails for now, a link that leads to the same address stays.
    """
    message = None
    with get_db() as session:
        user = store.lock_signed_in(session, session_id, user_id, password_hash)
        if user is None or user.email != email:
            return
        holder = store.find_user(session, new_email)
        if holder is not None and holder.confirmed_at is not None:
            store.cancel_links(session, user.id, store.CHANGE)
            message = mail.address_is_taken() if _may_send("taken", new_email) else None
        elif _may_send("change", new_email):
            message = mail.change_address(store.new_link(session, user.id, store.CHANGE, new_email))
        elif not store.has_open_change(session, user.id, new_email):
            store.cancel_links(session, user.id, store.CHANGE)
    _send(new_email, message)


def _purge() -> None:
    with get_db() as session:
        store.purge(session)


def purge_sometimes() -> None:
    """Clean up at most once an hour in each process."""
    global _last_purge
    if time.monotonic() - _last_purge < PURGE_EVERY_SECONDS:
        return
    _last_purge = time.monotonic()
    try:
        background.later(_purge)
    except Exception as exc:  # noqa: BLE001 - never a reason to refuse a page
        log.warning("Cleaning up was put off: %s", describe_exception(exc))
