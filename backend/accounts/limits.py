"""
backend/accounts/limits.py
==========================
How often the forms may be used, counted in the shared store of the rate limiter.

Addresses go into the store as keyed hashes only, and every count ends within a day.
If the store cannot be reached, the limiter raises StorageError and the app answers 503.
"""

from __future__ import annotations

import math
import time
from typing import Optional

from limits import parse

from backend.accounts.keyed import digest, keyed_hash
from backend.extensions import client_network, limiter

SIGN_IN_IP = "30 per 15 minutes"
SIGN_IN_ADDRESS = "10 per 15 minutes"
SIGN_IN_KNOWN = "10 per 15 minutes"
REQUEST_IP = "10 per hour"              # sign-up, reset and new confirmation, each on its own
LINK_IP = "30 per 15 minutes"           # confirm, reset and change, each on its own
LINK_PASSWORD = "10 per hour"
SESSION_PASSWORD = "10 per 15 minutes"
PASSWORD_CHANGES = "10 per hour"
EMAIL_CHANGES = "10 per hour"
EMAILS = "3 per hour"                   # not shorter than a link lives: the last one must still work


def address_key(email: str) -> str:
    return keyed_hash("limits", email)


def account_key(limit_key: str) -> str:
    """
    Owner of the API limits.  ``limit_key`` comes from User.counted_as(): usually the number
    of the account, so nothing of its address is needed and changing it changes no count.
    """
    return f"account:{limit_key}"


def _count(limit: str, *key: str) -> Optional[int]:
    """Count one try.  Returns None if it is allowed, otherwise the seconds to wait."""
    if not limiter.enabled:
        return None
    parsed = parse(limit)
    if limiter.limiter.hit(parsed, *key):
        return None
    return max(1, math.ceil(limiter.limiter.get_window_stats(parsed, *key).reset_time - time.time()))


def sign_in(email: str, known_browser: Optional[str]) -> Optional[int]:
    """``known_browser`` has signed in to this account before, so strangers do not count for it."""
    if known_browser:
        return _count(SIGN_IN_KNOWN, "sign-in-known", address_key(email), digest(known_browser))
    return (_count(SIGN_IN_IP, "sign-in-ip", client_network())
            or _count(SIGN_IN_ADDRESS, "sign-in-address", address_key(email)))


def email_request(form: str) -> Optional[int]:
    """
    ``form`` is "sign-up", "resend" or "reset".

    Nobody is refused because of the address: a stranger could fill in the forms often
    enough to keep the owner away from them.  may_send() limits what an address receives.
    """
    return _count(REQUEST_IP, f"{form}-ip", client_network())


def link_form(form: str) -> Optional[int]:
    return _count(LINK_IP, f"{form}-link-ip", client_network())


def link_password(code: str) -> Optional[int]:
    return _count(LINK_PASSWORD, "link-password", digest(code))


def session_password(session_id: str) -> Optional[int]:
    return _count(SESSION_PASSWORD, "session-password", digest(session_id))


def password_change(limit_key: str) -> Optional[int]:
    """
    Each change starts a new session and sends a notice, so it needs a count of its own.
    Ask only after the current password was right: nobody else can use this up.
    """
    return _count(PASSWORD_CHANGES, "password-change", limit_key)


def email_change(limit_key: str) -> Optional[int]:
    """The same for asking for another email address."""
    return _count(EMAIL_CHANGES, "email-change", limit_key)


def may_send(kind: str, email: str) -> bool:
    """Each kind of email has its own count, so one kind cannot use up another."""
    return _count(EMAILS, f"email-{kind}", address_key(email)) is None
