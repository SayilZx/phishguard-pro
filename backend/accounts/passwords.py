"""
backend/accounts/passwords.py
=============================
Password rules, and how passwords are stored.

scrypt with N=2^15, r=8, p=3 is one of the settings that OWASP lists as equally strong.
It needs 32 MB for each password, so only a few are worked on at the same time.
"""

from __future__ import annotations

import threading
import unicodedata
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Iterator, Optional

from werkzeug.security import check_password_hash, generate_password_hash

from backend.accounts.errors import Unavailable
from config.product import PRODUCT_NAME

METHOD = "scrypt:32768:8:3"
MIN_LENGTH = 12
MAX_LENGTH = 1024           # keeps a request from being a megabyte of password
MIN_DIFFERENT = 4
MIN_NAME_LENGTH = 4         # shorter names before the @ occur in too many words
AT_ONCE = 4
WAIT_SECONDS = 5.0

COMMON_PASSWORDS = Path(__file__).parent / "common_passwords" / "passwords.txt"

_slots = threading.BoundedSemaphore(AT_ONCE)


def _plain(password: str) -> str:
    """The same characters whichever keyboard they were typed on."""
    return unicodedata.normalize("NFKC", password)


@lru_cache(maxsize=1)
def _common() -> frozenset[str]:
    return frozenset(COMMON_PASSWORDS.read_text(encoding="utf-8").splitlines())


def problem_with(password: str, email: str, min_length: int = MIN_LENGTH) -> Optional[str]:
    """What is wrong with a new password, or None.  ``email`` may be "" if it is not known."""
    plain = _plain(password)
    if len(plain) < min_length:
        return f"Use at least {min_length} characters."
    if len(password) > MAX_LENGTH or len(plain) > MAX_LENGTH:
        return f"Use at most {MAX_LENGTH:,} characters."
    lower = plain.casefold()
    if len(set(lower)) < MIN_DIFFERENT or lower in _common() or plain.lower() in _common():
        return "That password is too common. A few random words work well."
    name = email.partition("@")[0]
    if email and email in lower or (len(name) >= MIN_NAME_LENGTH and name in lower):
        return "Don't use your email address in your password."
    if PRODUCT_NAME.casefold() in lower:
        return f"Don't use the name {PRODUCT_NAME} in your password."
    return None


@contextmanager
def _slot() -> Iterator[None]:
    if not _slots.acquire(timeout=WAIT_SECONDS):
        raise Unavailable("Too many passwords are being checked.")
    try:
        yield
    finally:
        _slots.release()


def hash_password(password: str) -> str:
    with _slot():
        return generate_password_hash(_plain(password), method=METHOD)


@lru_cache(maxsize=1)
def _nobodys_hash() -> str:
    return generate_password_hash("nobody has this password", method=METHOD)


def is_right(password: str, stored_hash: Optional[str]) -> bool:
    """
    Check a password.  Without a stored hash the answer is False, after the same work,
    so the time it takes does not tell whether there is an account.
    """
    is_usable = len(password) <= MAX_LENGTH
    with _slot():
        is_match = check_password_hash(stored_hash or _nobodys_hash(), _plain(password) if is_usable else "")
    return is_match and is_usable and stored_hash is not None
