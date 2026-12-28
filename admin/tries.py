"""
How often somebody may try to sign in or enter a code.

Counted in the shared store of the limits, under a prefix of its own.  If the store cannot be
reached it raises StorageError, and the site answers 503.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from typing import Optional

from flask import current_app
from limits import parse
from limits.storage import storage_from_string
from limits.strategies import FixedWindowRateLimiter

from admin.settings import admin_settings
from backend.extensions import client_network, storage_options
from config.settings import settings

PREFIX = "tabbas-admin"
SIGN_IN_NETWORK = parse("10 per 15 minutes")
SIGN_IN_NAME = parse("10 per 15 minutes")
WRONG_CODES = parse("5 per 15 minutes")


def make_counter() -> FixedWindowRateLimiter:
    uri = settings.RATE_LIMIT_STORAGE_URI or "memory://"
    return FixedWindowRateLimiter(storage_from_string(uri, **storage_options(uri)))


def _counter() -> FixedWindowRateLimiter:
    return current_app.extensions["admin_tries"]


def _wait(limit, *key: str) -> int:
    return max(1, math.ceil(_counter().get_window_stats(limit, *key).reset_time - time.time()))


def _count(limit, *key: str) -> Optional[int]:
    """Count one try.  None if it is allowed, otherwise the seconds to wait."""
    return None if _counter().hit(limit, *key) else _wait(limit, *key)


def sign_in(name: str) -> Optional[int]:
    hashed = hmac.new(admin_settings.form_key, f"sign-in-name\n{name}".encode("utf-8", "replace"),
                      hashlib.sha256).hexdigest()
    return (_count(SIGN_IN_NETWORK, PREFIX, "sign-in-network", client_network())
            or _count(SIGN_IN_NAME, PREFIX, "sign-in-name", hashed))


def wait_for_code(admin_id: int) -> Optional[int]:
    """The seconds to wait if there were too many wrong codes.  Counts nothing."""
    key = (PREFIX, "wrong-code", str(admin_id))
    return None if _counter().test(WRONG_CODES, *key) else _wait(WRONG_CODES, *key)


def wrong_code(admin_id: int) -> bool:
    """Count a wrong code.  True if it was the last one that is allowed."""
    _counter().hit(WRONG_CODES, PREFIX, "wrong-code", str(admin_id))
    return wait_for_code(admin_id) is not None
