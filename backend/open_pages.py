"""
backend/open_pages.py
=====================
The landing page, About, Credits and the privacy page stay open when Redis or the database is down.

Everything else refuses then, because without counters no limit holds, and without the
database nobody is known.  These pages show the same to everybody, so they only lose
the menu for signed-in people, and count their visitors in this process for a while.

Something that is down can keep a request waiting for seconds, and anybody can load these
pages.  So after a failure they do not ask again for RETRY_AFTER seconds, and then only one
request at a time tries.  No other page and no API request looks at this: they always ask.
"""

from __future__ import annotations

import math
import threading
import time
from typing import Optional

from flask import Flask, abort, g, request
from limits import parse
from limits.errors import StorageError

from backend.extensions import PAGE_LIMIT, client_network, limiter
from backend.utils.logger import get_logger

log = get_logger(__name__)

ENDPOINTS = frozenset({"index", "privacy", "about", "credits_page"})
RETRY_AFTER = 5.0
MAX_ADDRESSES = 10_000

_LIMIT = parse(PAGE_LIMIT)


class Break:
    """
    Remembers that something is down.

    Every begin() that gives True needs an end(), whatever happens in between.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._is_down = self._is_trying = False
            self._until = 0.0

    def begin(self) -> bool:
        """True if this request may ask."""
        with self._lock:
            if not self._is_down:
                return True
            if self._is_trying or time.monotonic() < self._until:
                return False
            self._is_trying = True
            return True

    def end(self, worked: bool) -> None:
        with self._lock:
            self._is_trying, self._is_down = False, not worked
            self._until = time.monotonic() + RETRY_AFTER


class LocalCounter:
    """
    Page loads for each address in the current minute, in this process only.

    It never holds more than MAX_ADDRESSES: then it starts anew, which lets some people
    load a few pages more.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._minute, self._counts = 0, {}

    def wait_for(self, key: tuple[str, ...]) -> Optional[int]:
        """Count one page load.  None if it is allowed, otherwise the seconds to wait."""
        now, length = time.time(), _LIMIT.get_expiry()
        with self._lock:
            minute = int(now // length)
            if minute != self._minute or (key not in self._counts and len(self._counts) >= MAX_ADDRESSES):
                self._minute, self._counts = minute, {}
            self._counts[key] = self._counts.get(key, 0) + 1
            is_allowed = self._counts[key] <= _LIMIT.amount
        return None if is_allowed else max(1, math.ceil((minute + 1) * length - now))


shared_store, database = Break(), Break()
_local = LocalCounter()


def reset() -> None:
    """Forget every failure and every local count."""
    for part in (shared_store, database, _local):
        part.reset()


def _wait_in_shared_store(key: tuple[str, ...]) -> Optional[int]:
    if limiter.limiter.hit(_LIMIT, *key):
        return None
    return max(1, math.ceil(limiter.limiter.get_window_stats(_LIMIT, *key).reset_time - time.time()))


def _count_page_load() -> None:
    """before_request hook: the usual limit for pages, but it never needs the shared store."""
    if request.endpoint not in ENDPOINTS or not limiter.enabled:
        return
    key = (f"ip:{client_network()}", request.endpoint)
    is_counted = False
    if shared_store.begin():
        try:
            wait = _wait_in_shared_store(key)
            is_counted = True
            _local.reset()          # keeps no address longer than needed
        except StorageError as exc:
            log.error("Page loads are counted in this process only: %s", type(exc.storage_error).__name__)
        finally:
            shared_store.end(is_counted)
    if not is_counted:
        wait = _local.wait_for(key)
    if wait is not None:
        g.retry_after = wait
        abort(429)


def init_app(app: Flask) -> None:
    """Call it after limiter.init_app().  The views themselves are exempt from the limiter."""
    reset()
    app.before_request(_count_page_load)
