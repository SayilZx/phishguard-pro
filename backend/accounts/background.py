"""
backend/accounts/background.py
==============================
Work that must not keep a request waiting, because its length would tell something.

Whether an address has an account decides what has to be written and which email is sent.
Doing that after the answer keeps the answer and its timing the same for every address.

There is one queue for the database, so that the newest sign-up for an address is also the
last one that is written, and one for sending emails.  What is still waiting when the
process is killed is lost, and the person can ask for the email again.
"""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from backend.accounts.errors import Unavailable
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

MAX_WAITING = 100

_changed = threading.Condition()
_waiting = 0
_pools: dict[str, ThreadPoolExecutor] = {}
_pools_of = 0       # process id: threads do not survive a fork


def _pool(name: str, workers: int) -> ThreadPoolExecutor:
    global _pools_of, _waiting
    if _pools_of != os.getpid():
        _pools.clear()
        _pools_of, _waiting = os.getpid(), 0
    if name not in _pools:
        _pools[name] = ThreadPoolExecutor(workers, thread_name_prefix=name)
    return _pools[name]


def _submit(name: str, workers: int, limit: int, work: Callable[..., Any], *arguments: Any) -> None:
    global _waiting

    def run() -> None:
        global _waiting
        try:
            work(*arguments)
        except Exception as exc:  # noqa: BLE001 - there is nobody to answer any more
            log.error("Background work failed (%s): %s", work.__name__, describe_exception(exc))
        finally:
            with _changed:
                _waiting -= 1
                _changed.notify_all()

    with _changed:
        pool = _pool(name, workers)
        if _waiting >= limit:
            raise Unavailable("Too much work is waiting.")
        pool.submit(run)
        _waiting += 1


def later(work: Callable[..., Any], *arguments: Any) -> None:
    """
    Do this after the answer, in the order of the calls.

    Raises:
        Unavailable: If too much is waiting already.
    """
    _submit("accounts", 1, MAX_WAITING, work, *arguments)


def send_later(work: Callable[..., Any], *arguments: Any) -> None:
    """The same for emails.  These come from work that was accepted before."""
    _submit("mail", 2, MAX_WAITING * 4, work, *arguments)


def wait_until_idle(timeout: float = 20.0) -> None:
    """For tests."""
    with _changed:
        if not _changed.wait_for(lambda: _waiting == 0, timeout):
            raise TimeoutError("Background work did not finish.")
