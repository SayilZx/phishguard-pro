"""
backend/accounts/background.py
==============================
Work that must not keep a request waiting, because its length would tell something.

Whether an address has an account decides what has to be written and which email is sent.
Doing that after the answer keeps the answer and its timing the same for every address.

There is one queue for the database, so that the newest sign-up for an address is also the
last one that is written, one for emails with links, and one for security notices.  Each is
counted on its own, so a slow mail server does not stop sign-ups or hold up notices.

Everything waits in this process only.  Two processes would each have queues of their own, and
nobody could say which sign-up is the newest: so there is one process.  When it stops it calls
finish().  What is still waiting when it is killed is lost, and the person can ask for the
email again.
"""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

from backend.accounts.errors import Unavailable
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

MAX_WAITING = 100

_changed = threading.Condition()
_waiting: dict[str, int] = {}
_pools: dict[str, ThreadPoolExecutor] = {}
_pools_of = 0       # process id: threads do not survive a fork


def _pool(name: str, workers: int) -> ThreadPoolExecutor:
    global _pools_of
    if _pools_of != os.getpid():
        _pools.clear()
        _waiting.clear()
        _pools_of = os.getpid()
    if name not in _pools:
        _pools[name] = ThreadPoolExecutor(workers, thread_name_prefix=name)
    return _pools[name]


def _submit(name: str, workers: int, limit: Optional[int], work: Callable[..., Any], *arguments: Any) -> None:
    def run() -> None:
        try:
            work(*arguments)
        except Exception as exc:  # noqa: BLE001 - there is nobody to answer any more
            log.error("Background work failed (%s): %s", work.__name__, describe_exception(exc))
        finally:
            with _changed:
                _waiting[name] -= 1
                _changed.notify_all()

    with _changed:
        pool = _pool(name, workers)
        if limit is not None and _waiting.get(name, 0) >= limit:
            raise Unavailable("Too much work is waiting.")
        pool.submit(run)
        _waiting[name] = _waiting.get(name, 0) + 1


def later(work: Callable[..., Any], *arguments: Any) -> None:
    """
    Do this after the answer, in the order of the calls.

    Raises:
        Unavailable: If too much is waiting already.
    """
    _submit("accounts", 1, MAX_WAITING, work, *arguments)


def send_later(work: Callable[..., Any], *arguments: Any) -> None:
    """
    The same for emails.  These come from work that was accepted before.  They leave one by
    one, because only the newest link works and the newest email should hold it.
    """
    _submit("mail", 1, MAX_WAITING * 4, work, *arguments)


def send_notice_later(work: Callable[..., Any], *arguments: Any) -> None:
    """For security notices: never refused, and never a reason to answer something else."""
    try:
        _submit("notices", 1, None, work, *arguments)
    except Exception as exc:  # noqa: BLE001 - what the notice is about has happened already
        log.error("A security notice could not be sent: %s", describe_exception(exc))


def wait_until_idle(timeout: float = 20.0) -> None:
    """For tests."""
    with _changed:
        if not _changed.wait_for(lambda: not any(_waiting.values()), timeout):
            raise TimeoutError("Background work did not finish.")


def finish(seconds: float) -> None:
    """
    Wait at the end of the process until everything is done, but not longer than this.

    Without it a sign-up that is still being written could not hand over its email: Python
    takes no new work for its threads once the process is ending.
    """
    try:
        wait_until_idle(seconds)
    except TimeoutError:
        with _changed:
            left = sum(_waiting.values())
        log.warning("The process ends while %d pieces of background work are waiting.", left)
