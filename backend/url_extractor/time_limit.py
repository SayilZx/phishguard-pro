"""
backend/url_extractor/time_limit.py
===================================
One time limit for everything a scan looks up outside the app.

The limit covers the whole lookup, not each step of it.  A server that sends one
byte every few seconds never runs into a time-out of its socket, so the work runs
in a thread of its own and the scan stops waiting for it.  Such a thread ends when
the server does; MAX_RUNNING keeps their number small.
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import Future, TimeoutError as FutureTimeout
from typing import Any, Callable

# Longest time a scan waits for all of its lookups together
LOOKUP_SECONDS: float = 4.0

# Lookups at one time, forgotten ones included.  Above that they fail at once.
MAX_RUNNING: int = 40

_free = threading.BoundedSemaphore(MAX_RUNNING)


class LookupFailed(Exception):
    """A lookup gave no answer.  This says nothing about the site."""


def _start(work: Callable[[], Any]) -> Future:
    future: Future = Future()
    if not _free.acquire(blocking=False):
        future.set_exception(LookupFailed("Too many lookups are running."))
        return future

    def run() -> None:
        try:
            future.set_result(work())
        except BaseException as exc:  # noqa: BLE001 — handed to the caller
            future.set_exception(exc)
        finally:
            _free.release()

    try:
        # A daemon thread does not keep the app from stopping
        threading.Thread(target=run, daemon=True).start()
    except RuntimeError as exc:
        _free.release()
        future.set_exception(exc)
    return future


def run_in_time(seconds: float, *works: Callable[[], Any]) -> list[Any]:
    """
    Run all works at the same time and wait at most ``seconds`` in total.

    Returns:
        For each work its result, or the exception that it ended with.  A work that
        was too slow gives LookupFailed.
    """
    end = time.monotonic() + seconds
    answers: list[Any] = []
    for future in [_start(work) for work in works]:
        try:
            error = future.exception(timeout=max(0.0, end - time.monotonic()))
        except FutureTimeout:
            answers.append(LookupFailed("The time limit was reached."))
        else:
            answers.append(error if error is not None else future.result())
    return answers
