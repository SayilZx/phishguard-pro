"""
backend/limit_hits.py
=====================
Counts how often a limit refused a request: a number for each day and kind, nothing about who.

Whoever is refused may be flooding the app, so a refusal must cost next to nothing.  The
numbers are added up in memory and written by a thread at most every WRITE_EVERY seconds.  If that
fails they wait for the next refusal.  The last few seconds are lost when the process ends.
"""

from __future__ import annotations

import os
import threading
from collections import Counter
from datetime import date, datetime, timezone
from typing import Optional

from flask import Flask, g, request
from sqlalchemy.dialects.postgresql import insert

from backend.community_db.db_connector import get_db
from backend.community_db.models import LimitHits
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

WRITE_EVERY = 5.0
KINDS = ("checks", "api", "tokens", "sign-in", "forms", "pages")

_lock = threading.Lock()
_writing = threading.Lock()
_waiting: Counter[tuple[date, str]] = Counter()
_timer: Optional[threading.Timer] = None
_timer_of = 0           # process id: threads do not survive a fork


def _kind() -> str:
    if request.blueprint == "api":
        if g.get("api_consumer") is None and request.endpoint != "api.health":
            return "tokens"
        return "checks" if request.endpoint == "api.scan" else "api"
    if request.method != "POST":
        return "pages"
    return "sign-in" if request.endpoint == "accounts.sign_in" else "forms"


def _note(kind: str) -> None:
    global _timer, _timer_of
    with _lock:
        _waiting[datetime.now(timezone.utc).date(), kind] += 1
        if _timer is None or _timer_of != os.getpid():
            timer = threading.Timer(WRITE_EVERY, write_now)
            timer.daemon = True
            timer.start()
            _timer, _timer_of = timer, os.getpid()


def write_now() -> None:
    """Write what is waiting.  Never raises."""
    global _timer
    with _writing:
        with _lock:
            _timer = None
            counts = dict(_waiting)
            _waiting.clear()
        if not counts:
            return
        try:
            with get_db() as session:
                for (day, kind), count in sorted(counts.items()):       # one order, so no two block each other
                    query = insert(LimitHits).values(day=day, kind=kind, count=count)
                    session.execute(query.on_conflict_do_update(
                        index_elements=[LimitHits.day, LimitHits.kind],
                        set_={"count": LimitHits.count + query.excluded.count}))
        except Exception as exc:  # noqa: BLE001 - only numbers for an overview
            log.warning("The numbers of refused requests could not be written: %s", describe_exception(exc))
            with _lock:
                _waiting.update(counts)


def reset() -> None:
    """For tests: forget what is waiting."""
    global _timer
    with _writing, _lock:
        if _timer is not None:
            _timer.cancel()
        _timer = None
        _waiting.clear()


def init_app(app: Flask) -> None:
    @app.after_request
    def count_refusals(response):
        if response.status_code == 429:
            try:
                _note(_kind())
            except Exception as exc:  # noqa: BLE001 - never a reason to answer something else
                log.warning("A refused request was not counted: %s", describe_exception(exc))
        return response
