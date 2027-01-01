"""
backend/known_lists/cert/reader.py
==================================
The copy of the list in memory.  A thread looks for a new file every half minute and loads it beside
the old copy, which stays in use until then.  A bad or missing file changes nothing: the old copy
goes on being used until it is a day old.

The age counts from the time in the file.  The time that this process has been running counts too, so
a clock that is turned back can't keep an old copy alive.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import NamedTuple, Optional

from backend.known_lists.cert import list_file, switch
from backend.known_lists.cert.held_back import why_held_back
from backend.known_lists.cert.list_file import NotUsed
from backend.utils.helpers import extract_hostname
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

EVERY_SECONDS = 30.0
MAX_AGE_SECONDS = list_file.MAX_AGE.total_seconds()
AHEAD_SECONDS = 60.0            # two clocks are never quite the same
_AT_ONCE = 250                  # entries between two pauses
_PAUSE_SECONDS = 0.0005


class Loaded(NamedTuple):
    names: set                  # entries that count, as extract_hostname() writes them.  Never changed
    fetched_at: datetime
    held_back: int
    age: float                  # when it was loaded
    clock: float                # time.monotonic() at that moment
    fingerprint: str

    def __repr__(self) -> str:
        return f"<Loaded names={len(self.names)}>"


def _pause() -> None:
    time.sleep(_PAUSE_SECONDS)


def _keep_usable(names: set) -> int:
    """Leave only the entries that count, each as extract_hostname() writes it.  Returns how many are held back."""
    drop, others, held_back = [], [], 0
    for number, name in enumerate(names):
        if number % _AT_ONCE == 0:
            _pause()
        ascii_name = name
        if not name.isascii():
            drop.append(name)
            try:
                ascii_name = extract_hostname(name)
            except ValueError:
                continue
        if why_held_back(ascii_name):
            held_back += 1
            drop.append(name)
        elif ascii_name is not name:
            others.append(ascii_name)
    names.difference_update(drop)
    names.update(others)
    return held_back


class Reader:
    def __init__(self, folder: str, source: str) -> None:
        self._folder, self._source = folder, source
        self._loaded: Optional[Loaded] = None
        self._mark: Optional[tuple] = None
        self._file_problem: Optional[str] = switch.MISSING
        self._busy = threading.Lock()

    def refresh(self) -> None:
        """Load the file if it is another one than last time.  Never raises."""
        with self._busy:
            try:
                mark = list_file.mark_of(self._folder)
                if mark is None:
                    self._mark, self._file_problem = None, switch.MISSING
                elif mark != self._mark and self._load():
                    self._mark = mark           # a file that can't be used is tried again each time
            except Exception as exc:  # noqa: BLE001
                self._not_used(switch.BAD_FILE, describe_exception(exc))

    def _not_used(self, problem: str, why: str) -> bool:
        if problem != self._file_problem:       # not the same line every half minute
            log.warning("The file with the CERT list is not used: %s.", why)
        self._file_problem = problem
        return False

    def _load(self) -> bool:
        try:
            copy = list_file.read(self._folder, pause=_pause, known=self._loaded.fingerprint if self._loaded else "")
        except NotUsed as exc:
            return self._not_used(switch.MISSING if exc.reason == list_file.MISSING else switch.BAD_FILE, exc.reason)
        if copy.source != self._source:
            return self._not_used(switch.WRONG_LIST, "it is of the other kind, invented or real")
        age = list_file.seconds_old(copy)
        if self.usable() is not None and not -AHEAD_SECONDS <= age <= MAX_AGE_SECONDS:
            return self._not_used(switch.TOO_OLD, "it is out of date, and the copy in memory isn't")
        if copy.names is None and self._loaded:         # the same names with a new time, every 5 minutes
            self._loaded = self._loaded._replace(fetched_at=copy.fetched_at, age=age, clock=time.monotonic())
            self._file_problem = None
            return True
        held_back = _keep_usable(copy.names)
        self._loaded = Loaded(copy.names, copy.fetched_at, held_back, list_file.seconds_old(copy), time.monotonic(), copy.fingerprint)
        self._file_problem = None
        log.info("The CERT list was loaded: %d entries, %d held back.", len(copy.names), held_back)
        return True

    def _is_in_date(self, loaded: Loaded) -> bool:
        age = time.time() - loaded.fetched_at.timestamp()
        ran = loaded.age + time.monotonic() - loaded.clock
        return -AHEAD_SECONDS <= age <= MAX_AGE_SECONDS and ran <= MAX_AGE_SECONDS

    @property
    def loaded(self) -> Optional[Loaded]:
        """Also if it is too old."""
        return self._loaded

    def usable(self) -> Optional[Loaded]:
        """The copy, if there is one in date."""
        loaded = self._loaded
        return loaded if loaded and self._is_in_date(loaded) else None

    def problem(self) -> Optional[str]:
        """For the admin site."""
        if self.usable() is None:
            return switch.TOO_OLD if self._loaded else self._file_problem or switch.MISSING
        return self._file_problem


def entry_for(names: set, host: str) -> Optional[str]:
    """The entry that this site is, or is under.  The nearest one counts."""
    labels = host.split(".")
    return next((end for end in (".".join(labels[at:]) for at in range(len(labels) - 1)) if end in names), None)
