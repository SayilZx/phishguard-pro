"""
backend/known_lists/cert/list_file.py
=====================================
The file with the list, and all that has to be true before it is replaced.  Standard library only.

    install(folder, raw, source, fetched_at)    check a download, then replace the list with it
    confirm(folder, fingerprint, fetched_at)    the server says that the list in use is unchanged
    accept(folder, fingerprint, count)          a person accepts a change that was refused
    read(folder, name)                          a file as a Copy, checked again

In the folder
    list.txt         the list in use
    day-<time>.txt   earlier lists, one for about every 3 hours, for the comparison with a day ago
    refused.txt      the last list that was refused because too much changed.  Never more than one
    marks.json       how the server marked the list in use, to ask whether it changed
    status.json      how the last try went, in words of this file and numbers
    .lock            held while anything is replaced

Each list is one line of JSON and then the names in order, so the same names are always the same
bytes.  The fingerprint is the beginning of their SHA-256.

A new list is refused if it changes too much at once, and also if it changes too much since about a
day ago: otherwise many small changes in a row could replace everything.  Nothing is accepted
without a person.  The time in the file is that of the start of its download.  Only confirm() sets a
later one: that of the question whether the same list is still the newest.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator, NamedTuple, Optional

LIST, REFUSED, STATUS, MARKS, LOCK = "list.txt", "refused.txt", "status.json", "marks.json", ".lock"
CERT, INVENTED = SOURCES = ("cert", "invented")

MAX_BYTES = 20 * 1024 * 1024
MAX_NAMES = 500_000
_MAX_HEADER = 1024
_MAX_STATUS = 8 * 1024
MOST_BAD_LINES = 0.01
LEAST_FIRST = 10_000                # names in the first list

MAX_AGE = timedelta(hours=24)
WARN_AGE = timedelta(hours=12)      # the owner of the server is told, see scripts/cert_list.py
ASK_WHOLE_AFTER = timedelta(hours=24)
MOST_CHANGE = 0.10                  # of the old names gone, or of the new list new
MOST_NEW_LATER = 0.20               # new names if the old list is older than LATER
LATER = timedelta(days=7)
DAY = timedelta(hours=24)
MOST_CHANGE_IN_A_DAY = 0.20
KEEP_EVERY = timedelta(hours=3)
FINGERPRINT_LENGTH = 12

_NAME_RE = re.compile(r"\w(?:[\w-]{0,61}\w)?(?:\.\w(?:[\w-]{0,61}\w)?)+")
_DAY_RE = re.compile(r"day-(\d{8}T\d{6}Z)\.txt")
_TIME = "%Y-%m-%dT%H:%M:%SZ"
_TIME_IN_NAME = "%Y%m%dT%H%M%SZ"
_STEP = 64 * 1024

# Why a download or a file was not used
EMPTY, TOO_BIG, NOT_TEXT, TOO_MANY, BAD_LINES, TOO_FEW, CHANGED_TOO_MUCH, CHANGED_IN_A_DAY = (
    "empty", "too-big", "not-text", "too-many-names", "bad-lines", "too-few-names", "changed-too-much", "changed-in-a-day")
NOT_NEWER, OTHER_SOURCE, BUSY, NOT_WRITTEN, MISSING, BAD_FILE, NO_FOLDER, ANOTHER_FILE, NOTHING_REFUSED = (
    "not-newer", "other-source", "busy", "not-written", "missing", "bad-file", "no-folder", "another-file", "nothing-refused")
NEEDS_A_PERSON = (TOO_FEW, CHANGED_TOO_MUCH, CHANGED_IN_A_DAY)


class NotUsed(Exception):
    """``reason`` is one of the words above."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Copy(NamedTuple):
    """A list as it stands in a file."""

    source: str
    fetched_at: datetime
    names: Optional[set]        # None if the caller knew them already
    fingerprint: str

    def __repr__(self) -> str:
        return f"<Copy source={self.source} names={None if self.names is None else len(self.names)}>"


def _pause() -> None:
    """Nothing.  The public site passes something that lets other threads run."""


# --- Reading ----------------------------------------------------------------------------------

@contextmanager
def _opened(folder: str) -> Iterator[int]:
    """The folder itself, so that nobody can put another one in its place halfway."""
    try:
        handle = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, ValueError, TypeError) as exc:
        raise NotUsed(NO_FOLDER) from exc
    try:
        yield handle
    finally:
        os.close(handle)


def _read_bytes(inside: int, name: str, most: int) -> bytes:
    """
    A normal file in the folder: no link to another file, no pipe, and never more than ``most``
    bytes, also if it grows while we read.
    """
    try:
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=inside)
    except FileNotFoundError as exc:
        raise NotUsed(MISSING) from exc
    except OSError as exc:
        raise NotUsed(BAD_FILE) from exc
    try:
        about = os.fstat(handle)
        # A second name is another way to lead to a file elsewhere.  No name at all: it was replaced just now
        if not stat.S_ISREG(about.st_mode) or about.st_nlink > 1 or about.st_size > most:
            raise NotUsed(BAD_FILE)
        parts, left = [], most + 1
        while left > 0 and (part := os.read(handle, min(left, 1024 * 1024))):
            parts.append(part)
            left -= len(part)
        if left <= 0:
            raise NotUsed(BAD_FILE)
        return b"".join(parts)
    except OSError as exc:
        raise NotUsed(BAD_FILE) from exc
    finally:
        os.close(handle)


def _pieces(body: bytes) -> Iterator[bytes]:
    """Whole lines, about 64 KB at a time."""
    start = 0
    while start < len(body):
        end = body.find(b"\n", start + _STEP)
        end = len(body) if end < 0 else end + 1
        yield body[start:end]
        start = end


def is_name(text: str) -> bool:
    """The name of a site, not an IP address.  Small letters only."""
    return (len(text) <= 253 and _NAME_RE.fullmatch(text) is not None and text == text.lower()
            and not text.rpartition(".")[2].isdigit())


def _parse(raw: bytes, pause: Callable[[], None] = _pause, known: str = "") -> Copy:
    """
    A file that this module wrote.  Anything unexpected in it means that it is not used at all.  The
    names are left out if they have the fingerprint ``known``.
    """
    first, found, body = raw[:_MAX_HEADER].partition(b"\n")
    body = raw[len(first) + 1:]
    try:
        head = json.loads(first) if found else None
        source, count, checksum = head["source"], head["count"], head["sha256"]
        fetched_at = datetime.strptime(head["fetched_at"], _TIME).replace(tzinfo=timezone.utc)
        if head["format"] != 1 or source not in SOURCES or type(count) is not int or not 0 < count <= MAX_NAMES:
            raise ValueError
        if hashlib.sha256(body).hexdigest() != checksum or not body.endswith(b"\n"):
            raise ValueError
        if checksum[:FINGERPRINT_LENGTH] == known:
            return Copy(source, fetched_at, None, known)
        names: set = set()
        for piece in _pieces(body):
            lines = piece.decode("utf-8").split("\n")[:-1]
            if not all(map(is_name, lines)):
                raise ValueError
            names.update(lines)
            pause()
        if len(names) != count:
            raise ValueError
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError) as exc:
        raise NotUsed(BAD_FILE) from exc
    return Copy(source, fetched_at, names, checksum[:FINGERPRINT_LENGTH])


def _read(inside: int, name: str, pause: Callable[[], None] = _pause, known: str = "") -> Copy:
    return _parse(_read_bytes(inside, name, MAX_BYTES + _MAX_HEADER), pause, known)


def read(folder: str, name: str = LIST, pause: Callable[[], None] = _pause, known: str = "") -> Copy:
    """
    Args:
        known: The fingerprint of a list whose names the caller has already.  They are not read again.

    Raises:
        NotUsed
    """
    with _opened(folder) as inside:
        return _read(inside, name, pause, known)


def mark_of(folder: str) -> Optional[tuple]:
    """Changes whenever the list is replaced.  None if there is none."""
    try:
        about = os.stat(os.path.join(folder, LIST), follow_symlinks=False)
    except (OSError, ValueError):
        return None
    return about.st_ino, about.st_mtime_ns, about.st_size


def _read_small(folder: str, name: str) -> dict:
    """{} if there is none that can be read."""
    try:
        with _opened(folder) as inside:
            found = json.loads(_read_bytes(inside, name, _MAX_STATUS))
    except (NotUsed, ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def read_status(folder: str) -> dict:
    """{} if there is none that can be read."""
    return _read_small(folder, STATUS)


def read_marks(folder: str, now: Optional[datetime] = None) -> tuple[str, dict]:
    """
    ``(fingerprint of the list in use, its marks)``, or ``("", {})`` if the whole list has to be asked
    for: there are no marks, they are of another list, or the last whole one is a day old.
    """
    found = _read_small(folder, MARKS)
    try:
        whole_at = datetime.strptime(found["whole_at"], _TIME).replace(tzinfo=timezone.utc)
        marks = {name: found[name] for name in ("etag", "last_modified") if isinstance(found.get(name), str)}
        if not marks or not timedelta(0) <= (now or _now()) - whole_at < ASK_WHOLE_AFTER:
            return "", {}
        in_use = read(folder, known=found["fingerprint"])
        if in_use.source != CERT or in_use.fingerprint != found["fingerprint"]:
            return "", {}
    except (NotUsed, KeyError, TypeError, ValueError):
        return "", {}
    return in_use.fingerprint, marks


# --- Checking a download ------------------------------------------------------------------------

def names_in(raw: bytes) -> tuple[set, int]:
    """
    ``(names, number of lines that are no name)`` of a download.

    Raises:
        NotUsed
    """
    if len(raw) > MAX_BYTES:
        raise NotUsed(TOO_BIG)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise NotUsed(NOT_TEXT) from exc
    lines = text.split("\n")
    if lines and not lines[-1]:
        lines.pop()
    if not lines:
        raise NotUsed(EMPTY)
    names, bad = set(), 0
    for line in lines:
        name = line.removesuffix("\r").lower().removesuffix(".")
        if is_name(name):
            names.add(name)
        else:
            bad += 1
    if bad > MOST_BAD_LINES * len(lines):
        raise NotUsed(BAD_LINES)
    if not names:
        raise NotUsed(EMPTY)
    if len(names) > MAX_NAMES:
        raise NotUsed(TOO_MANY)
    return names, bad


def _change(old: set, new: set) -> tuple[int, int]:
    """``(names that are gone, names that are new)``"""
    kept = len(old & new)
    return len(old) - kept, len(new) - kept


def _is_too_much(old: set, new: set, most_gone: float, most_new: float) -> bool:
    gone, added = _change(old, new)
    return gone > most_gone * len(old) or added > most_new * len(new)


# --- Writing ------------------------------------------------------------------------------------

@contextmanager
def _locked(folder: str) -> Iterator[int]:
    """
    Raises:
        NotUsed: BUSY if something else is replacing files right now.
    """
    with _opened(folder) as inside:
        try:
            handle = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=inside)
        except OSError as exc:
            raise NotUsed(NOT_WRITTEN) from exc
        try:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise NotUsed(BUSY if exc.errno in (errno.EAGAIN, errno.EACCES) else NOT_WRITTEN) from exc
            yield inside
        finally:
            os.close(handle)


def _remove(inside: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=inside)
    except FileNotFoundError:
        pass


def _write(inside: int, name: str, data: bytes) -> None:
    """Beside the old file, saved to disk, read back, and only then in its place."""
    new = f".{name}.new"
    try:
        _remove(inside, new)                    # of a run that was stopped halfway
        handle = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=inside)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(handle, view):]
            os.fsync(handle)
        finally:
            os.close(handle)
        if _read_bytes(inside, new, len(data)) != data:
            raise NotUsed(NOT_WRITTEN)
        os.replace(new, name, src_dir_fd=inside, dst_dir_fd=inside)
        os.fsync(inside)
    except (OSError, NotUsed) as exc:
        try:
            _remove(inside, new)
        except OSError:
            pass
        raise NotUsed(NOT_WRITTEN) from exc


def _as_file(names: set, source: str, fetched_at: datetime) -> bytes:
    body = ("\n".join(sorted(names)) + "\n").encode("utf-8")
    head = {"format": 1, "source": source, "fetched_at": fetched_at.strftime(_TIME), "count": len(names),
            "sha256": hashlib.sha256(body).hexdigest()}
    return json.dumps(head).encode("ascii") + b"\n" + body


def _write_status(inside: int, now: datetime, result: str, refused: Optional[dict]) -> None:
    _write(inside, STATUS, json.dumps({"tried_at": now.strftime(_TIME), "result": result, "refused": refused}).encode())


def _days(inside: int, now: datetime) -> list[tuple[datetime, str]]:
    """The earlier lists, oldest first.  Those from the future come from a wrong clock and go."""
    found = []
    for name in os.listdir(inside):
        if match := _DAY_RE.fullmatch(name):
            try:
                at = datetime.strptime(match.group(1), _TIME_IN_NAME).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if at > now:
                _remove(inside, name)
            else:
                found.append((at, name))
    return sorted(found)


def _a_day_ago(inside: int, now: datetime) -> Optional[Copy]:
    """
    The newest list that is at least a day old.  If there is none yet, the oldest one there is: then
    the limit for a day holds from the first list on.
    """
    days = _days(inside, now)
    old_enough = [each for each in days if now - each[0] >= DAY]
    for _, name in [*reversed(old_enough), *(each for each in days if each not in old_enough)]:
        try:
            return _read(inside, name)
        except NotUsed:
            continue
    return None


def _keep_for_later(inside: int, data: bytes, fetched_at: datetime, is_new_start: bool = False) -> None:
    """Keep this list if the last one that was kept is old enough, and remove what nobody compares with any more."""
    days = _days(inside, fetched_at)
    if is_new_start:
        for _, name in days:
            _remove(inside, name)
        days = []
    if not days or fetched_at - days[-1][0] >= KEEP_EVERY:
        _write(inside, f"day-{fetched_at.strftime(_TIME_IN_NAME)}.txt", data)
    past = [name for at, name in days if fetched_at - at >= DAY]
    for name in past[:-1]:
        _remove(inside, name)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _in_use(inside: int, now: datetime) -> Optional[Copy]:
    """The list that a new one is compared with.  If it is damaged, the newest earlier one."""
    for name in [LIST, *(name for _, name in reversed(_days(inside, now)))]:
        try:
            return _read(inside, name)
        except NotUsed:
            continue
    return None


def _use(inside: int, data: bytes, fetched_at: datetime, now: datetime, is_new_start: bool = False) -> None:
    _write(inside, LIST, data)
    _keep_for_later(inside, data, fetched_at, is_new_start)
    _remove(inside, REFUSED)
    _write_status(inside, now, "ok", None)


def confirm(folder: str, fingerprint: str, fetched_at: datetime, now: Optional[datetime] = None) -> None:
    """
    The server says that the list with this fingerprint is still the newest, so it gets the new time.

    Raises:
        NotUsed: Nothing was changed.
    """
    now, fetched_at = now or _now(), fetched_at.astimezone(timezone.utc).replace(microsecond=0)
    with _locked(folder) as inside:
        try:
            copy = _read(inside, LIST)
            if copy.source != CERT or copy.fingerprint != fingerprint:
                raise NotUsed(ANOTHER_FILE)         # a person accepted another one just now
            if fetched_at <= copy.fetched_at <= now:
                raise NotUsed(NOT_NEWER)
            _use(inside, _as_file(copy.names, CERT, fetched_at), fetched_at, now)
        except NotUsed as exc:
            _note(inside, now, exc.reason, None)
            raise
        except OSError as exc:
            _note(inside, now, NOT_WRITTEN, None)
            raise NotUsed(NOT_WRITTEN) from exc


def _write_marks(inside: int, fingerprint: str, fetched_at: datetime, marks: dict) -> None:
    """Without them the whole list is asked for next time, so a failure changes nothing."""
    try:
        if marks:
            _write(inside, MARKS, json.dumps({"fingerprint": fingerprint, "whole_at": fetched_at.strftime(_TIME), **marks}).encode())
        else:
            _remove(inside, MARKS)
    except (NotUsed, OSError):
        pass


def install(folder: str, raw: bytes, source: str, fetched_at: datetime, now: Optional[datetime] = None,
            marks: Optional[dict] = None) -> Copy:
    """
    Check what was downloaded and replace the list with it.  Invented lists start anew each time.
    ``marks`` are those of the server for exactly this list.

    Raises:
        NotUsed: The list in use is as it was.  Too large a change is kept in refused.txt.
    """
    now = now or _now()
    fetched_at = fetched_at.astimezone(timezone.utc).replace(microsecond=0)
    with _locked(folder) as inside:
        refused = None
        try:
            names, _ = names_in(raw)
            data = _as_file(names, source, fetched_at)
            if len(data) > MAX_BYTES + _MAX_HEADER:
                raise NotUsed(TOO_BIG)
            old = _in_use(inside, now)
            if old and old.source != source:
                raise NotUsed(OTHER_SOURCE)
            if source != INVENTED:
                if old and fetched_at <= old.fetched_at <= now:
                    raise NotUsed(NOT_NEWER)
                day = _a_day_ago(inside, now) or old
                reason = _why_refused(names, old, day, fetched_at)
                if reason:
                    refused = _numbers(names, old, day)
                    _write(inside, REFUSED, data)
                    raise NotUsed(reason)
            _use(inside, data, fetched_at, now, is_new_start=source == INVENTED)
            copy = _parse(data)
            _write_marks(inside, copy.fingerprint, fetched_at, marks or {})
        except NotUsed as exc:
            _note(inside, now, exc.reason, refused)
            raise
        except OSError as exc:
            _note(inside, now, NOT_WRITTEN, None)
            raise NotUsed(NOT_WRITTEN) from exc
    return copy


def _why_refused(names: set, old: Optional[Copy], day: Optional[Copy], fetched_at: datetime) -> Optional[str]:
    if old is None:
        return TOO_FEW if len(names) < LEAST_FIRST else None
    most_new = MOST_NEW_LATER if fetched_at - old.fetched_at > LATER else MOST_CHANGE
    if _is_too_much(old.names, names, MOST_CHANGE, most_new):
        return CHANGED_TOO_MUCH
    if _is_too_much(day.names, names, MOST_CHANGE_IN_A_DAY, MOST_CHANGE_IN_A_DAY):
        return CHANGED_IN_A_DAY
    return None


def _numbers(names: set, old: Optional[Copy], day: Optional[Copy]) -> dict:
    gone, added = _change(old.names, names) if old else (0, len(names))
    day_gone, day_added = _change(day.names, names) if day else (0, len(names))
    return {"before": len(old.names) if old else 0, "now": len(names), "gone": gone, "added": added,
            "day_gone": day_gone, "day_added": day_added}


def _note(inside: int, now: datetime, result: str, refused: Optional[dict]) -> None:
    """A failure to write this down changes nothing.  Numbers of a refused list stay as long as the list does."""
    try:
        if refused is None and _exists(inside, REFUSED):
            try:
                refused = json.loads(_read_bytes(inside, STATUS, _MAX_STATUS)).get("refused")
            except (NotUsed, ValueError, AttributeError):
                pass
        _write_status(inside, now, result, refused)
    except (NotUsed, OSError):
        pass


def _exists(inside: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=inside, follow_symlinks=False)
    except OSError:
        return False
    return True


def note_failure(folder: str, reason: str) -> None:
    """A download that did not even get here."""
    try:
        with _locked(folder) as inside:
            _note(inside, _now(), reason, None)
    except NotUsed:
        pass


# --- A change that a person accepts --------------------------------------------------------------

class Refusal(NamedTuple):
    fingerprint: str
    fetched_at: datetime
    numbers: dict


def refusal(folder: str) -> Optional[Refusal]:
    """
    The refused list in numbers, counted from the files as they are now.  None if there is none.

    Raises:
        NotUsed
    """
    with _opened(folder) as inside:
        if not _exists(inside, REFUSED):
            return None
        now, copy = _now(), _read(inside, REFUSED)
        old = _in_use(inside, now)
        return Refusal(copy.fingerprint, copy.fetched_at, _numbers(copy.names, old, _a_day_ago(inside, now) or old))


def accept(folder: str, fingerprint: str, count: int, now: Optional[datetime] = None) -> Copy:
    """
    Use the refused list after all, if it still is the one with this fingerprint and number of names.
    Both limits count from it from now on.  It keeps the time of its download.

    Raises:
        NotUsed
    """
    now = now or _now()
    with _locked(folder) as inside:
        try:
            data = _read_bytes(inside, REFUSED, MAX_BYTES + _MAX_HEADER)
        except NotUsed as exc:
            raise NotUsed(NOTHING_REFUSED if exc.reason == MISSING else exc.reason) from exc
        copy = _parse(data)
        if copy.fingerprint != fingerprint or len(copy.names) != count:
            raise NotUsed(ANOTHER_FILE)
        try:
            old = _read(inside, LIST)
        except NotUsed:
            old = None
        if old and old.source != copy.source:
            raise NotUsed(OTHER_SOURCE)
        if old and copy.fetched_at <= old.fetched_at <= now:
            raise NotUsed(NOT_NEWER)
        # In this order a stop halfway is on the strict side: then the old comparison still counts
        try:
            _write(inside, LIST, data)
            _keep_for_later(inside, data, copy.fetched_at, is_new_start=True)
            _remove(inside, REFUSED)
            _write_status(inside, now, "accepted", None)
        except OSError as exc:
            raise NotUsed(NOT_WRITTEN) from exc
    return copy


def seconds_old(copy: Copy, now: Optional[float] = None) -> float:
    """Below 0 for a list from the future."""
    return (time.time() if now is None else now) - copy.fetched_at.timestamp()
