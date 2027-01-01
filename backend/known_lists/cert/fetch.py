"""
backend/known_lists/cert/fetch.py
=================================
Downloads the list.  Standard library only: it runs as a user of its own, without the settings, the
keys, the database or any link of a person.

It asks the real address only as the user JOB_USER, which exists only on a server where
"tabbas cert-list start" made it, see deploy/cert-list.sh.  For everybody else it is locked, so a test
or a run by mistake on another computer downloads nothing.

One fixed address over https, no redirects, nothing but status 200 with plain, uncompressed text of
a known length, or sent in pieces with a proper end.  The address and the format are from
https://hole.cert.pl/schema/certpl_lista_ostrzezen_api_v2.pdf

If the server marked the list in use (ETag or Last-Modified), we ask whether it changed.  "Unchanged"
(304) renews the time of our copy.  Once a day the whole list is asked for in any case, so that a
server that always says "unchanged" can't keep an old copy alive.
"""

from __future__ import annotations

import os
import pwd
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from typing import Callable, Mapping, NamedTuple, Optional

from backend.known_lists.cert import list_file
from backend.known_lists.cert.list_file import MAX_BYTES, NotUsed

JOB_USER = "tabbas-cert"

HOST, PATH = "hole.cert.pl", "/domains/v2/domains.txt"
QUIET_SECONDS = 10.0            # without any data
TOTAL_SECONDS = 60.0
MOST_CLOCK_DIFFERENCE = 600.0

MOST_MARK = 200                 # characters of an ETag

LOCKED, UNREACHABLE, SLOW, REDIRECT, STATUS, TYPE, COMPRESSED, NO_LENGTH, CUT_OFF, CLOCK = (
    "locked", "unreachable", "slow", "redirect", "bad-status", "bad-type", "compressed", "no-length", "cut-off", "wrong-clock")

_ETAG_RE = re.compile(r'(?:W/)?"[\x21\x23-\x7e]*"')


class Answer(NamedTuple):
    raw: Optional[bytes]            # None: the list in use is unchanged
    began: datetime
    marks: dict                     # what to ask with next time: {"etag": ..., "last_modified": ...}
    is_length_stated: bool

    def __repr__(self) -> str:
        return f"<Answer bytes={None if self.raw is None else len(self.raw)}>"


def _user_id() -> Optional[int]:
    try:
        return pwd.getpwnam(JOB_USER).pw_uid
    except KeyError:
        return None


def is_installed(folder: str) -> bool:
    """The folder belongs to the user of the job, and whoever asks can't write there."""
    try:
        about = os.stat(folder, follow_symlinks=False)
    except (OSError, ValueError):
        return False
    return about.st_uid == _user_id() and not os.access(folder, os.W_OK)


def _connect(seconds: float) -> HTTPConnection:
    return HTTPSConnection(HOST, 443, timeout=seconds, context=ssl.create_default_context())


def _check_clock(response, now: float) -> None:
    try:
        at_server = parsedate_to_datetime(response.headers["Date"]).replace(tzinfo=timezone.utc).timestamp()     # always GMT
    except (TypeError, ValueError, OverflowError) as exc:
        raise NotUsed(CLOCK) from exc
    if abs(now - at_server) > MOST_CLOCK_DIFFERENCE:
        raise NotUsed(CLOCK)


def _check_answer(response, now: float) -> Optional[int]:
    """The stated length, None if it comes in pieces."""
    if 300 <= response.status < 400:
        raise NotUsed(REDIRECT)
    if response.status != 200:
        raise NotUsed(STATUS)
    if response.headers.get_content_type() != "text/plain" or "Content-Type" not in response.headers:
        raise NotUsed(TYPE)
    if response.headers.get("Content-Encoding", "identity").strip().lower() != "identity":
        raise NotUsed(COMPRESSED)
    _check_clock(response, now)
    if response.chunked:
        return None
    if response.length is None:
        raise NotUsed(NO_LENGTH)        # nobody could tell whether the end is missing
    if response.length > MAX_BYTES:
        raise NotUsed(list_file.TOO_BIG)
    return response.length


def _marks_of(headers: Mapping[str, str]) -> dict:
    """What can be sent back as it is.  Anything unusual is left out."""
    etag, changed = headers.get("ETag") or "", headers.get("Last-Modified") or ""
    marks = {}
    if len(etag) <= MOST_MARK and _ETAG_RE.fullmatch(etag):
        marks["etag"] = etag
    try:
        if len(changed) <= 40 and changed.isascii() and changed.isprintable() and parsedate_to_datetime(changed):
            marks["last_modified"] = changed
    except (TypeError, ValueError, OverflowError):
        pass
    return marks


def _question(marks: Mapping[str, str]) -> dict:
    headers = {"Accept": "text/plain", "Accept-Encoding": "identity", "User-Agent": "list-download/1"}
    marks = _marks_of({"ETag": marks.get("etag"), "Last-Modified": marks.get("last_modified")})     # they were in a file
    if "etag" in marks:
        headers["If-None-Match"] = marks["etag"]
    if "last_modified" in marks:
        headers["If-Modified-Since"] = marks["last_modified"]
    return headers


def download(connect: Optional[Callable[[float], HTTPConnection]] = None, marks: Optional[Mapping[str, str]] = None) -> Answer:
    """
    Args:
        connect: For tests.  Without it the real address is used, and only the job may do that.
        marks:   Of the list in use, to ask whether it changed.

    Raises:
        NotUsed
    """
    if connect is None:
        if os.geteuid() != _user_id():
            raise NotUsed(LOCKED)
        connect = _connect
    began, end = datetime.now(timezone.utc), time.monotonic() + TOTAL_SECONDS
    connection, is_over = connect(QUIET_SECONDS), threading.Event()

    def stop() -> None:
        """A server that sends a byte now and then must not hold us up."""
        is_over.set()
        try:
            connection.sock.shutdown(socket.SHUT_RDWR)
        except (AttributeError, OSError):
            pass

    timer = threading.Timer(TOTAL_SECONDS, stop)
    timer.daemon = True
    timer.start()
    try:
        question = _question(marks or {})
        connection.request("GET", PATH, headers=question)
        response = connection.getresponse()
        if response.status == 304 and ("If-None-Match" in question or "If-Modified-Since" in question):
            _check_clock(response, time.time())
            return Answer(None, began, dict(marks or {}), False)
        length = _check_answer(response, time.time())
        parts, size = [], 0
        while part := response.read1(64 * 1024):
            parts.append(part)
            size += len(part)
            if size > MAX_BYTES:
                raise NotUsed(list_file.TOO_BIG)
            if time.monotonic() > end:
                raise NotUsed(SLOW)
        if is_over.is_set():
            raise NotUsed(SLOW)
        if length is not None and size != length:
            raise NotUsed(CUT_OFF)
        return Answer(b"".join(parts), began, _marks_of(response.headers), length is not None)
    except NotUsed as exc:
        raise NotUsed(SLOW if is_over.is_set() else exc.reason) from exc     # stop() can cut an answer anywhere
    except TimeoutError as exc:
        raise NotUsed(SLOW) from exc
    except HTTPException as exc:
        raise NotUsed(SLOW if is_over.is_set() else CUT_OFF) from exc
    except (OSError, ValueError) as exc:
        raise NotUsed(SLOW if is_over.is_set() else UNREACHABLE) from exc
    finally:
        timer.cancel()
        connection.close()


def run(folder: str, connect: Optional[Callable[[float], HTTPConnection]] = None) -> str:
    """One try.  "ok", or the word for what went wrong, which is also in status.json."""
    fingerprint, marks = list_file.read_marks(folder)
    try:
        answer = download(connect, marks)
    except NotUsed as exc:
        list_file.note_failure(folder, exc.reason)
        return exc.reason
    try:
        if answer.raw is None:
            list_file.confirm(folder, fingerprint, answer.began)
        else:
            list_file.install(folder, answer.raw, list_file.CERT, answer.began, marks=answer.marks)
    except NotUsed as exc:
        return exc.reason
    return "ok"
