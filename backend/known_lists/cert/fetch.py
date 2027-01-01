"""
backend/known_lists/cert/fetch.py
=================================
Downloads the list.  Standard library only: it runs as a user of its own, without the settings, the
keys, the database or any link of a person.

It is locked: HAS_JOB is False until stage 4 brings the job that runs it.  So far it has only talked
to servers on the same computer, in the tests.

One fixed address over https, no redirects, nothing but status 200 with plain, uncompressed text of
a known length, or sent in pieces with a proper end.  The address and the format are from
https://hole.cert.pl/schema/certpl_lista_ostrzezen_api_v2.pdf
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from typing import Callable, Optional

from backend.known_lists.cert import list_file
from backend.known_lists.cert.list_file import MAX_BYTES, NotUsed

# Set to True together with the job of stage 4, and never before: see docs/known_lists.md
HAS_JOB = False

HOST, PATH = "hole.cert.pl", "/domains/v2/domains.txt"
QUIET_SECONDS = 10.0            # without any data
TOTAL_SECONDS = 60.0
MOST_CLOCK_DIFFERENCE = 600.0

LOCKED, UNREACHABLE, SLOW, REDIRECT, STATUS, TYPE, COMPRESSED, NO_LENGTH, CUT_OFF, CLOCK = (
    "locked", "unreachable", "slow", "redirect", "bad-status", "bad-type", "compressed", "no-length", "cut-off", "wrong-clock")


def _connect(seconds: float) -> HTTPConnection:
    return HTTPSConnection(HOST, 443, timeout=seconds, context=ssl.create_default_context())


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
    try:
        at_server = parsedate_to_datetime(response.headers["Date"]).replace(tzinfo=timezone.utc).timestamp()     # always GMT
    except (TypeError, ValueError, OverflowError) as exc:
        raise NotUsed(CLOCK) from exc
    if abs(now - at_server) > MOST_CLOCK_DIFFERENCE:
        raise NotUsed(CLOCK)
    if response.chunked:
        return None
    if response.length is None:
        raise NotUsed(NO_LENGTH)        # nobody could tell whether the end is missing
    if response.length > MAX_BYTES:
        raise NotUsed(list_file.TOO_BIG)
    return response.length


def download(connect: Optional[Callable[[float], HTTPConnection]] = None) -> tuple[bytes, datetime]:
    """
    ``(what came, when we began)``

    Args:
        connect: For tests.  Without it the real address is used, and that is locked.

    Raises:
        NotUsed
    """
    if connect is None:
        if not HAS_JOB:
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
        connection.request("GET", PATH, headers={"Accept": "text/plain", "Accept-Encoding": "identity", "User-Agent": "list-download/1"})
        response = connection.getresponse()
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
        return b"".join(parts), began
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
    try:
        raw, began = download(connect)
    except NotUsed as exc:
        list_file.note_failure(folder, exc.reason)
        return exc.reason
    try:
        list_file.install(folder, raw, list_file.CERT, began)
    except NotUsed as exc:
        return exc.reason
    return "ok"
