"""
backend/known_lists/google.py
=============================
The call to Google Web Risk, method Lookup.  One address, one answer.

Only "uris:search" is ever called.  The key travels in a header and never in the address.  There
is no redirect, no proxy from the environment and no second try.  Errors carry one of the words
below and nothing else, because the message of a library can quote the address.

Called by keeper.py only, after the call was counted.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import threading
from datetime import datetime, timezone
from typing import Any, Callable, NamedTuple, Optional
from urllib.parse import urlencode

HOST = "webrisk.googleapis.com"
PATH = "/v1/uris:search"
MALWARE, DECEPTIVE, UNWANTED = KINDS = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")
MAX_BYTES = 64_000

# What can go wrong with a call
SLOW, UNREACHABLE, KEY_REFUSED, TOO_MANY, UNREADABLE = FAILURES = (
    "slow", "unreachable", "key-refused", "too-many", "unreadable")


class CallFailed(Exception):
    """No usable answer.  This says nothing about the link."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


class Match(NamedTuple):
    kinds: tuple[str, ...]
    expires_at: datetime            # may not be used from then on


_TIME_RE = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?(Z|[+-]\d\d:\d\d)")


def _time(text: Any) -> datetime:
    """RFC 3339, with up to nine digits behind the seconds."""
    match = _TIME_RE.fullmatch(text) if isinstance(text, str) else None
    if not match:
        raise CallFailed(UNREADABLE)
    try:
        return datetime.fromisoformat(match.group(1) + match.group(2).replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise CallFailed(UNREADABLE) from None


def read_answer(data: bytes) -> Optional[Match]:
    """
    None if the address is on no list.

    Raises:
        CallFailed: If this is no answer that we know, or a match that is out of date already.
    """
    try:
        answer = json.loads(data)
    except (ValueError, RecursionError):
        raise CallFailed(UNREADABLE) from None
    if answer == {}:
        return None
    threat = answer.get("threat") if isinstance(answer, dict) else None
    named = threat.get("threatTypes") if isinstance(threat, dict) else None
    kinds = tuple(kind for kind in KINDS if kind in named) if isinstance(named, list) else ()
    if not kinds:
        raise CallFailed(UNREADABLE)
    expires_at = _time(threat.get("expireTime"))
    if expires_at <= datetime.now(timezone.utc):
        raise CallFailed(UNREADABLE)
    return Match(kinds, expires_at)


def _connection(seconds: float) -> http.client.HTTPConnection:
    return http.client.HTTPSConnection(HOST, timeout=seconds)


class Google:
    def __init__(self, key: str, connect: Callable[[float], http.client.HTTPConnection] = _connection) -> None:
        self._key = key
        self._connect = connect         # tests put a server of this computer here

    def __repr__(self) -> str:
        return "<Google>"

    def __call__(self, address: str, seconds: float) -> Optional[Match]:
        """
        Raises:
            CallFailed: Whatever went wrong.
        """
        failure, match = UNREACHABLE, None
        connection = self._connect(seconds)
        # The time-out of a socket is for each step, so a slow drip would never run into it
        is_over = threading.Event()

        def stop() -> None:
            is_over.set()
            try:
                connection.sock.shutdown(socket.SHUT_RDWR)
            except Exception:  # noqa: BLE001 - not connected yet, or not any more
                pass

        timer = threading.Timer(seconds, stop)
        timer.daemon = True
        timer.start()
        try:
            query = urlencode([("threatTypes", kind) for kind in KINDS] + [("uri", address)])
            connection.request("GET", f"{PATH}?{query}", headers={"X-Goog-Api-Key": self._key, "Accept": "application/json"})
            response = connection.getresponse()
            data = response.read(MAX_BYTES + 1)
            failure = self._failure(response.status, data)
            if failure is None:
                match = read_answer(data)
        except CallFailed as exc:
            failure = exc.kind
        except (TimeoutError, socket.timeout):
            failure = SLOW
        except Exception:  # noqa: BLE001 - its message can hold the address, so it goes no further
            failure = UNREACHABLE
        finally:
            timer.cancel()
            connection.close()
        if match is None and failure is not None:
            # Outside of the except block, so that nobody finds the first error in this one
            raise CallFailed(SLOW if is_over.is_set() else failure)
        return match

    @staticmethod
    def _failure(status: int, data: bytes) -> Optional[str]:
        if status == 200:
            return None if len(data) <= MAX_BYTES else UNREADABLE
        if status in (401, 403) or (status == 400 and b"API_KEY_INVALID" in data):
            return KEY_REFUSED
        if status == 429:
            return TOO_MANY
        if status in (408, 504):
            return SLOW
        return UNREACHABLE if status >= 500 else UNREADABLE
