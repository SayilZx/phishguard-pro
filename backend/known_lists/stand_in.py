"""
backend/known_lists/stand_in.py
===============================
Answers in place of Google, for development and tests.  It sends nothing anywhere, and production
refuses it.  Whatever it says is shown as "Test result, not from Google".

The name of an invented site decides the answer:

    deceptive.example, malware.example, unwanted.example    a match for an hour
    short.example                                           a match for 20 seconds
    slow.example                                            no answer in time
    broken.example                                          a failure

A name in front, such as www.deceptive.example, changes nothing.  Every other site is on no list.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from backend.known_lists.google import DECEPTIVE, MALWARE, SLOW, UNREACHABLE, UNWANTED, CallFailed, Match
from backend.utils.helpers import extract_hostname

_MATCHES = {"deceptive": (DECEPTIVE, 3600), "malware": (MALWARE, 3600), "unwanted": (UNWANTED, 3600),
            "short": (DECEPTIVE, 20)}


def is_invented(host: str) -> bool:
    """True for names that nobody can have, so there is no address to look up."""
    return host.endswith(".example")


def stand_in(address: str, seconds: float) -> Optional[Match]:
    labels = extract_hostname(address).split(".")
    name = labels[-2] if labels[-1] == "example" and len(labels) > 1 else ""
    if name == "slow":
        time.sleep(max(0.0, seconds))
        raise CallFailed(SLOW)
    if name == "broken":
        raise CallFailed(UNREACHABLE)
    if name not in _MATCHES:
        return None
    kind, life = _MATCHES[name]
    return Match((kind,), datetime.now(timezone.utc) + timedelta(seconds=life))
