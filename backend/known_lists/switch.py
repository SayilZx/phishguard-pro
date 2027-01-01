"""
backend/known_lists/switch.py
=============================
The settings of the Google check.

They are apart from config/settings.py, because a mistake in them may only turn this check off:
the app starts and every normal check works.  The admin site does not read them.  It learns
from the table known_list_state what is wrong, as one of the words in PROBLEMS.  The key is
never written, logged or shown, not even a part of it.

    GOOGLE_WEB_RISK                  off (default) | stand-in | on
    GOOGLE_WEB_RISK_KEY              needed for "on"
    GOOGLE_WEB_RISK_MONTHLY_LIMIT    calls in a month for the whole site, 100 to 45000
    GOOGLE_WEB_RISK_ACCOUNT_LIMIT    calls in a month for one account, 1 to 1000
    GOOGLE_WEB_RISK_SHOW_NO_MATCH    off (default) | on.  Keep it off until Google has said
                                     that "no match" may be shown.

Production refuses "stand-in", and it refuses "on" until the service of stage 4 holds the key.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Mapping, Optional

from config.settings import settings

OFF, STAND_IN, ON = "off", "stand-in", "on"
MONTHLY_LIMIT, ACCOUNT_LIMIT = 40_000, 300

# Set to True together with the service of stage 4, and never before: see docs/known_lists.md
HAS_SERVICE = False

# What can be wrong.  The words for it are in admin/templates/overview.html
NEEDS_SERVICE, STAND_IN_LIVE, NO_KEY, BAD_KEY, BAD_MODE, BAD_MONTHLY, BAD_ACCOUNT, BAD_SHOW, KEY_REFUSED, BROKEN = PROBLEMS = (
    "needs-service", "stand-in-live", "no-key", "bad-key", "bad-mode", "bad-monthly-limit", "bad-account-limit",
    "bad-show-no-match", "key-refused", "broken")

_KEY_RE = re.compile(r"[A-Za-z0-9._-]{30,300}")


@dataclass(frozen=True)
class Switch:
    mode: str = OFF                         # what is in use: OFF if anything is wrong
    problem: Optional[str] = None           # one of PROBLEMS
    key: str = field(default="", repr=False)
    monthly_limit: int = MONTHLY_LIMIT
    account_limit: int = ACCOUNT_LIMIT
    show_no_match: bool = False

    @property
    def is_active(self) -> bool:
        return self.mode != OFF

    @property
    def is_test(self) -> bool:
        return self.mode == STAND_IN


def _number(text: str, standard: int, least: int, most: int) -> Optional[int]:
    if not text:
        return standard
    if not re.fullmatch(r"[0-9]{1,6}", text) or not least <= int(text) <= most:
        return None
    return int(text)


def read_switch(environment: Optional[Mapping[str, str]] = None, is_production: Optional[bool] = None) -> Switch:
    """Never raises, and never names a value that somebody set."""
    env = os.environ if environment is None else environment
    live = settings.is_production if is_production is None else is_production

    def value(name: str) -> str:
        return (env.get(name) or "").strip()

    mode = value("GOOGLE_WEB_RISK").lower() or OFF
    if mode == OFF:
        return Switch()
    if mode not in (STAND_IN, ON):
        return Switch(problem=BAD_MODE)
    if live and mode == STAND_IN:
        return Switch(problem=STAND_IN_LIVE)
    if live and not HAS_SERVICE:
        return Switch(problem=NEEDS_SERVICE)
    key = value("GOOGLE_WEB_RISK_KEY") if mode == ON else ""
    if mode == ON and not key:
        return Switch(problem=NO_KEY)
    if mode == ON and not _KEY_RE.fullmatch(key):
        return Switch(problem=BAD_KEY)
    monthly = _number(value("GOOGLE_WEB_RISK_MONTHLY_LIMIT"), MONTHLY_LIMIT, 100, 45_000)
    if monthly is None:
        return Switch(problem=BAD_MONTHLY)
    account = _number(value("GOOGLE_WEB_RISK_ACCOUNT_LIMIT"), ACCOUNT_LIMIT, 1, 1_000)
    if account is None:
        return Switch(problem=BAD_ACCOUNT)
    shows = value("GOOGLE_WEB_RISK_SHOW_NO_MATCH").lower() or OFF
    if shows not in (OFF, ON):
        return Switch(problem=BAD_SHOW)
    return Switch(mode, None, key, monthly, account, shows == ON)
