"""
backend/known_lists/cert/switch.py
==================================
The settings of the CERT Polska Warning List.  A mistake in them turns this list off and nothing
else.  They have nothing to do with those of the Google check.

    CERT_WARNING_LIST           off (default) | stand-in | on
    CERT_WARNING_LIST_FOLDER    the full path of the folder with the list, see list_file.py

"stand-in" uses only a list of invented entries, and production refuses it.  "on" uses only a real
list, and only on a server where the download job is installed: the folder has to belong to the user
of that job, and the public site must not be able to write there.  There "tabbas cert-list on" sets
both lines, and only if a list in date is there, see deploy/cert-list.sh.
"""

from __future__ import annotations

import os
from typing import Mapping, NamedTuple, Optional

from backend.known_lists.cert import fetch
from backend.known_lists.cert.list_file import CERT, INVENTED
from config.settings import settings

OFF, STAND_IN, ON = "off", "stand-in", "on"

# What can be wrong.  The words for it are in admin/templates/overview.html
NEEDS_JOB, STAND_IN_LIVE, BAD_MODE, BAD_FOLDER, MISSING, TOO_OLD, BAD_FILE, WRONG_LIST, REFUSED, BROKEN = PROBLEMS = (
    "needs-job", "stand-in-live", "bad-mode", "bad-folder", "missing", "too-old", "bad-file", "wrong-list", "refused", "broken")


class Switch(NamedTuple):
    mode: str = OFF                     # what is in use: OFF if anything is wrong
    problem: Optional[str] = None       # one of PROBLEMS
    folder: str = ""

    @property
    def is_active(self) -> bool:
        return self.mode != OFF

    @property
    def is_test(self) -> bool:
        return self.mode == STAND_IN

    @property
    def source(self) -> str:
        """The only kind of list that may be used."""
        return INVENTED if self.is_test else CERT


def read_switch(environment: Optional[Mapping[str, str]] = None, is_production: Optional[bool] = None) -> Switch:
    """Never raises, and never names a value that somebody set."""
    env = os.environ if environment is None else environment
    live = settings.is_production if is_production is None else is_production
    mode = (env.get("CERT_WARNING_LIST") or "").strip().lower() or OFF
    folder = (env.get("CERT_WARNING_LIST_FOLDER") or "").strip()
    if mode == OFF:
        return Switch()
    if mode not in (STAND_IN, ON):
        return Switch(problem=BAD_MODE)
    if mode == STAND_IN and live:
        return Switch(problem=STAND_IN_LIVE)
    if not os.path.isabs(folder):
        return Switch(problem=BAD_FOLDER)
    if mode == ON and not fetch.is_installed(folder):
        return Switch(problem=NEEDS_JOB)
    return Switch(mode, None, folder)
