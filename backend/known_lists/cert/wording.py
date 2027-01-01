"""
backend/known_lists/cert/wording.py
===================================
What the pages and the API say about the CERT Polska Warning List.

  * A match never says that somebody is a criminal, and that the list can be wrong stands beside it.
  * Anything else never sounds like "safe".
  * Nothing sounds as if CERT Polska worked with us or approved of us.
  * Invented entries always carry TEST_LABEL, and never the name of the real list, its link or NOT_TOGETHER.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

LIST_NAME = "CERT Polska Warning List"
TEST_LABEL = "Test result, not from CERT Polska"
ABOUT = {"text": "About the list", "url": "https://cert.pl/en/warning-list/"}
NOT_TOGETHER = "Tabbas isn't connected with or endorsed by CERT Polska."

TITLE, TITLE_IN_MESSAGE = "This site is on a warning list", "A link in this message is on a warning list"
_MONTHS = ("January February March April May June July August September October November December").split()

AGAIN = "Looked up again when you opened your scans. It may have been different when you checked."
ON_NOW = "On the list now. We don't know whether it was when you checked."
SHORTENED = "We save only the first 1,000 characters of a message, so links after that weren't looked up again."
NO_LINK = "There was no web link to look up."


def _lists(is_test: bool) -> tuple[str, str]:
    """``(the list, our copy of it)``"""
    return ("our invented test list", "our invented test list") if is_test else (
        f"the {LIST_NAME}", f"our copy of the {LIST_NAME}")


def when(at: datetime) -> str:
    """``1 January 2027, 14:05 UTC``"""
    return f"{at.day} {_MONTHS[at.month - 1]} {at.year}, {at:%H:%M} UTC"


def _say(state: str, text: str, is_test: bool, reason: Optional[str] = None, **more) -> dict:
    """Always the same fields."""
    return {"state": state, "reason": reason, "is_test": is_test, "label": TEST_LABEL if is_test else None,
            "title": None, "text": text, "note": None, "site": None, "entry": None, "list_from": None,
            "link": None, "small_print": None, **more}


def match(site: str, entry: str, list_from: datetime, is_test: bool, *, instead_of: Optional[str] = None,
          in_message: bool = False, others: int = 0) -> dict:
    """
    Args:
        entry:      The name on the list: the site itself, or a name above it.
        instead_of: What a browser opens, if only other programs open this site.
        others:     How many more sites of the message are on the list.
    """
    the_list, _ = _lists(is_test)
    where = f"is on {the_list}" if site == entry else f"is under {entry}, which is on {the_list}"
    copy = f"dated {when(list_from)}" if is_test else f"in our copy from {when(list_from)}"
    text = f"{site} {where}, {copy}. The list can be wrong or out of date."
    if instead_of:
        text += f" This is about {site}, which some programs open instead of {instead_of}."
    if others:
        text += f" {others} more {'site' if others == 1 else 'sites'} in this message {'is' if others == 1 else 'are'} on it too."
    title = TITLE_IN_MESSAGE if in_message else TITLE
    return _say("match", text, is_test, title=f"Test: {title[0].lower()}{title[1:]}" if is_test else title, site=site,
                entry=entry, list_from=list_from.isoformat(), link=None if is_test else ABOUT,
                small_print=None if is_test else NOT_TOGETHER)


def no_match(list_from: datetime, is_test: bool, is_history: bool = False) -> dict:
    _, copy = _lists(is_test)
    return _say("no_match", f"Not in {copy} now. We don't save whether it was before, and this doesn't show that the link is safe."
                if is_history else f"Not found in {copy}. That doesn't show that the link is safe.",
                is_test, list_from=list_from.isoformat())


def no_link(is_test: bool) -> dict:
    return _say("not_checked", NO_LINK, is_test, "no-link")


def unavailable(reason: str, is_test: bool) -> dict:
    """``reason`` is "too-old", "missing" or "failed"."""
    _, copy = _lists(is_test)
    text = {"too-old": f"{copy[0].upper()}{copy[1:]} is too old, so we didn't use it.",
            "missing": "We have no usable test list right now." if is_test else f"We have no usable copy of the {LIST_NAME} right now.",
            "failed": f"We couldn't look in {copy} this time."}[reason]
    return _say("unavailable", f"{text} That says nothing about the link.", is_test, reason)


def in_history(result: dict, is_shortened: bool = False) -> dict:
    notes = [AGAIN, *([ON_NOW] if result["state"] == "match" else []), *([SHORTENED] if is_shortened else [])]
    return {**result, "note": " ".join(notes)}
