"""
backend/known_lists/wording.py
==============================
What the pages and the API say about the Google check.

Rules of Google that hold here (https://docs.cloud.google.com/web-risk/docs/user-warnings):
  * A warning says "suspected", "possibly" or "may".  It never claims to be certain.
  * It has the line "Advisory provided by Google", with a link, and a link to learn more.
  * It is shown only while Google's answer is in date.
  * That line never stands beside something that is not from Google.  So answers of the stand-in
    have a wording of their own, with a label and without that line.
  * The title and the main sentence of the result are in on_a_list.py.  Here is Google's own part.

"No match" is not shown until Google has said that it may be, see switch.py.  Until then these get
one and the same wording, so that nobody can tell from it whether Google was asked:
no match, a link that was not sent, and a limit that was reached.
"""

from __future__ import annotations

from typing import Iterable, Optional

from backend.known_lists.google import DECEPTIVE, KINDS, MALWARE, UNWANTED
from backend.known_lists.on_a_list import BROWSER, OTHER
from config.product import PRODUCT_NAME

TEST_LABEL = "Test result, not from Google"
CREDIT = {"text": "Advisory provided by Google", "url": "https://docs.cloud.google.com/web-risk/docs/advisory"}
_REPORT = {"text": "Report a mistake to Google", "url": "https://www.google.com/safebrowsing/report_error/?hl=en"}

# kind -> (title, text, link to learn more)
_WARNINGS = {
    DECEPTIVE: ("Suspected deceptive site",
                "Google lists this link, or the site it's on, as possibly unsafe. Attackers there may trick you into "
                "giving away passwords or card details.",
                {"text": "Learn about phishing", "url": "https://www.antiphishing.org/"}),
    MALWARE: ("Suspected harmful site",
              "Google lists this link, or the site it's on, as possibly unsafe. It may contain code that could harm "
              "your device.",
              {"text": "Learn about harmful sites",
               "url": "https://developers.google.com/search/docs/advanced/security/malware"}),
    UNWANTED: ("This site may contain harmful programs",
               "Google lists this link, or the site it's on, as possibly unsafe. Attackers there may try to trick you "
               "into installing programs that you don't want.",
               {"text": "Learn about unwanted software",
                "url": "https://www.google.com/about/company/unwanted-software-policy.html"}),
}
_TEST_WARNINGS = {
    DECEPTIVE: "as a suspected deceptive site", MALWARE: "as a suspected harmful site",
    UNWANTED: "as a site that may contain harmful programs"}

CAN_BE_WRONG = "The list can be wrong or out of date."
NOTHING = "There is no Google warning to show. That doesn't mean the link is safe."
NO_MATCH = "Not on Google's lists. That doesn't show that the link is safe."
CUT = "We asked about the site and folder only."
NOT_SAVED = "We don't save Google's answers. Check the link again to ask Google."
ENDED = "Check it again to ask Google."
SLOW = "Google didn't answer in time. That says nothing about the link."
FAILED = "We couldn't ask Google this time. That says nothing about the link."
OVER = {"site": "This month's Google checks are used up. Our own checks still ran.",
        "account": "Your Google checks for this month are used up. Our own checks still ran."}
NOT_CHECKED = {
    "not-chosen": "We didn't ask Google, because you haven't chosen yet whether we may.",
    "declined": f"We didn't ask Google, because you chose “{PRODUCT_NAME} only”.",
    "not-this-time": "We checked this link without Google.",
    "token": "Links that are checked with a token aren't sent to Google.",
    "no-link": "Links inside a message aren't sent to Google.",
}
NOT_SENT = {
    "short-link": "This is a short link, so we didn't ask Google.",
    "private": "This is a private or internal address, so we didn't ask Google.",
    "no-address": "We found no public internet address for this site, so we didn't ask Google.",
    "code-in-name": "The site's name holds a long code that may be private, so we didn't ask Google.",
    "only-service": "Without the private part of this link only the name of a shared service is left, so we didn't ask Google.",
    "no-web-link": "This isn't a web link, so we didn't ask Google.",
    "unreadable": "We can't read this address safely, so we didn't ask Google.",
}
TEST = {
    "slow": "The stand-in gave no answer in time. That says nothing about the link.",
    "failed": "The stand-in gave no usable answer. That says nothing about the link.",
    "no_match": "The stand-in has no warning for this link. That doesn't show that the link is safe.",
    "ended": "Check it again to ask the stand-in.",
    "not_saved": "Answers of the stand-in aren't saved. Check the link again to ask it.",
}


def _say(state: str, text: str, is_test: bool, reason: Optional[str] = None, **more) -> dict:
    """Always the same fields, so that nobody can tell two cases apart by what is missing."""
    return {"state": state, "reason": reason, "is_test": is_test, "label": TEST_LABEL if is_test else None,
            "title": None, "text": text, "kinds": [], "links": [], "expires_at": None, "expires_in": None,
            "not_sent": [], "reaches": None, **more}


def warning(kinds: Iterable[str], is_test: bool, expires_at: str, expires_in: int, browser_site: Optional[str] = None,
            other_site: Optional[str] = None) -> dict:
    """
    A match.  If programs do not agree on where the link goes, it says which place it is about.

    Args:
        browser_site: Set if there are two such places and Google has the one that a browser opens.
        other_site:   Set if Google has the one that only other programs open.
    """
    kinds = [kind for kind in KINDS if kind in kinds]
    kinds.sort(key=(DECEPTIVE, MALWARE, UNWANTED).index)
    if browser_site and other_site:
        about = f" This is about {browser_site}, which a browser opens, and {other_site}, which some programs open instead."
    elif browser_site:
        about = f" This is about {browser_site}, which is what a browser opens."
    else:
        about = f" This is about {other_site}, which some programs open instead of what a browser opens." if other_site else ""
    if is_test:
        listed = " and ".join(_TEST_WARNINGS[kind] for kind in kinds)
        title, links = TEST_LABEL, []
        text = f"The stand-in for the Google check answers as if this link were on a list, {listed}. Nothing was sent to Google."
    else:
        title = _WARNINGS[kinds[0]][0]
        first, *others = (_WARNINGS[kind][1] for kind in kinds)
        text = " ".join([first, *(other.partition(". ")[2] for other in others), CAN_BE_WRONG])
        links = [CREDIT, *(_WARNINGS[kind][2] for kind in kinds), *([_REPORT] if DECEPTIVE in kinds else [])]
    return _say("match", text + about, is_test, title=title, kinds=kinds, links=links,
                expires_at=expires_at, expires_in=expires_in,
                reaches=OTHER if other_site and not browser_site else BROWSER)


def nothing_to_show(is_test: bool) -> dict:
    return _say("nothing_to_show", NOTHING, is_test)


def no_match(is_test: bool, is_cut: bool) -> dict:
    text = TEST["no_match"] if is_test else NO_MATCH
    return _say("no_match", f"{text} {CUT}" if is_cut and not is_test else text, is_test)


def no_answer(state: str, is_test: bool) -> dict:
    """``state`` is "slow" or "failed"."""
    return _say(state, TEST[state] if is_test else {"slow": SLOW, "failed": FAILED}[state], is_test)


def over_limit(whose: str, is_test: bool) -> dict:
    return _say("over_limit", OVER[whose], is_test, whose)


def not_checked(reason: str, is_test: bool) -> dict:
    return _say("not_checked", (NOT_CHECKED | NOT_SENT)[reason], is_test, reason)


def ended(is_test: bool) -> str:
    """What takes the place of a warning on an open page."""
    return TEST["ended"] if is_test else ENDED


def not_saved(is_test: bool) -> dict:
    return _say("not_saved", TEST["not_saved"] if is_test else NOT_SAVED, is_test)
