"""
backend/known_lists/on_a_list.py
================================
The title and the main sentence of a result while a list of somebody else has the link.  They are the
``guidance`` of the answer, with the code ON_A_LIST, so that the API and the pages say the same.

Our own check comes first, then the list:

  * With CERT Polska the sentence says "treat it as dangerous".  If only Google has it, Google's rules ask for
    careful words: "it may be dangerous", and "didn't flag" instead of "didn't catch".
  * Programs do not agree on where a few links go.  The sentence is about the place that a browser opens, if a
    list has that one.  So the words for CERT Polska are never used for a place that only Google has.
  * A real match decides before an invented one.  If all are invented, the title and the sentence say "test".
  * A site that a person marked as known phishing says so first.

Nothing here decides a match, a score or a level.
"""

from __future__ import annotations

from typing import Optional

ON_A_LIST = "ON_A_LIST"

# What a match is about, as both wording.py say it in "reaches".  It never leaves the server
BROWSER = "browser"             # the link itself: the place that a browser opens
OTHER = "other"                 # a place that only some other programs open
MESSAGE = "message"             # a link in the message
_ORDER = (BROWSER, OTHER, MESSAGE)

# What our own check came to
FOUND = "found"                 # medium or high, because of warning signs
NOTHING = "nothing"             # low, and everything was checked
INCOMPLETE = "incomplete"       # something was not checked, and nothing was found in the rest
UNKNOWN = "unknown"             # medium, from before we saved why
NOT_RUN = "not-run"             # it could not run at all, so there is no score and nothing is saved

TITLE, TITLE_OF_MESSAGE = "Don't open this link", "Don't open any link in this message"

_MISSING = {INCOMPLETE: " Our own check wasn't complete.", NOT_RUN: " Our own check didn't run, so there is no score."}

_IS_ON = {BROWSER: "it's on", OTHER: "a site it can open is on", MESSAGE: "a link in it is on"}
_IS_ON_ALONE = {BROWSER: "It's on", OTHER: "A site that this link can open is on", MESSAGE: "A link in this message is on"}


def is_match(says: Optional[dict]) -> bool:
    """What one of the lists says.  None while that list is off."""
    return says is not None and says["state"] == "match"


def own_result(verdict: str, medium_because: Optional[str], is_partial: bool) -> str:
    """
    Args:
        verdict:        Our own, before a correction and before the lists.
        medium_because: See backend/api/guidance.py.
    """
    from backend.api.guidance import UNCHECKED

    if verdict == "HIGH_RISK":
        return FOUND
    if verdict == "LOW_RISK":
        return INCOMPLETE if is_partial else NOTHING
    return {None: UNKNOWN, UNCHECKED: INCOMPLETE}.get(medium_because, FOUND)


def _sentence(own: str, where: str, is_cert: bool) -> str:
    what = "the message" if where == MESSAGE else "it"
    so = f"so treat {what} as dangerous" if is_cert else "so it may be dangerous"
    if own == NOTHING:
        return f"Our own check didn't {'catch' if is_cert else 'flag'} this, but {_IS_ON[where]} a warning list, {so}."
    if own == FOUND:
        return f"Our own check also found warning signs, and {_IS_ON[where]} a warning list, {so}."
    return f"{_IS_ON_ALONE[where]} a warning list, {so}.{_MISSING.get(own, '')}"


def _test_sentence(own: str, where: str) -> str:
    start = {NOTHING: f"Our own check didn't catch this, but {_IS_ON[where]}",
             FOUND: f"Our own check also found warning signs, and {_IS_ON[where]}"}.get(own, _IS_ON_ALONE[where])
    return f"This is a test result. {start} an invented test list.{_MISSING.get(own, '')}"


def _known_phishing(where: Optional[str], has_message: bool) -> str:
    """``where`` is None if only invented lists have it: then the result doesn't speak of them."""
    also = {None: "", BROWSER: ", and it's also on a warning list", OTHER: ", and a site it can open is on a warning list",
            MESSAGE: ", and a link in the message is on a warning list"}[where]
    if has_message:
        return f"The link you entered is known phishing{also}. Don't reply or share any details either."
    return f"It's known phishing{also}. Don't type in any details either."


def guidance_on_lists(google: Optional[dict], cert: Optional[dict], own: str, *, is_known_phishing: bool = False,
                      has_message: bool = False) -> Optional[dict]:
    """
    None if no list has the link.

    Args:
        google, cert: What the lists say, None while one is off.  For the time after Google's answer has ended,
                      leave out ``google``.
        own:          See own_result(), or NOT_RUN.
    """
    matches = [(says, is_cert) for says, is_cert in ((cert, True), (google, False)) if is_match(says)]
    if not matches:
        return None
    real = [found for found in matches if not found[0]["is_test"]]
    says, is_cert = min(real or matches, key=lambda found: _ORDER.index(found[0]["reaches"]))    # CERT first if equal
    where = says["reaches"]
    title = TITLE_OF_MESSAGE if where == MESSAGE or is_known_phishing and has_message else TITLE
    if is_known_phishing:
        text = _known_phishing(where if real else None, has_message)
    elif real:
        text = _sentence(own, where, is_cert)
    else:
        title, text = f"Test: {title[0].lower()}{title[1:]}", _test_sentence(own, where)
    return {"code": ON_A_LIST, "title": title, "text": text, "steps": []}


def for_answer(says: dict) -> dict:
    """What leaves the server."""
    return {name: value for name, value in says.items() if name != "reaches"}
