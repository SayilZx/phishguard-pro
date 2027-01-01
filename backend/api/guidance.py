"""
backend/api/guidance.py
=======================
What people can do about a result.  The answers of /scan and /history hold it as
``guidance``, and the pages show it as it is.

It changes no score and no level.  A result that is HIGH_RISK from our own check, or that a person
corrected, has none: their wording is plain enough and stays as it is.  If a list of somebody else has
the link, backend/known_lists/on_a_list.py takes the place of everything here.

NOT_SURE, "Be careful with this link", is said only if nothing in particular was found: the result is
MEDIUM_RISK from the score alone, or only because links were not checked.  Any named warning sign keeps
the usual title of its level, also a small one such as the word "login" or http.  A record
that could not be looked up is no warning sign.

Why a result is MEDIUM_RISK is known only while it is made.  why_medium() says it in one word,
which is saved with the scan.  Without that word, in a scan from before, there is no guidance
for MEDIUM_RISK.
"""

from __future__ import annotations

import re
from typing import Optional

from backend.api import reasons as wording
from backend.link_rules.rules import MODEL_SAYS, Judged
from backend.message_checks.run import MessageFindings
from backend.url_extractor.url_risk import MEDIUM_FROM

# Why a result is MEDIUM_RISK, as saved in scan_records.medium_because
SIGNS = "signs"                 # something that we can name
SCORE = "score"                 # nothing but the score of a model
UNCHECKED = "unchecked_links"   # nothing but links that were not checked

LINK_STEPS = (
    "Don't sign in or pay through this link.",
    "Type the official address into your browser yourself, or open the official app.",
    "Contact the organisation using a number or app you already trust.",
)
MESSAGE_STEPS = (
    "Don't sign in or pay through any link in it, and don't reply with codes or passwords.",
    LINK_STEPS[1],
    "Contact the organisation or person another way you already trust.",
)
# A note on the link that says the same as a step, for this very link, takes its place
_SAID_BY_NOTE = (r"Do not sign in or pay (?:there|through)", r"Type the address of", r"in a way you already trust")

BEFORE = "Before you trust it:"
# With NOT_SURE the text says the first step itself
_SIGNS_BUT = "It has some warning signs, but we can't tell if it's genuine."
NOT_SURE = f"{_SIGNS_BUT} Don't sign in or pay through it."
NOT_SURE_MESSAGE = f"{_SIGNS_BUT} {MESSAGE_STEPS[0]}"
NOT_CHECKED = f"We couldn't check every link, so we can't tell if this message is genuine. {MESSAGE_STEPS[0]}"
LOW_HIDDEN = f"Low risk doesn't prove that it's safe. {BEFORE}"
PARTIAL = f"Not everything was checked. {BEFORE}"


def _has_named_sign(url: str, judged: Optional[Judged]) -> bool:
    """True if a link has something that we can name, or if we could not look for it."""
    if judged is None or judged.facts is None:
        return True
    return bool(judged.rules or wording.about_address(url, judged.facts.signs, bool(judged.facts.company)))


def _link_in_message_has_sign(link: dict) -> bool:
    if link["status"] != "completed":
        return False                    # not checked, so nothing was found
    return (link["reasons"] != [MODEL_SAYS[link["verdict"]]]
            or bool(wording.about_address(link["url"], ())))


def why_medium(verdict: str, raised_by: list[str], *, url: Optional[str] = None, judged: Optional[Judged] = None,
               link_note: Optional[str] = None, whois: Optional[dict] = None, findings: Optional[MessageFindings] = None,
               cues: list[str] = (), highest_score: float = 0.0) -> Optional[str]:
    """
    Args:
        verdict:       Our own, before a correction.
        raised_by:     The rules that found something, see combine.FLOORS.
        judged:        What the model and the rules said about ``url``; None if it was not checked.
        highest_score: Of the completed checks, before any rule raised it.

    Returns:
        One of the three words above, or None if the result is not MEDIUM_RISK.
    """
    if verdict != "MEDIUM_RISK":
        return None
    if (set(raised_by) - {"unchecked_links"} or cues or link_note
            or (whois or {}).get("is_recently_registered") == 1
            or (judged is not None and _has_named_sign(url, judged))
            or (findings and (findings.warnings or any(map(_link_in_message_has_sign, findings.links["links"]))))):
        return SIGNS
    return SCORE if highest_score >= MEDIUM_FROM else UNCHECKED


def guidance(level: str, medium_because: Optional[str], *, is_corrected: bool, has_message: bool, is_partial: bool,
             destination_hidden: bool = False, link_note: Optional[str] = None) -> Optional[dict]:
    """
    What to show with a result, None if its usual wording says enough.

    Args:
        level:     The level that people see.
        link_note: The note that is shown with the result.
    """
    if is_corrected or level == "HIGH_RISK":
        return None
    title, thing = None, "message" if has_message else "link"
    if level == "MEDIUM_RISK":
        if medium_because == SIGNS:
            code, text = "BEFORE_YOU_TRUST_IT", BEFORE
        elif medium_because in (SCORE, UNCHECKED):
            code, title = "NOT_SURE", f"Be careful with this {thing}"
            text = NOT_CHECKED if medium_because == UNCHECKED else NOT_SURE_MESSAGE if has_message else NOT_SURE
        else:
            return None                 # from before this was saved
    elif is_partial:
        code, text = "PARTLY_CHECKED", PARTIAL
    elif destination_hidden:
        code, text = "BEFORE_YOU_TRUST_IT", LOW_HIDDEN
    else:
        return None
    steps = list(MESSAGE_STEPS if has_message else LINK_STEPS)
    if code == "NOT_SURE":
        return {"code": code, "title": title, "text": text, "steps": steps[1:]}     # without a note, see why_medium()
    if link_note and not has_message:
        steps = [step for step, said in zip(steps, _SAID_BY_NOTE) if not re.search(said, link_note)]
    return {"code": code, "title": title, "text": text, "steps": steps} if steps else None
