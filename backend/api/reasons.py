"""
backend/api/reasons.py
======================
Words everything that is told about a scan.  The answers of /scan and /history hold the
whole list as ``reasons``, and the pages show that list as it is, so that nobody who uses
the API is told less.

Two kinds of sentences are in it, in this order:

  * why the result is MEDIUM_RISK or HIGH_RISK, as the checks say it,
  * what we noticed: facts about the address, the message and the site.  They are no
    proof, and the link model does not tell which of them mattered for the score.
"""

from __future__ import annotations

import re
from typing import Iterable, Optional

from backend.link_rules.before_at import readable
from backend.url_extractor.feature_extractor import _SUSPICIOUS_KEYWORDS, _is_ip_address
from backend.url_extractor.url_risk import MEDIUM_FROM
from backend.utils.helpers import extract_hostname
from config.settings import settings

CUE_TEXT = {
    "URGENCY": "The message rushes you",
    "FEAR": "The message tries to scare you",
    "IMPERSONATION": "The message claims to come from someone you trust",
    "REWARD_BAITING": "The message promises a prize or reward",
}
IS_KNOWN = "The message is similar to one that was confirmed as phishing."


def _listed(words: list[str]) -> str:
    return " and ".join(filter(None, (", ".join(words[:-1]), words[-1])))


def about_address(url: str, signs: Iterable[str], is_companys: bool = False) -> list[str]:
    """
    Args:
        signs:       What the link rules found in the address, see rules.Facts.
        is_companys: True on a proven site of a company, where a word such as "login" is normal.
    """
    notes = list(signs)
    scheme = re.match(r"\s*(https?):", url, re.I)
    # Whole words only, so not the "bank" in Burbank
    words = [word for word in dict.fromkeys(re.findall(r"[a-z]+", url.lower())) if word in _SUSPICIOUS_KEYWORDS]
    if words and not is_companys:
        notes.append(f"It uses the word{'s' if len(words) > 1 else ''} {_listed(words)}. "
                     "Fake sign-in pages often do.")
    if scheme and scheme.group(1).lower() == "http":
        notes.append("It uses http, so what you type there isn't protected on the way.")
    if scheme and scheme.group(1).lower() == "https" and notes:
        notes.append("HTTPS is on, but that doesn't make a site safe.")
    return notes


def about_message(cues: Iterable[str], keywords: Optional[dict[str, list[str]]] = None) -> list[str]:
    notes = []
    for cue in cues:
        words = ", ".join(f"“{word}”" for word in (keywords or {}).get(cue) or [])
        notes.append(f"{CUE_TEXT.get(cue, cue)}{': ' + words if words else ''}.")
    return notes


def about_registration(url: str, whois: Optional[dict]) -> list[str]:
    if not whois or whois.get("status") == "not_run":
        return []
    age = whois.get("domain_age_days")
    if whois.get("is_recently_registered") == 1:
        return [f"The site was registered only {age:,} day{'' if age == 1 else 's'} ago."]
    if (age is None or age < 0) and not _is_ip_address(extract_hostname(readable(url))):
        return ["We couldn't find out when the site was registered."]
    return []


def of_saved_scan(row: dict, signs: Iterable[str]) -> list[str]:
    """
    What can still be told about a row of the history.

    The answers of the checks, the public records and the words behind a cue are not
    saved.  What is in the address can be read again.
    """
    notes = about_address(row["url_scanned"], signs, bool(row.get("link_company"))) if row.get("url_scanned") else []
    notes += about_message(row.get("cues_detected") or [])
    if (row.get("similarity_score") or 0) >= settings.SIMILARITY_THRESHOLD:
        notes.append(IS_KNOWN)
    if not notes and (row.get("combined_score") or 0) >= MEDIUM_FROM:
        basis = "message" if row.get("url_score") is None else (
            "address" if row.get("nlp_score") is None else "address and the message")
        notes.append(f"The score comes from the {basis} as a whole. No single part stood out.")
    return list(dict.fromkeys(notes))
