"""
backend/url_extractor/link_notes.py
===================================
What to do with certain links, or how to read their risk level, in a few words.  It
changes no score and no level.

The one-time test of link model 3.1 (data/processed/url_evaluation_v3.json) showed kinds
of links for which a warning says little, because most or many genuine ones get it too:
short links, customer sites on shared hosting, and shared files.  Version 2.1 does the
same.  The reverse also happens: a name that imitates a company can still score low.
"""

from __future__ import annotations

from typing import Optional

from backend.link_rules.before_at import BACKSLASH, PLAIN, readable
from backend.link_rules.rules import read_facts
from backend.url_extractor.link_signals import lookalike, platform, read_link

SHORT_ADVICE = "Ask the sender for the full address. Do not sign in or pay through this link."
_ASK = "Check with the person or company it is said to come from, in a way you already trust."
WARNED = {
    "short": f"{SHORT_ADVICE} We warn about almost all short links, including genuine ones.",
    "hosting": f"We warn about most sites on shared hosting, including genuine ones. {_ASK}",
    "file": "We warn about many shared files, including genuine ones. Check with the person who is said "
            "to have shared it, in a way you already trust.",
    "place": f"Anyone can use this service, so its name says nothing about this page. {_ASK}",
}
IMITATION = ("The name looks like that of {company}, but we do not know this site as theirs. Do not sign in or pay there. Type the address of {company} yourself, "
             "or open its app.")
NAME_BEFORE_AT = ("The words before the @ are not the site. The link goes to {site}. Do not sign in or pay there "
                  "unless that is the site you wanted.")
REFUSED_AT = ("The words before the @ are not the site. Browsers refuse this address, but other programs may go to {site}. "
              "Do not sign in or pay through this link.")
CODED_AT = ("The @ in this address is disguised, so programs do not agree on where it goes. One that reads it as an @ goes to "
            "{site}. Do not sign in or pay through this link.")
BACKSLASH_AT = ("Programs do not agree on where this address goes: to {opens} or to {site}. Do not sign in or pay through "
                "this link.")
LOW_LOOKALIKE = ("The score is low, but the name is like that of a company we know. Our score can miss such links. "
                 "Compare it with the address you normally use.")
LOW_PLACE = f"The score is low, but we cannot vouch for a page that anyone could have made. {_ASK}"
OWN_SITE = ("This address is on a site of {company}, and we sometimes warn about those. If you did not expect "
            "this link, do not use it. Type the address of the site yourself, or open its app.")
SITE_OF = ("This site belongs to {company}, but the link has something in it that may lead elsewhere, or the page may "
           "have been made by a user. Do not sign in or pay through this link. Type the address of the site yourself, "
           "or open its app.")
# The other kinds are common on genuine sites
_IMITATIONS = ("foreign", "swap", "typo", "front", "pressed", "added")


def link_note(url: str, verdict: str, has_rules: bool = False) -> Optional[str]:
    """
    What to add to this level for this link, or None.

    Args:
        has_rules: True if the link rules are in use.  What the test of the link model
                   alone showed about short links and shared places does not hold then.

    Raises:
        ValueError: If the link has no valid host.
    """
    facts, parts = read_facts(url), read_link(readable(url))
    # What is wrong with this very link comes before what is true of its kind
    first = None
    bait = facts.before_at
    if bait and bait.form != PLAIN:
        first = (BACKSLASH_AT if bait.form == BACKSLASH else CODED_AT).format(site=bait.site, opens=bait.opens)
    elif bait and not bait.opens:
        first = REFUSED_AT.format(site=bait.site)
    elif facts.has_bait:
        first = NAME_BEFORE_AT.format(site=parts.host)
    elif facts.lookalike and (verdict != "LOW_RISK" or facts.destination_hidden):
        first = IMITATION.format(company=facts.lookalike.company)
    if first:
        return f"{first} {SHORT_ADVICE}" if facts.destination_hidden else first
    if facts.destination_hidden:
        return SHORT_ADVICE if has_rules or verdict == "LOW_RISK" else WARNED["short"]
    if verdict == "LOW_RISK":
        copy = facts.lookalike or (lookalike(parts) if not (facts.company or facts.site_of) else None)
        if copy and copy.kind in _IMITATIONS:
            return LOW_LOOKALIKE
        return LOW_PLACE if facts.service else None
    if facts.company:
        return OWN_SITE.format(company=facts.company[0])
    if facts.site_of:
        return SITE_OF.format(company=facts.site_of[0])
    if not facts.service:
        return None
    place, has_path = platform(parts), bool(parts.path.strip("/\\"))
    if not has_rules and place in ("builder", "cloud") and not has_path:
        return WARNED["hosting"]            # only start pages of customer sites were measured
    if not has_rules and place == "file" and has_path:
        return WARNED["file"]
    return WARNED["place"]
