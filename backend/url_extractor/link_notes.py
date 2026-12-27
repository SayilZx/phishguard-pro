"""
backend/url_extractor/link_notes.py
===================================
One sentence that says how to read the risk level of certain links.  It changes no
score and no level.

The one-time test of link model 3.1 (data/processed/url_evaluation_v3.json) showed kinds
of links for which a warning says little, because most or many genuine ones get it too:
short links, customer sites on shared hosting, and shared files.  Version 2.1 does the
same.  The reverse also happens: a name that imitates a company can still score low.
"""

from __future__ import annotations

from typing import Optional

from backend.url_extractor.link_signals import lookalike, platform, read_link

WARNED = {
    "short": "We warn about almost all short links, including genuine ones. If you know who sent it, "
             "ask them for the full address.",
    "hosting": "We warn about most sites on shared hosting, including genuine ones. Check with the person "
               "or company it is said to come from, in a way you already trust.",
    "file": "We warn about many shared files, including genuine ones. Check with the person who is said "
            "to have shared it, in a way you already trust.",
}
LOW_LOOKALIKE = ("The score is low, but the name is like that of a company we know. Our score can miss such links. "
                 "Compare it with the address you normally use.")
# The other kinds are common on genuine sites
_IMITATIONS = ("foreign", "swap", "typo", "front", "pressed", "added")


def link_note(url: str, verdict: str) -> Optional[str]:
    """
    How to read this level for this link, or None if there is nothing to add.

    Raises:
        ValueError: If the link has no valid host.
    """
    parts = read_link(url)
    if verdict == "LOW_RISK":
        copy = lookalike(parts)
        return LOW_LOOKALIKE if copy and copy.kind in _IMITATIONS else None
    place, has_path = platform(parts), bool(parts.path.strip("/\\"))
    if place in ("builder", "cloud"):
        # Only start pages of customer sites were measured
        return None if has_path else WARNED["hosting"]
    # Without a path it is the page of the service itself, such as bit.ly
    return WARNED.get(place) if has_path else None
