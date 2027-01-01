"""
backend/known_lists/cert/links.py
=================================
The names of the sites that a link or a message can lead to.  Text only.

Programs do not agree on a few links, see ../address.py.  Then there are two sites, the one that a
browser opens first.  Nothing is sent anywhere, so unlike there no site is left out.
"""

from __future__ import annotations

import unicodedata
from typing import NamedTuple, Optional

from backend.community_db.shared_link import _NO_WEB_LINK_RE, _seen
from backend.link_rules.before_at import find
from backend.message_checks.links import read_message
from backend.utils.helpers import extract_hostname

SAVED_CHARACTERS = 1000         # of a message, see ScanRecord.message_scanned


class Site(NamedTuple):
    host: str
    instead_of: Optional[str] = None    # what a browser opens, if this is only what other programs open


def sites_of(link: str) -> list[Site]:
    """Empty if it is no web link or has no site that we can read.  Never raises for a text."""
    text = _seen(link)
    found = find(text)
    readable = found.readable if found else text
    if _NO_WEB_LINK_RE.match(unicodedata.normalize("NFKC", readable)):
        return []
    if found:
        sites = [Site(found.opens)] if found.opens else []
        if found.site and found.site != found.opens:
            sites.append(Site(found.site, found.opens))
        return sites
    try:
        return [Site(extract_hostname(readable))]
    except ValueError:
        return []


def sites_in(message: str) -> list[Site]:
    """Those of all links in a message, without repeats."""
    return list(dict.fromkeys(site for link in read_message(message).links for site in sites_of(link.url)))


def is_shortened(saved: str) -> bool:
    return len(saved) >= SAVED_CHARACTERS


def whole_part(saved: str) -> str:
    """A saved message without its last word, if it may have been cut there: shop.example.safe is not shop.example."""
    if not is_shortened(saved):
        return saved
    return saved[:-len(saved.split()[-1])] if saved.split() and not saved[-1].isspace() else saved
