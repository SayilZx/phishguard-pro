"""
backend/known_lists/cert/held_back.py
=====================================
Entries that we don't use, because a match would hit everybody on a shared service or a company's
own site.  One customer's own name there still counts: ada-shop.netlify.app does, netlify.app
doesn't.

The Public Suffix List is the copy packaged with tldextract.  Nothing is downloaded.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from backend.corrections import _SERVICE_HOSTS_RE, _SERVICE_NAMES, _STORAGE, _place
from backend.link_rules.names import proven_owner
from backend.link_rules.places import _OWN_NAMES
from backend.url_extractor.feature_extractor import _SUFFIXES

ENDING, SHARED, COMPANY = "ending", "shared", "company"

# The Public Suffix List calls each name in front of this one an ending, but it is one customer's site.
# Only for services that were looked at, see docs/known_lists.md: elsewhere it can be a region or a server.
_ONE_CUSTOMER_EACH = ("my.canva.site",)

_LIST = json.loads((Path(__file__).resolve().parent / "shared_services.json").read_text(encoding="utf-8"))
_MORE_SERVICES = frozenset(domain for service in _LIST["services"] for domain in service["domains"])


def _service_of(name: str) -> Optional[str]:
    """The service in shared_services.json that this name belongs to."""
    labels = name.split(".")
    return next((end for end in (".".join(labels[at:]) for at in range(len(labels) - 1)) if end in _MORE_SERVICES), None)


def why_held_back(name: str) -> Optional[str]:
    """None if this entry counts."""
    front, _, rest = name.partition(".")
    if rest in _ONE_CUSTOMER_EACH:
        return SHARED if front in _SERVICE_NAMES else None
    if not _SUFFIXES.extract_str(name, include_psl_private_domains=True).domain:
        return ENDING                           # com.pl, github.io
    if service := _service_of(name):
        front = name[:-len(service) - 1]
        return SHARED if not front or front in _SERVICE_NAMES else None
    place, is_customers = _place(name)
    if place and not is_customers:
        front = name[:-len(place) - 1]
        if not front or front in _SERVICE_NAMES or place in _STORAGE or _SERVICE_HOSTS_RE.fullmatch(name):
            return SHARED
    if owner := proven_owner(name):
        front = name[:-len(owner[1])].strip(".")
        if all(not label or label in _OWN_NAMES for label in front.split(".")):
            return COMPANY
    return None
