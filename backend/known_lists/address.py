"""
backend/known_lists/address.py
==============================
What may leave Tabbas of a link.  Text only: nothing here opens or looks up anything.

    readings(url)   the places that the link can lead to, the one that a browser opens first

What is left of a link is http or https, the name of the site, and the first parts of the path
if each of them is made of ordinary words, see path_words.json.  The first other part and
everything after it is cut.  If nobody can tell whether a part is private, it is left out.
User name, password, port and everything after a ? or # are never in it.

Programs do not agree on a few links.  In https://paypal.com\\@site.example a browser takes the
backslash for a slash and opens paypal.com, and others open site.example.  Then there are two
readings.  Each is judged on its own, and one that may not be sent says why.
"""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from pathlib import Path
from typing import NamedTuple, Optional
from urllib.parse import unquote

from backend.community_db.shared_link import _NO_WEB_LINK_RE, _seen
from backend.corrections import _place, _tidy
from backend.link_rules.before_at import BACKSLASH, find
from backend.link_rules.places import hides_destination
from backend.url_extractor.link_signals import read_link
from backend.utils.helpers import extract_hostname, is_internal_host

# Why a reading is not sent
NO_WEB_LINK, PRIVATE, CODE_IN_NAME, SHORT_LINK, ONLY_SERVICE, UNREADABLE = (
    "no-web-link", "private", "code-in-name", "short-link", "only-service", "unreadable")

_LISTS = json.loads((Path(__file__).resolve().parent / "path_words.json").read_text(encoding="utf-8"))
_WORDS, _LANGUAGES, _ENDINGS = (frozenset(_LISTS[name]) for name in ("words", "languages", "endings"))
_PART_RE = re.compile(r"[A-Za-z]+(?:[-_][A-Za-z]+)*")
_HOST_RE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
_SCHEME_RE = re.compile(r"\s*([a-z][a-z0-9+.-]*):(?![0-9]+(?:[/\\?#]|$))", re.IGNORECASE)
# Names that are never on the public internet
_NO_PUBLIC_ENDINGS = frozenset("test invalid localhost local internal onion alt arpa lan home corp".split())
_LONG_CODE = 16             # characters of a name with letters and digits
_MOST_CODES = 10
# IPv6 addresses with an IPv4 address inside that other machines turn back into it
_TRANSLATED = tuple(ipaddress.ip_network(text) for text in ("64:ff9b::/96", "64:ff9b:1::/48"))


class Reading(NamedTuple):
    """One place that a link can lead to."""

    site: str                   # its host, "" if it has none that we can read
    address: Optional[str]      # what may be sent, None if nothing
    reason: Optional[str]       # why nothing is sent
    is_cut: bool = False        # the path was longer

    def __repr__(self) -> str:
        return f"<Reading reason={self.reason}>"        # no address: this can end up in a log


def is_public_address(text: str) -> bool:
    """True for an IP address that anybody on the internet can reach, also if it is hidden in another one."""
    address = ipaddress.ip_address(text)
    if address.version == 6:
        if address.ipv4_mapped:
            address = address.ipv4_mapped
        elif address.sixtofour or address.teredo or any(address in network for network in _TRANSLATED):
            return False
    return address.is_global and not (address.is_multicast or address.is_reserved or address.is_unspecified)


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _may_be_public(host: str) -> bool:
    if is_ip_address(host):
        return is_public_address(host)
    return not is_internal_host(host) and host.rpartition(".")[2] not in _NO_PUBLIC_ENDINGS


def _has_long_code(host: str) -> bool:
    """``9f3kq7vt2mxw8lpzab.files.example``: a name that one person may have got."""
    if is_ip_address(host):
        return False
    return any(len(label) >= _LONG_CODE and not label.startswith("xn--")
               and re.search(r"\d", label) and re.search(r"[a-z]", label) for label in host.split(".")[:-2])


def _is_ordinary(part: str) -> bool:
    """True if this part of a path says nothing about a person: ``reset-password``, ``login.php``, ``en-gb``."""
    name, dot, ending = part.rpartition(".")
    if dot:
        if ending.lower() not in _ENDINGS:
            return False
        part = name
    if not _PART_RE.fullmatch(part):
        return False
    words = re.split(r"[-_]", part.lower())
    return all(word in _WORDS for word in words) or (
        len(words) <= 2 and all(word in _LANGUAGES for word in words))


def _decoded(path: str) -> Optional[str]:
    """Without codes, however often they were coded.  None if that does not end."""
    for _ in range(_MOST_CODES):
        plain = unquote(path)
        if plain == path:
            return path
        path = plain
    return None


def _trim(link: str, scheme: str, is_one_of_two: bool) -> Reading:
    """``link`` is written so that the app reads the host that is meant."""
    try:
        parts = read_link(link)
    except ValueError:
        return Reading("", None, UNREADABLE)
    host = parts.host
    if not _may_be_public(host):
        return Reading(host, None, PRIVATE)
    if not is_ip_address(host) and (len(host) > 253 or not _HOST_RE.fullmatch(host)):
        return Reading(host, None, UNREADABLE)
    if _has_long_code(host):
        return Reading(host, None, CODE_IN_NAME)
    if hides_destination(parts):
        return Reading(host, None, SHORT_LINK)

    path = _decoded(parts.path)
    kept: list[str] = []
    pieces = _tidy(path).split("/") if path and _tidy(path) else []
    for piece in pieces:
        if not _is_ordinary(piece):
            break
        kept.append(piece)
    is_cut = path is None or len(kept) < len(pieces)
    service, is_customers = _place(host)
    # "docs.google.com" alone says nothing about one document on it.  But if programs disagree
    # about the site, then the name of the site is just what has to be checked.
    if is_cut and service and not is_customers and not is_one_of_two:
        return Reading(host, None, ONLY_SERVICE)
    end = "/" if kept and (is_cut or path.replace("\\", "/").endswith("/")) else ""
    written = f"[{host}]" if ":" in host else host
    return Reading(host, f"{scheme}://{written}/{'/'.join(kept)}{end}", None, is_cut)


def _behind_at(link: str, site: str) -> Optional[str]:
    """What follows the @ in front of ``site``, with the site itself: ``site.example/login``."""
    text = _decoded(re.split(r"[?#]", link, maxsplit=1)[0]) or ""
    text = unicodedata.normalize("NFKC", text).replace("\\", "/")
    for match in re.finditer("@", text):
        behind = re.split(r"[?#]", text[match.end():], maxsplit=1)[0]
        try:
            if extract_hostname("http://" + behind) == site:
                return behind
        except ValueError:
            continue
    return None


def readings(url: str) -> list[Reading]:
    """One, or two if programs do not agree on the link.  What a browser opens comes first.  Never raises for a text."""
    text = _seen(url)
    found = find(text)
    link = found.readable if found else text
    if _NO_WEB_LINK_RE.match(unicodedata.normalize("NFKC", link)):
        return [Reading("", None, NO_WEB_LINK)]
    scheme = _SCHEME_RE.match(link)
    scheme = scheme.group(1).lower() if scheme else "http"
    if scheme not in ("http", "https"):
        # "site.example:login" has no scheme, and ftp is none that Google knows
        return [Reading("", None, NO_WEB_LINK if "." not in scheme else UNREADABLE)]
    if not (found and found.form == BACKSLASH and found.site != found.opens):
        return [_trim(link, scheme, False)]
    behind = _behind_at(link, found.site)
    other = _trim(f"{scheme}://{behind}", scheme, True) if behind else Reading(found.site, None, UNREADABLE)
    return [_trim(link, scheme, True), other]
