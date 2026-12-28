"""
backend/community_db/shared_link.py
===================================
What the community list keeps of a link: its site and its path.

    shared_link("HTTPS://ada:pw@Site.example:8443/Login?x=1#y")  ->  "site.example:8443/Login"

A user name before an @, and whatever follows a question mark or a hash, can say who opened
the link.  They are left out in every spelling that the app knows, see link_rules/before_at.py.
If it is not clear which site a link leads to, nothing of it is shared.  An email address is
no link: it would put the site of the mail service on the list.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_left
from typing import Optional
from urllib.parse import unquote

from backend.link_rules.before_at import find
from backend.utils.helpers import extract_hostname

MAX_BYTES = 2048        # of the column

_LINE_BREAKS_RE = re.compile(r"[\t\r\n]")       # browsers drop them wherever they are
_PARTS_RE = re.compile(r"(?:(https?|ftp):)?[/\\]*([^/\\?#]*)(.*)", re.IGNORECASE | re.DOTALL)
_HOST_AND_PORT_RE = re.compile(r"(\[[^\]]*\]|[^:]*)(?::([0-9]*))?")
# A question mark or a hash, also as a wide or small character, and all of them as codes
_QUERY_RE = re.compile(r"[?#\uff1f\uff03\ufe56\ufe5f]|%(?:25)*(?:3f|23)"
                       r"|%(?:25)*ef%(?:25)*(?:bc%(?:25)*(?:9f|83)|b9%(?:25)*(?:96|9f))", re.IGNORECASE)
# The same characters and the others that look like one of them
_MARK_RE = re.compile("[?#\uff1f\uff03\ufe56\ufe5f\ufe16\u2047\u2048\u2049]")
# Wide and small characters that a code may be written with, each for the plain one
_PLAIN = str.maketrans("\uff05\ufe6a" + "".join(chr(ord(ch) + 0xFEE0) for ch in "0123456789ABCDEFabcdef"),
                       "%%0123456789ABCDEFabcdef")
_HIDDEN_AT_RE = re.compile(r"[@\uff20\ufe6b]|%(?:25)*40", re.IGNORECASE)
# mailto:ada@site.example, tel:..., or nothing but ada@site.example
_NO_WEB_LINK_RE = re.compile(r"(?:mailto|tel|callto|sms|smsto|sips?|xmpp|skype|facetime|im)(?::|%(?:25)*3a)"
                             r"|[^/\\?#:@]+@[^/\\?#:@]+(?::[0-9]*)?[/\\]?(?:[?#].*)?$", re.IGNORECASE)
_USUAL_PORTS = {"http": 80, "https": 443, "ftp": 21}


def _seen(text: str) -> str:
    """Without line breaks and characters that nobody can see."""
    return "".join(ch for ch in _LINE_BREAKS_RE.sub("", text)
                   if unicodedata.category(ch) not in ("Cf", "Cc")).strip()


def _site(authority: str, scheme: str) -> Optional[str]:
    """Host and port, or None if there is no public site name."""
    match = _HOST_AND_PORT_RE.fullmatch(authority)
    if not match:
        return None
    try:
        host = extract_hostname(f"http://{match.group(1)}/")
    except ValueError:
        return None
    if ":" in host:
        host = f"[{host}]"
    elif "." not in host:
        return None         # "https" or a user name that was taken for a site
    port = int(match.group(2)[-9:]) if match.group(2) else _USUAL_PORTS[scheme]
    if port > 65535:
        return None         # no browser opens it
    return host if port == _USUAL_PORTS[scheme] else f"{host}:{port}"


def _has_query(text: str) -> bool:
    """True if a question mark or a hash comes out when every code is read, however often it was coded."""
    for _ in range(10):
        if _MARK_RE.search(text):
            return True
        plain = unquote(text.translate(_PLAIN))
        if plain == text:
            return False
        text = plain
    return True         # nobody writes that without wanting to hide something


def _without_query(path: str) -> str:
    path = _QUERY_RE.split(path, maxsplit=1)[0]
    if not _has_query(path):
        return path
    # The shortest beginning that has one.  What follows a mark cannot take it away again.
    end = bisect_left(range(len(path) + 1), True, key=lambda i: _has_query(path[:i]))
    code = re.search(r"%[%0-9a-f]*$", path[:end].translate(_PLAIN), re.IGNORECASE)
    return path[:code.start() if code else end].rstrip("\ufe16\u2047\u2048\u2049")


def shared_link(url: str) -> Optional[str]:
    """Site and path, or None if no site can be read.  Links with the same result count as one."""
    text = _seen(url)
    found = find(text)
    if found:
        text = found.readable       # a disguised @ is a plain one now
    if _NO_WEB_LINK_RE.match(unicodedata.normalize("NFKC", text)):
        return None
    scheme, authority, rest = _PARTS_RE.fullmatch(text).groups()
    # Browsers take a backslash for a slash.  In paypal.com\@site.example they open the first
    # name and other programs the second, so nobody can say which site was reported.
    if rest.startswith("\\") and _HIDDEN_AT_RE.search(re.split(r"[/?#]", rest, maxsplit=1)[0]):
        return None
    site = _site(authority.rpartition("@")[2].strip(), (scheme or "http").lower())
    if site is None:
        return None
    path = _without_query(rest).strip()
    link = f"{site}/{path[1:]}"
    return link if len(link.encode("utf-8", "replace")) <= MAX_BYTES else None
