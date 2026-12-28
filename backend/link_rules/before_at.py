"""
backend/link_rules/before_at.py
===============================
Finds text before an @ in the site part of a link.  Text only.

    find(link)          what stands before the @ and what comes after it, or None
    readable(link)      the link in a spelling that the rest of the app can read

In https://paypal.com@example.net/login everything before the @ is a user name, and the
site is example.net.  Three forms are told apart, because they do not lead to the same place:

    plain       a real @:                          everything before it is ignored
    coded       %40, also coded again, or a        browsers refuse such an address, other
                look-alike such as the wide @      programs may read it as an @
    backslash   paypal.com\\@example.net            a browser takes the backslash for a slash and
                                                   opens paypal.com, others open example.net

The site part ends at the first slash, question mark or hash.  An @ behind it is no trick:
tiktok.com/@name, an email address in a path or a query.  In the coded and the backslash
form the part after the @ must be a site name with a dot or an IP address, so
tiktok.com\\@name is no trick either.  A mailto: link is not a web link.

The link model cannot read the coded form.  readable() writes it with a plain @, so that
it gets a score like the plain form.  For every link without the trick it changes nothing.

The names of names_before_at.json count here only, beside those of the two company lists.
"""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Iterable, NamedTuple, Optional
from urllib.parse import quote, unquote

from backend.link_rules.names import (
    _MORE_SHAPES, _SMALL_CAPITALS, COMPANIES_MORE_PATH, NAMES, _in_foreign_letters, _look_at_label, _same_look, _spoken,
    read_companies,
)
from backend.url_extractor.feature_extractor import _SUFFIXES
from backend.url_extractor.link_signals import (
    _FOREIGN_SHAPES, _PRESSING, _WELL_KNOWN_ENDINGS, COMPANIES_PATH, _plain, _shape,
)
from backend.utils.helpers import extract_hostname, sanitise_url

PLAIN, CODED, BACKSLASH = "plain", "coded", "backslash"
MORE_NAMES_PATH = Path(__file__).resolve().parent / "names_before_at.json"


class BeforeAt(NamedTuple):
    text: str                   # before the @, decoded.  "" if nobody can see it
    site: str                   # the host after the @
    form: str                   # PLAIN, CODED or BACKSLASH
    opens: Optional[str]        # the host that a browser opens, None if it refuses the address
    readable: str               # the link as the rest of the app can read it

    @property
    def is_name(self) -> bool:
        """The text looks like a website or has the name of a known company.  Worked out only if asked for."""
        return is_name(self.text)

    @property
    def reason(self) -> str:
        """What the pages and the API say about it.  True for the form at hand."""
        if self.form == BACKSLASH:
            return (f"There is a backslash and an @ in the site address. Browsers open {self.opens}, but other programs "
                    f"may ignore everything before the @ and open {self.site}.")
        if self.form == CODED:
            return ("The @ in the site address is disguised as a code or a similar character. Programs that read it "
                    f"as an @ ignore everything before it and go to {self.site}.")
        end = (f"this link really goes to {self.site}." if self.opens else
               f"browsers refuse this address, but other programs may go to {self.site}.")
        return f"Everything before the @ is ignored. It is not the site: {end}"


# ---------------------------------------------------------------------------
# Reading the link
# ---------------------------------------------------------------------------

_IGNORED_RE = re.compile(r"[\t\r\n]")
_SCHEME_RE = re.compile(r"(?:https?|ftp):[/\\]*", re.I)
# The same in front of invisible characters, which still count as text before an @
_RAW_SCHEME_RE = re.compile(r"^[^@/\\]*:[/\\]*|^[/\\]+")
_UNSEEN_CODE = "%E2%80%8B"
_SITE_ENDS_RE = re.compile(r"[/?#]")
_MAIL_RE = re.compile(r"mailto:", re.I)
_ENCODED_AGAIN_RE = re.compile(r"%(?:25)+(?=[0-9a-f]{2})", re.I)
# Nobody sees these.  The first line has no category that says so
_UNSEEN = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0" + "".join(map(chr, range(0xFE00, 0xFE10))))
# Quick test, so that a link without any of these is left alone at once
_MAY_HAVE_AT_RE = re.compile(r"[@＠﹫]|%", re.I)


_HALF_A_CHARACTER_RE = re.compile("[\ud800-\udfff]")
_QUOTED_SAFE = "-._~!$&'()*+,;=:"


def _seen(text: str) -> str:
    """Without invisible characters."""
    if text.isascii() and text.isprintable():
        return text
    return "".join(ch for ch in text if ch not in _UNSEEN and unicodedata.category(ch) not in ("Cf", "Cc"))


def _without_codes(text: str) -> str:
    for _ in range(6):
        plain = unquote(_ENCODED_AGAIN_RE.sub("%", text))
        if plain == text:
            break
        text = plain
    return text


def _decoded(text: str) -> str:
    """Without codes, also if they were coded again, and with wide characters as plain ones."""
    return unicodedata.normalize("NFKC", _seen(_without_codes(text)))


def _starts_unseen(site_part: str) -> bool:
    """True if there are characters before the first @, but none that anybody can see."""
    before, at, _ = unicodedata.normalize("NFKC", _without_codes(site_part)).partition("@")
    return bool(at and before) and not _seen(before)


# "paypal.com:443%40evil.example" has no port that a browser accepts
_HOST_AND_PORT_RE = re.compile(r"(?:\[[^\]]*\]|[^:]*)(?::\d*)?")


def _host(authority: str) -> str:
    """The host, "" if there is no valid one."""
    try:
        return extract_hostname("https://" + authority + "/")        # a space before the slash is no part of a name
    except ValueError:
        return ""


def _is_port_refused(host_and_port: str) -> bool:
    """True for a port that no browser accepts, such as 99999."""
    port = re.search(r":(\d+)$", host_and_port)
    return bool(port) and int(port.group(1)[-9:]) > 65535


def _behind_hidden_at(site_part: str, starts_unseen: bool) -> Optional[tuple[str, str, str]]:
    """``(text, host with port, what follows)`` of the last @ with a usable site name behind it."""
    text = _decoded(site_part)
    if "@" not in text:
        return None
    # A coded slash or question mark ends the site part for a program that decodes
    end = _SITE_ENDS_RE.search(text, text.index("@"))
    text, rest = (text[:end.start()], text[end.start():]) if end else (text, "")
    places = [match.start() for match in re.finditer("@", text)]
    for at in reversed(places if len(places) < 20 else places[:10] + places[-10:]):
        written = text[at + 1:].partition("\\")[0].strip()
        host = _host(written)
        if (text[:at] or starts_unseen) and ("." in host or ":" in host):
            return text[:at], written, (text[at + 1:].lstrip()[len(written):] + rest).lstrip()
    return None


@lru_cache(maxsize=2048)
def find(url: str) -> Optional[BeforeAt]:
    """None if there is no text before an @ in the site part.  Never raises for a text."""
    if not _MAY_HAVE_AT_RE.search(url):
        return None
    raw = _HALF_A_CHARACTER_RE.sub("\ufffd", _IGNORED_RE.sub("", url)).strip()
    text = _seen(raw).strip()
    start = unicodedata.normalize("NFKC", text[:12])
    if len(start) == len(text[:12]) and (wide := _SCHEME_RE.match(start)):
        text = wide.group(0) + text[wide.end():]        # wide letters or a wide colon in https://
    if _MAIL_RE.match(text):
        return None
    match = _SCHEME_RE.match(text)
    scheme = match.group(0) if match else ""
    start = scheme.rstrip("/\\") + "//" if scheme else ""
    rest = text[len(scheme):] if match else text.lstrip("/\\")
    site_part = _SITE_ENDS_RE.split(rest, maxsplit=1)[0]
    after_site = rest[len(site_part):]
    for_browser = site_part.partition("\\")[0]
    starts_unseen = (len(raw) != len(text) or "%" in site_part) and _starts_unseen(_SITE_ENDS_RE.split(_RAW_SCHEME_RE.sub("", raw), maxsplit=1)[0])

    def write(before: str, written: str, following: str) -> str:
        name = quote(before, safe=_QUOTED_SAFE) or _UNSEEN_CODE
        return f"{start}{name}@{_joined(written, following)}"

    before, at, behind = for_browser.rpartition("@")
    is_refused = not _HOST_AND_PORT_RE.fullmatch(behind)
    has_text = bool(at) and (bool(before) or starts_unseen)
    site = _host(behind) if has_text and not is_refused else ""
    opens = site or (_host(for_browser) if not has_text and not is_refused else "")
    hidden = None
    if (site and "\\" in site_part) or (not site and (opens == "" or "\\" in site_part)):
        hidden = _behind_hidden_at(site_part, starts_unseen)
    if hidden and at and (site or not opens) and hidden[0] == _decoded(before):
        hidden = None                       # the same @, and not disguised: git@github.com:name
    if hidden:
        name, written, following = hidden
        found = _host(written)
        if not scheme and not opens and _SCHEME_RE.match(name):
            # The whole link is written as codes: https%3A%2F%2F...
            inner = find(_decoded(site_part) + after_site)
            return inner and inner._replace(form=CODED, opens=None)
        if opens and _is_port_refused(behind):
            return BeforeAt(name, found, PLAIN, None,
                            _first_readable(found, write(name, written, following + after_site)))
        if opens:
            # In front of a backslash the app reads the site as a browser does
            user = quote(before, safe=_QUOTED_SAFE + "%") + at
            spelled = start + user + _joined(behind, site_part[len(for_browser):] + after_site)
            return BeforeAt(name, found, BACKSLASH, opens, _first_readable(opens, url, text, spelled))
        return BeforeAt(name, found, CODED, None,
                        _first_readable(found, write(name, written, following + after_site)))
    if is_refused and has_text:
        site = _host(behind)                # other programs open it
    if not site:
        return None
    name = _decoded(before)
    is_refused = is_refused or _is_port_refused(behind)
    return BeforeAt(name, site, PLAIN, None if is_refused else site,
                    _first_readable(site, url, write(name, behind, site_part[len(for_browser):] + after_site)))


def _joined(host: str, following: str) -> str:
    """The host and what follows, with codes for what the app cannot read there, such as brackets and wide characters."""
    site_part = _SITE_ENDS_RE.split(following, maxsplit=1)[0]
    safe = _QUOTED_SAFE + "@%\\"
    if site_part and host.endswith("]"):
        # Behind an IPv6 address only a colon can be read, not a backslash or an @
        host, safe = host + ":", _QUOTED_SAFE + "%\\"
    return host + quote(site_part, safe=safe) + following[len(site_part):]


def _first_readable(opens: str, *spellings: str) -> str:
    """The first spelling in which the rest of the app finds the right host, else the last one."""
    for spelling in spellings:
        try:
            if extract_hostname(spelling) == opens and sanitise_url(spelling):
                return spelling
        except ValueError:
            pass
    # "::%40@evil.example" would be read as an IPv6 address
    return spellings[-1] if _SCHEME_RE.match(spellings[-1]) else "http://" + spellings[-1]


def readable(url: str) -> str:
    """The link itself, or with a plain @ if the app could not read it otherwise."""
    found = find(url)
    return found.readable if found else url


# ---------------------------------------------------------------------------
# What stands before the @
# ---------------------------------------------------------------------------

_DOTS = str.maketrans(dict.fromkeys("。·•∙⋅ꓸ・․‧", ".") | dict.fromkeys("‐‑‒–—―−⁃", "-"))
_BRACKET_DOT_RE = re.compile(r"[\[({] ?(?:\.|dot) ?[\])}]", re.I)
_IP_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_WEB_RE = re.compile(r"www\d{0,2}(?:[.-]|$)")
# Endings kept for examples count too, so that an example behaves like the real thing
_EXAMPLES = frozenset("example test invalid".split())
_DIGITS = "0123456789"
# A long text cannot make this slow: wrong spellings are looked for in so many words only
_MOST_WORDS = 24
_LONGEST_WORD = 63


def _spellings(text: str) -> list[str]:
    """The text in small letters, and how it reads if its foreign letters pass for Latin ones."""
    text = _BRACKET_DOT_RE.sub(".", text.lower().translate(_DOTS).replace("_", "-"))
    looks = unicodedata.normalize("NFKD", text.translate(_FOREIGN_SHAPES).translate(_MORE_SHAPES).translate(_SMALL_CAPITALS))
    looks = "".join(ch for ch in looks if not unicodedata.combining(ch))
    return list(dict.fromkeys([text, looks]))


def _is_website(word: str) -> bool:
    """True for a word such as ``bank.com``, ``bank.com-login``, ``www.bank`` or ``203.0.113.7``."""
    if _WEB_RE.match(word):
        return True
    for piece in dict.fromkeys([word, *word.split("-")]):
        labels = [label for label in piece.split(".") if label]
        if len(labels) < 2:
            continue
        last = labels[-1].rstrip(_DIGITS)
        if _IP_RE.fullmatch(".".join(labels)) or last in _EXAMPLES or not (
                _WELL_KNOWN_ENDINGS | _EXAMPLES).isdisjoint(labels[1:-1]):
            return True
        found = _SUFFIXES.extract_str(".".join([*labels[-4:-1], last])) if last else None
        if found and found.domain and found.suffix:
            return True
    return False


def _is_ipv6(text: str) -> bool:
    for word in re.findall(r"[0-9a-f:.]{3,45}", text)[:_MOST_WORDS]:
        try:
            if word.count(":") > 1 and ipaddress.ip_address(word):
                return True
        except ValueError:
            pass
    return False


# Names that are too short or too common for a rule about site names.  Before an @ they count
_ADDRESSES = {found.domain for found in map(_SUFFIXES.extract_str, NAMES.listed) if len(found.domain) >= 4}
_NAMES_TOO = ({_plain(name) for path in (COMPANIES_PATH, COMPANIES_MORE_PATH) for company in read_companies(path) for name in _spoken(company)}
              | _ADDRESSES) - set("archive bank banco bell canada cash cloud customs force free live mabanque mail post posta revenue".split())
_MORE_NAMES = frozenset(
    name for names in json.loads(MORE_NAMES_PATH.read_text(encoding="utf-8"))["names"].values() for name in names)
_EVERY_NAME = frozenset(
    name for name in (NAMES.strong.keys() | NAMES.ordinary.keys() | _NAMES_TOO | _MORE_NAMES) if len(name) > 1)
_SHAPES = frozenset(_shape(name) for name in NAMES.strong.keys() | _MORE_NAMES if len(name) >= 6)


def _holds_name(word: str) -> bool:
    """``mypaypal``, ``paypa1official``, ``applesupport``.  Not "pineapple"."""
    for size in range(4, len(word)):
        for name, rest in ((word[:size], word[size:]), (word[-size:], word[:-size])):
            if name in NAMES.strong and size >= 5:
                return True
            if (name in NAMES.strong or name in NAMES.ordinary or name in _MORE_NAMES) and (rest.isdigit() or rest in _PRESSING):
                return True
            if size >= 6 and any(ch in _DIGITS for ch in name.strip(_DIGITS)) and _shape(name) in _SHAPES:
                return True
    if len(word) >= 6 and any(ch in _DIGITS for ch in word.strip(_DIGITS)) and _shape(word) in _SHAPES:
        return True
    # mypaypalinfo
    return any(word[at:at + size] in NAMES.strong for size in range(6, len(word)) for at in range(len(word) - size + 1))


def _some(words: Iterable[str]) -> list[str]:
    """The first and the last of many words."""
    words = [word for word in dict.fromkeys(words) if word]
    return words if len(words) <= _MOST_WORDS else words[:_MOST_WORDS // 2] + words[-_MOST_WORDS // 2:]


def _has_company(text: str) -> bool:
    """True if a listed company or a clear imitation of its name is in the text."""
    labels = re.split(r"[^\w-]+", text)
    words = [word for label in labels for word in label.split("-")]
    # "pay.pal" and "pay:pal" too
    together = ["".join(words)] + ["".join(re.split(r"[\W_]+", part)) for part in re.split(r"[:@/\\]", text)]
    if any(form in _EVERY_NAME for word in (*words, *together)
           for form in (word, word.strip(_DIGITS))):
        return True
    for word in _some([*words, *together]):
        if any(_holds_name(part) or (len(part) >= 6 and (part in NAMES.loosely or _same_look(part))) for part in {word[:_LONGEST_WORD], word[-_LONGEST_WORD:]}):
            return True
    return any(_look_at_label(part, []) or ((not part.isascii() or part.startswith("xn--")) and _in_foreign_letters(part))
               for label in _some([*labels, *together]) for part in {label[:_LONGEST_WORD], label[-_LONGEST_WORD:]})


def names_website(text: str) -> bool:
    """True if a word of the text looks like a website, as ``paypal.com`` does."""
    return _is_ipv6(text.lower()) or any(
        any(map(_is_website, dict.fromkeys([*re.split(r"[^\w.-]+", spelling), re.sub(r"\s+", "", spelling)])))
        for spelling in _spellings(text))


def names_company(text: str) -> bool:
    """True if the name of a known company is in the text, or a clear imitation of it."""
    return any(map(_has_company, _spellings(text)))


@lru_cache(maxsize=2048)
def is_name(text: str) -> bool:
    """
    True if the text before an @ looks like a website or has the name of a known company.

    Names that are also words count here.  Before an @ nobody needs them, and the link
    deserves a warning in any case.
    """
    return names_website(text) or names_company(text)
