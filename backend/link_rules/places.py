"""
backend/link_rules/places.py
============================
What kind of place a link leads to.  Text only.

    hides_destination()   a short link: nobody can see from it where it goes
    service_at()          a place where anyone can make a page, with who runs it if known
    own_site()            a proven site of a listed company, without any trick

Short links
-----------
The list is narrower than the "short" list in link_signals.py, which the link model needs
as it is.  An address that can only lead to one well-known service is left out, because it
hides no more than any other link: youtu.be (YouTube), fb.me (Facebook).  lnkd.in is in:
LinkedIn makes such links for any site.  Of the firms that sell short links (bitly.com,
rebrandly.com, flowcode.com) only a code right after the name counts, not their own pages.
bitly.com shows the same links as bit.ly, so there all but a few known pages counts.

Shared places
-------------
shared_places.json names the service and who runs it.  Behind it stand the lists that the
app already has (user_pages.json, link_signals.py and the private part of the Public Suffix
List), which do not say who runs a service.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import NamedTuple, Optional
from urllib.parse import unquote

from backend.link_rules.names import NAMES, listed_owners, proven_owner
from backend.message_checks.user_pages import _COUNTRY_RE, _is_site, _path, _starts_with, is_request_page, is_user_page
from backend.url_extractor.feature_extractor import _SUFFIXES, _is_ip_address
from backend.url_extractor.link_signals import (
    _PLATFORM_KIND, _PLATFORMS, Parts, _plain, is_under, platform, read_link, site_of,
)

SHARED_PLACES_PATH = Path(__file__).resolve().parent / "shared_places.json"

# ---------------------------------------------------------------------------
# Short links
# ---------------------------------------------------------------------------

# In the "short" list of link_signals.py, but they lead to one service only
_ONE_SERVICE = {"youtu.be": "YouTube", "fb.me": "Facebook", "db.tt": "Dropbox", "qr.ae": "Quora"}
_SELLERS = {"bitly.com", "rebrandly.com", "flowcode.com", "flowpage.com"}
SHORT_LINKS = frozenset(_PLATFORMS["short"]) - _ONE_SERVICE.keys() | {"amzn.to", "amzn.eu", "a.co", "aka.ms"}
# "3xAmPle", not "pricing" or "case-studies"
_CODE_RE = re.compile(r"(?=[^/]*[A-Z0-9])[A-Za-z0-9]{5,10}")
# A code of bitly.com may be all small letters, or a name that the customer chose
_BITLY_CODE_RE = re.compile(r"[\w-]{2,60}\+?")
_BITLY_OWN = frozenset("""
    about account analytics api app article articles blog bio business careers case center click code codes company
    contact customers customer cookie cookies developer developers enterprise events faq features for free generator
    help home in industries integrations jobs legal link links login logout management media mobile news of page
    pages partners plans policy press pricing privacy product products qr resources security service shortener
    sign signin signup sitemap solutions status stories studies study support team terms trust url use webinars why
""".split())
# Every customer has a name in front, so that an address without a path is a link too
_WITH_NAMES = ("page.link", "app.link", "onelink.me", "short.gy", "lnk.to", "app.goo.gl")
# Google's own short addresses for maps and photos
_ONLY_GOOGLE = {"maps.app.goo.gl": "Google Maps", "photos.app.goo.gl": "Google Photos"}


def is_named_by_anyone(host: str) -> bool:
    """True for a short link with a chosen name in front: ``example.page.link``."""
    return any(is_under(host, name) and host.removeprefix("www.") != name for name in _WITH_NAMES)


def hides_destination(parts: Parts) -> bool:
    """True for a short link.  The start page of the service, such as bit.ly alone, is none."""
    host = parts.host
    if host in _ONLY_GOOGLE:
        return False
    domain = next((short for short in SHORT_LINKS if is_under(host, short)), None)
    if domain is None:
        return False
    path = parts.path.strip("/\\")
    if domain == "bitly.com":
        return host.removeprefix("www.") == domain and bool(_BITLY_CODE_RE.fullmatch(path)) and not (
            path.islower() and _BITLY_OWN.issuperset(path.split("-")))
    if domain in _SELLERS:
        return host.removeprefix("www.") == domain and bool(_CODE_RE.fullmatch(path))
    if path:
        return True
    return is_named_by_anyone(host)


# ---------------------------------------------------------------------------
# Places where anyone can make a page
# ---------------------------------------------------------------------------

class Service(NamedTuple):
    name: str                   # "GitHub Pages", or the address if the name is not known
    run_by: Optional[str]
    what: Optional[str]         # what people put there


def read_places(path: Path = SHARED_PLACES_PATH) -> dict[str, list[dict]]:
    """Entries by host, none if there is no such file."""
    places: dict[str, list[dict]] = {}
    if path.is_file():
        for place in json.loads(path.read_text(encoding="utf-8"))["places"]:
            places.setdefault(place["host"].lower(), []).append(place)
    return places


_PLACES = read_places()
_ANYONES = {"builder", "cloud", "ipfs", "tunnel", "file", "form", "social"}


def _is_start_page(parts: Parts, domain: str) -> bool:
    """The page of the service itself, such as vercel.app.  Not drive.google.com/?id=x, which is a file."""
    return not parts.path.strip("/\\") and parts.host in (domain, "www." + domain) and not _has_values(parts)


def _has_values(parts: Parts) -> bool:
    """True if the query has more in it than the name of a campaign."""
    names = (pair.partition("=")[0].lower() for pair in parts.query.split("&") if pair)
    return any(name not in _CAMPAIGN for name in names)


# es-la.facebook.com shows the same pages as facebook.com
_LANGUAGE_RE = re.compile(r"[a-z]{2}(?:-[a-z]{2})?")


def _is_same_site(host: str, domain: str) -> bool:
    return _is_site(host, domain) or (
        host.endswith("." + domain) and bool(_LANGUAGE_RE.fullmatch(host[:-len(domain) - 1])))


# Pages that a service makes itself, if it is a listed company
_OF_THE_SERVICE = ["about", "account", "help", "legal", "login", "privacy", "settings", "signin", "signup", "support", "terms"]


def is_place_itself(host: str) -> bool:
    """True for the address of a listed service, without a name in front: herokuapp.com."""
    return host.removeprefix("www.") in _PLACES


def service_at(url: str, parts: Parts) -> Optional[Service]:
    """The service if anyone can make a page at this address, or None."""
    host = parts.host
    if not host or _is_ip_address(host):
        return None
    labels = host.split(".")
    is_companys = bool(listed_owners(host))
    # The list of the message checks knows which part of a company's site is for its users
    is_users = is_user_page(url, host)
    path = _path(url)
    same_paths = {path, _COUNTRY_RE.sub("", path, count=1)}         # /ng/paypalme is /paypalme
    named_place = None
    for start in range(len(labels)):
        domain = ".".join(labels[start:])
        for place in _PLACES.get(domain, ()):
            if _is_start_page(parts, domain):
                return None
            service = Service(place["service"], place.get("run_by") or None, place.get("what") or None)
            if official := place.get("official_paths"):
                # Pages of the service at these addresses, pages of users at all others
                if not _is_same_site(host, domain):
                    continue                    # developers.facebook.com
                return service if path and not _starts_with(path, official) else None
            paths = [start.strip("/").lower() for start in place.get("paths") or ()]
            if (_is_site(host, domain) and any(_starts_with(same, paths) for same in same_paths)) if paths else (
                    is_users or not (is_companys and _is_site(host, domain)
                                     and _starts_with(path, _OF_THE_SERVICE))):
                return service
            named_place = named_place or service
    if host in _ONLY_GOOGLE:
        return Service(_ONLY_GOOGLE[host], "Google", None)
    if host.removeprefix("www.") in _ONE_SERVICE and parts.path.strip("/\\"):
        return Service(_ONE_SERVICE[host.removeprefix("www.")], None, None)

    kind = platform(parts)
    if kind not in _ANYONES or (is_companys and not is_users):
        return None
    named = next((end for end in (".".join(labels[start:]) for start in range(len(labels) - 1))
                  if end in _PLATFORM_KIND), None)
    suffix = _SUFFIXES.extract_str(host, include_psl_private_domains=True)
    domain = named or (suffix.suffix if suffix.is_private else site_of(host))
    owner = proven_owner(host)
    if named_place:
        return named_place
    return None if _is_start_page(parts, domain) else Service(domain, owner[0][0] if owner else None, None)


# ---------------------------------------------------------------------------
# A company's own site
# ---------------------------------------------------------------------------

# Nobody can list every way to write an address into a link.  So this does not look for
# addresses: it knows what an ordinary page looks like, and everything else is in doubt.
_CAMPAIGN = frozenset(f"utm_{name}" for name in ("source", "medium", "campaign", "term", "content", "id"))
_ENDS_OF_PAGES = frozenset("html htm xhtml shtml php aspx asp jsp jsf pdf jpg jpeg png gif svg webp css xml txt".split())
# Parts of a path, names in front of the site and names of values that send people on
_SENDS_ON = frozenset("""
    away ck click clickout clicks clk code continue ct deeplink dest destination exit external fwd forward from
    go goto href jump l landing leave link linkid links lnk location ls next out outbound page_url r rd
    redir redirect redirection redirector redirects ref referer referrer return returnto returnuri returnurl
    host hostname domain subdomain tld server callback proxy endpoint
    rurl service slink success target to token track tracking trk u uri url urls wf
""".split())
# In any part of a path: /emailclick, /link-tracking, /login_redirect
_SENDS_ON_RE = re.compile(r"click(?!house)|redir|deeplink|outlink|trk|(?:link|mail)-?track", re.I)
# Letters that mailing firms use in links that count clicks: /e/c/..., /ls/click
_COUNTS_CLICKS_RE = re.compile(r"[efqu]", re.I)

# Names in front of a site that say what the company does there.  We cannot vouch for others:
# api.whatsapp.com and colab.research.google.com show what somebody else wrote
_OWN_NAMES = frozenset("""
    www m mobile web touch wap home portal my online global international intl local
    store stores shop groceries support help helpx helpcenter faq care service services contact learn academy
    about corporate corp company investor investors ir careers jobs news newsroom press blog blogs status
    account accounts myaccount login signin signon auth sso id secure security passwordreset admin dashboard
    bank banking onlinebanking internetbanking netbanking ebanking netbank ibank mybank personal private privatebank retail
    business enterprise commercial wholesale client clients customer customers partner partners merchant merchants
    card cards creditcard creditcards loans mortgage mortgages insurance finance invest payroll
    mail webmail outlook maps search locations locator branches weather sport sports music tv games
    travel flights hotels cars book booking bookings developer developers
""".split())
# Parts of a path behind which customers write the page, or ask for money
_USERS_PARTS = frozenset("""
    pay paypalme checkout invoice invoices paymentlink paymentlinks payment-link payment-links qr qrcode qrcodes donate
    fundraiser invite invites join share shared shares sharing u usr user users profile profiles channel channels
    group groups community communities forum forums discussion discussions thread threads upload uploads
    embed form forms t5
    make site sites slides board boards proto rec recording recordings j send cgi-bin webscr
    file files folder folders document documents bookings bookwithme
""".split())
# "sale", "SALE", "SignIn", but not "dGkXq"
_WORD_RE = re.compile(r"(?=.{1,24}$)(?:[A-Z]{1,12}|[A-Z]?[a-z]+(?:[A-Z][a-z]+){0,3})")
# A product: B08N5WRWNQ.  Not 0x7f000001 or 6576696c2e636f, which can be an address
_PATH_CODE_RE = re.compile(r"(?=.*\d)(?!0x)(?![0-9a-f]{8,}$)(?:[a-z0-9]{2,10}|[A-Z0-9]{2,10})|[a-z]{0,3}\d{1,14}")
_NUMBER_RE = re.compile(r"0*\d{8,10}")               # 3405803783 is also a way to write 203.0.113.7
_GUID_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)


def _words(text: str) -> list[str]:
    return re.split(r"[-_ +,]+", text)


def _is_plain_code(word: str) -> bool:
    return bool(_PATH_CODE_RE.fullmatch(word)) and not _NUMBER_RE.fullmatch(word)


def _is_plain_value(text: str) -> bool:
    """True for a few ordinary words and short numbers: ``en-US``, ``running shoes``, ``12``."""
    return len(text) <= 60 and all(
        not word or _WORD_RE.fullmatch(word) or (word.isascii() and word.isdigit() and len(word) <= 7)
        for word in _words(text))


def _sends_on(name: str, any_word: bool = False) -> bool:
    """True for a name such as ``redirect``, and with ``any_word`` for ``login_redirect`` too."""
    name = name.lower()
    return re.sub(r"[-_.]", "", name) in _SENDS_ON or (
        any_word and not _SENDS_ON.isdisjoint(re.split(r"[-_.]", name)))


def _is_plain_path(path: str) -> bool:
    path = unquote(path)
    if "//" in path or len(path) > 300:
        return False
    for part in path.strip("/").split("/"):
        name, dot, end = part.rpartition(".")
        if dot and end.lower() in _ENDS_OF_PAGES:
            part = name
        if not part or _GUID_RE.fullmatch(part):
            continue
        # Letters with accents are words too.  What a browser would turn into other letters is not
        letters = "".join("a" if "\u00df" <= ch <= "\u024f" and ch.isalpha() else ch for ch in part)
        if _sends_on(part) or _SENDS_ON_RE.search(part) or _COUNTS_CLICKS_RE.fullmatch(part) or not all(
                not word or _WORD_RE.fullmatch(word) or _is_plain_code(word) for word in _words(letters)):
            return False
    return True


def _is_plain_query(query: str) -> bool:
    for pair in filter(None, query.split("&")):
        name, _, value = pair.partition("=")
        name, value = unquote(name), unquote(value)
        if not _is_plain_value(name):
            return False
        if name.lower() in _CAMPAIGN:
            # Only counted by the site.  Campaigns have long names, but no dots or slashes
            if len(value) > 100 or not all(
                    not word or _WORD_RE.fullmatch(word) or _is_plain_code(word) for word in _words(value)):
                return False
        elif _sends_on(name, any_word=True) or not _is_plain_value(value):
            return False
    return True


def is_plain_page(parts: Parts) -> bool:
    """
    True if everything around the site name is what ordinary pages have, so that the link
    cannot send the reader to another site.  Any doubt means False.
    """
    in_front = parts.host.split(".")[:-2]
    return (not any(_sends_on(label) for label in in_front)
            and _is_plain_path(parts.path) and _is_plain_query(parts.query) and _is_plain_value(unquote(parts.fragment)))


_PLAIN_START_RE = re.compile(r"(?:https?://(?![/\\])|(?![a-z]+:(?!\d)))[^/\\?#@\s]+(?:[/?#]|$)", re.I)


def has_trick(url: str, parts: Parts) -> bool:
    """True if a link to a company's site may still be somebody else's doing."""
    return (not _PLAIN_START_RE.match(url.strip())          # words before an @, backslashes, a broken start
            or parts.written_host.lower() != parts.host     # codes or foreign letters in the name
            or parts.port not in (None, 80, 443)
            or is_request_page(url, parts.host)
            or not is_plain_page(parts))


# On a service that is all about pages of users, only these names and paths are its own
_OWN_NAMES_THERE = frozenset("www m help support about newsroom careers developer developers login".split())


def _is_all_users(address: str) -> bool:
    """True for another address of a service that is a shared place itself: linktree.com of linktr.ee."""
    owners = {_plain(name) for name in NAMES.confirmed[address]}
    return address not in _PLACES and any(
        not place.get("paths") and not place.get("official_paths") and _plain(place["service"]) in owners
        for places in _PLACES.values() for place in places)


def is_vouched_for(parts: Parts, address: str) -> bool:
    """
    True if the company itself makes the pages at this address.  Nobody has a list of all
    names and paths where others can write, so any name that is not common is in doubt.

    Args:
        address: The proven address that the host is under.
    """
    if _is_start_page(parts, parts.host) and is_place_itself(parts.host):
        return True                         # drive.google.com
    names = parts.host[:-len(address)].strip(".").split(".")
    if _SUFFIXES.extract_str(address).domain == "":
        names = names[:-1]                  # www.example.gov.uk: public bodies get the name before gov.uk
    if not all(not name or name.rstrip("0123456789") in _OWN_NAMES or _LANGUAGE_RE.fullmatch(name) for name in names):
        return False
    path = [part.lower() for part in unquote(parts.path).split("/") if part]
    if path and any(place.get("official_paths") for place in _PLACES.get(address, ())) and (
            not _OWN_NAMES_THERE.issuperset(filter(None, names))):
        return False                        # business.facebook.com/example
    if path and path[0] not in _OF_THE_SERVICE and names in ([""], ["www"]) and _is_all_users(address):
        return False
    if not path and is_place_itself(parts.host) and _has_values(parts):
        return False                        # drive.google.com/?id=x
    return not any(part in _USERS_PARTS or part[0] in "@~" for part in path)


def own_site(url: str, parts: Parts) -> Optional[tuple[str, str]]:
    """``(company, its address)`` if this is a page of the company itself, reached without a trick."""
    owner = proven_owner(parts.host)
    if not owner or hides_destination(parts) or service_at(url, parts) or has_trick(url, parts) or (
            not is_vouched_for(parts, owner[1])):
        return None
    return owner[0][0], owner[1]
