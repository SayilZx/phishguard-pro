"""
backend/corrections.py
======================
What a person at Tabbas decided about a site, and which links it holds for.

An admin can say two things about a site, or about a part of it:

    phishing    it is known phishing: links to it are shown as HIGH_RISK
    reviewed    we looked and found no phishing: links to it are shown as LOW_RISK, for
                REVIEWED_DAYS.  This is never a promise that a site is safe.

The API reads corrections with every answer, so making or ending one changes old results too.
Nothing that was saved changes, and the score stays our own: only the level that people see is
another one, with a text that says why.

Which links
-----------
"phishing" errs towards matching.  It holds for the site that a browser opens and for the site
behind an @, on every port, and for a path and everything below it, however it is spelled.
On a place of many people capitals in the path count, because abc and ABC can be the pages of two
people there.  The names that show the same pages (www, m) count as one there.  For a site with
one owner site.example and www.site.example are one, but every other name in front is another site.

"reviewed" errs towards not matching.  It holds for a link without a message, to exactly this
site on its usual port, if nothing in the link can lead to another place or to a page that
somebody else made.  The tests are those for the sites of companies in link_rules/places.py,
but for what follows the ?: there an ordinary site has more than those tests let through.
_is_ordinary_query() knows what a name may have as its value:

    next, return, url ...       an address of this very site
    email                       one plain email address
    token, sid, gclid ...       a code, unless an address can be read out of it
    all others                  a few plain words and short numbers

What no test can see: a code, a number or a word can stand for another site in a list that only
the reviewed site has, and a page of the site can send people on by itself.

What an admin may enter
-----------------------
An address in plain letters: a site, or a site and a path.  Names with foreign letters go in as
xn--..., so that nobody mistakes a lookalike for the real one.  A place where anyone can make a
page is never "reviewed", and for "phishing" it needs the path of the one page that is meant.
Where only the part after the ? tells the pages apart (youtube.com/watch), neither is possible.
A name that imitates a listed company is never "reviewed" either.
Both kinds cannot hold for one site at the same time, with or without www.  A review holds for
exactly the name that was entered, so each of the two names can have one.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from datetime import timedelta, timezone
from typing import Any, Iterable, NamedTuple, Optional, Sequence
from urllib.parse import quote, unquote

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from backend.community_db.models import SiteCorrection
from backend.community_db.shared_link import _seen
from backend.link_rules.before_at import find, readable
from backend.link_rules.names import proven_owner
from backend.link_rules.places import (
    _CAMPAIGN, _LANGUAGE_RE, _OF_THE_SERVICE, _ONE_SERVICE, _ONLY_GOOGLE, _PLACES, _PLAIN_START_RE, _SELLERS,
    _USERS_PARTS, _WITH_NAMES, SHORT_LINKS, _is_all_users, _is_plain_code, _is_plain_path, _is_plain_query,
    _is_plain_value, _sends_on, hides_destination, service_at,
)
from backend.message_checks.user_pages import _COUNTRY_RE, _HOSTS, _LISTS, _SAME_PAGES, is_request_page
from backend.url_extractor.feature_extractor import _SUFFIXES, _is_ip_address
from backend.url_extractor.link_signals import _PLATFORM_KIND, _RESOLD_ENDINGS, Parts, lookalike, platform, read_link
from backend.utils.helpers import extract_hostname, is_internal_host
from config.product import PRODUCT_NAME

PHISHING, REVIEWED = "phishing", "reviewed"
KINDS = (PHISHING, REVIEWED)
LEVELS = {PHISHING: "HIGH_RISK", REVIEWED: "LOW_RISK"}
REVIEWED_DAYS = 90
MAX_ADDRESS = 1000

_LOCK_SPACE = 5_083         # keeps these lock keys apart from other uses of advisory locks
_NO_SYNC = {"synchronize_session": False}


# ---------------------------------------------------------------------------
# Reading an address that an admin typed
# ---------------------------------------------------------------------------

class Address(NamedTuple):
    host: str
    path: Optional[str]         # without the slash at the start and the end, None = the whole site
    port: Optional[int] = None

    @property
    def text(self) -> str:
        return written(self.host, self.path)


class Wrong(ValueError):
    """The address cannot be used.  The text is for the page."""


def as_typed(address: str) -> str:
    """A reported site and path in the letters that read_address() takes."""
    return quote(address, safe=_SAFE_IN_PATH + "[]%").removesuffix("/")


def written(host: str, path: Optional[str]) -> str:
    """``site.example/login``"""
    host = f"[{host}]" if ":" in host else host
    return f"{host}/{path}" if path else host


_HOST_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::([0-9]{1,5}))?")
_SAFE_IN_PATH = "/-._~!$&'()*+,;=:@"
_MOST_CODES = 10


def _decoded_all(text: str) -> str:
    for _ in range(_MOST_CODES):
        plain = unquote(text)
        if plain == text:
            return text
        text = plain
    raise Wrong("There are codes inside codes in this path. Write it plainly.")


def _tidy(path: str) -> str:
    """Without empty parts, ``.`` and ``..``, and with slashes for backslashes."""
    parts: list[str] = []
    for part in path.replace("\\", "/").split("/"):
        if part == "..":
            del parts[-1:]
        elif part not in ("", "."):
            parts.append(part)
    return "/".join(parts)


def read_address(text: str) -> Address:
    """
    Raises:
        Wrong: With what is wrong, in words for the page.
    """
    text = text.strip()
    if not text:
        raise Wrong("Enter an address, such as site.example or site.example/login.")
    if len(text) > MAX_ADDRESS:
        raise Wrong(f"Use at most {MAX_ADDRESS} characters.")
    if not text.isascii() or not text.isprintable() or " " in text:
        raise Wrong("Use only plain letters, numbers and signs, without spaces. Write a name with other letters "
                    "in its xn-- form.")
    if "?" in text or "#" in text:
        raise Wrong("Leave out the ? or # and everything after it.")
    if "\\" in text:
        raise Wrong("Use / and not a backslash.")
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*:/|/|(?:https?|ftp):", text, re.IGNORECASE):
        raise Wrong("Start with the name of the site, without https://.")
    site, _, path = text.partition("/")
    if "@" in site:
        raise Wrong("Leave out the @ and everything before it.")
    match = _HOST_RE.fullmatch(site)
    if not match:
        raise Wrong("This is no name of a site.")
    plain = match.group(1).lower().rstrip(".")
    try:
        host = extract_hostname(f"http://{match.group(1)}/")
    except ValueError:
        raise Wrong("This is no name of a site.") from None
    if host != plain and ":" not in host:
        raise Wrong(f"Write the address as {host}.")
    if ":" in host and (inside := ipaddress.ip_address(host).ipv4_mapped):
        host = str(inside)          # the same address, see _places_of()
    if is_internal_host(host):
        raise Wrong("This address is only known inside a private network.")
    if len(host) > 253:
        raise Wrong("This is no name of a site.")
    if not _is_ip_address(host) and not _SUFFIXES.extract_str(host, include_psl_private_domains=True).domain:
        raise Wrong("This is an ending that many sites share, not a site.")
    port = int(match.group(2)) if match.group(2) else None
    if port is not None and not 0 < port <= 65535:
        raise Wrong("There is no such port.")
    path = _decoded_all(path)
    if re.search(r"[?#\\]", path) or not path.isprintable():
        raise Wrong("There is a ?, a # or an unusual character in this path, written as a code.")
    path = quote(_tidy(path), safe=_SAFE_IN_PATH)
    if len(path) > MAX_ADDRESS:
        raise Wrong(f"Use at most {MAX_ADDRESS} characters.")
    return Address(host, path or None, port)


# ---------------------------------------------------------------------------
# Which addresses are refused
# ---------------------------------------------------------------------------

# Places where strangers write that the approved lists don't have.  Only for corrections.
_MORE_PLACES = frozenset("""
    wikipedia.org wikimedia.org wiktionary.org wikibooks.org fandom.com stackoverflow.com stackexchange.com
    superuser.com serverfault.com askubuntu.com sourceforge.net codeberg.org launchpad.net npmjs.com pypi.org
    codepen.io jsfiddle.net jsbin.com codesandbox.io stackblitz.com kaggle.com imgur.com ibb.co imgbb.com postimg.cc
    postimages.org gyazo.com prnt.sc flickr.com deviantart.com behance.net dribbble.com hackmd.io rentry.co rentry.org
    justpaste.it pastebin.pl paste.ee dpaste.com dpaste.org controlc.com hastebin.com write.as coda.io prezi.com
    slides.com vk.com ok.ru weibo.com twitch.tv steamcommunity.com disqus.com change.org producthunt.com yelp.com
    tripadvisor.com discordapp.com discordapp.net quizlet.com goodreads.com roblox.com discourse.group smore.com
""".split())
_LISTED = (_MORE_PLACES | _PLACES.keys() | _HOSTS | _PLATFORM_KIND.keys() | SHORT_LINKS | _SELLERS | _ONE_SERVICE.keys()
           | _ONLY_GOOGLE.keys() | set(_WITH_NAMES) | _RESOLD_ENDINGS
           | {domain for name in ("user_paths", "official_paths", "request_paths", "official_names")
              for domain in _LISTS[name]})
# Parts of a path that hold the pages of many people: sites.google.com/view, docs.google.com/document/d
_CONTAINERS = _USERS_PARTS | frozenset("""
    view d e s sh scl fi fo l t p r a u o v i c site sites document spreadsheets presentation presentations drawings
    forms form file files folder folders drive open uc share shared blob tree raw object objects download downloads
    public user users people page pages post posts groups in company pub viewer preview edit embed amp web app apps
    accounts addlist all all-users answers article articles auth authorize b boost callback comment comments common
    consent consumers dialog discover explore gallery gaming go hashtag home index intent iv joinchat latest link
    links listing listings live login macros main marketplace message messages messaging new ncp oauth oauth2 orgs
    organizations out payment payments permalink photo photos pin playlist prompt q question questions redirect reel
    reels reporting results search sharer shorts signin statuses status stories story tag tags topic topics translate
    url video videos viewform watch wiki ipfs ipns
    addstickers attachments echo flx g gp gview identifier linkfilter mail product redirect.html signin static viewer
    viewerng w warn webapps
""".split()) | {
    part.lower() for place in (place for places in _PLACES.values() for place in places)
    for path in place.get("paths") or () for part in path.strip("/").split("/")} | {
    part for paths in (*_LISTS["user_paths"].values(), *_LISTS["request_paths"].values())
    for path in paths for part in path.split("/")}


# Kinds of places where the name in front is the site of one customer: ada.netlify.app, login.weebly.com
_NAMES_OF_CUSTOMERS = ("builder", "cloud", "tunnel")
# The same on places of other kinds, but for a few names of the service itself
_CUSTOMERS_TOO = frozenset("""
    atlassian.net biz.nf co.nf fandom.com force.com freshdesk.com my.salesforce.com qualtrics.com salesforce-sites.com
    typeform.com zendesk.com
""".split())
_SERVICE_NAMES = frozenset("admin api app community form forms help login m mobile support survey www".split())
_DATA_CENTRE_RE = re.compile(r"[a-z]{2,3}\d{1,2}")            # iad1.qualtrics.com
# Hosts of a service itself among those of its customers
_SERVICE_HOSTS_RE = re.compile(r"open\.substack\.com|link\.medium\.com|at\.tumblr\.com|"
                               r"(?:lh\d|script|drive|docs)\.googleusercontent\.com")
# Storage: the bucket stands in front of the name of the service, or in the path
_STORAGE = frozenset("""
    amazonaws.com amazonaws.com.cn aliyuncs.com appdomain.cloud backblazeb2.com digitaloceanspaces.com
    firebasestorage.googleapis.com linodeobjects.com myqcloud.com oraclecloud.com storage.googleapis.com
    storage.cloud.google.com vultrobjects.com wasabisys.com windows.net
""".split())
_REGION = r"(?:us|eu|ap|sa|ca|me|af|il|cn|mx)(?:-gov|-iso[a-z]?)?-[a-z]+(?:-\d+)?"
_STORAGE_NAME_RE = re.compile(rf"www|s3(?:-website|-external|-accelerate)?(?:-{_REGION}|-\d)?|{_REGION}|dualstack|oss(?:-[a-z]+)+(?:-\d+)?|"
                              r"cos|core|blob|web|file|dfs|objectstorage|cloud-object-storage|f\d{3}|z\d+|[a-z]{3}\d")
# Names of people there, for which capitals don't matter.  Elsewhere abc and ABC can be two pages
_NAMED = frozenset("""
    buymeacoffee.com cash.app facebook.com github.com gitlab.com gumroad.com instagram.com ko-fi.com linkedin.com
    linktr.ee linktree.com medium.com patreon.com paypal.com paypal.me pinterest.com reddit.com revolut.me
    soundcloud.com t.me telegram.me threads.com threads.net tiktok.com twitter.com venmo.com x.com
""".split())
_BEFORE_NAMES = frozenset("paypalme in company r u user groups".split())
_COUNTRY_ANY_RE = re.compile(_COUNTRY_RE.pattern, re.IGNORECASE)
# A program or a number: which page it shows stands after the ?
_PROGRAM_RE = re.compile(r"[^/]*\.(?:php\d?|aspx?|ashx|jspx?|cgi|pl|do|action|srf)|v\d[\d.]*")
# The page would be told by what stands after the ?
_BY_VALUES_RE = re.compile(r"[^/]*\.(?:php\d?|aspx?|ashx|jspx?|cgi|pl|do|action|srf)|watch|gview|linkfilter|url|search|playlist|results|"
                           r"translate|redirect|sharer|intent|dialog")
# Kinds of link_signals.lookalike(): too close to a company for anybody to vouch for
_IMITATIONS = ("foreign", "swap", "typo", "front", "pressed")


def _ends(host: str) -> Iterable[str]:
    """``a.b.example``, ``b.example``, ``example``"""
    labels = host.split(".")
    return (".".join(labels[start:]) for start in range(len(labels)))


def _is_anyones(host: str) -> bool:
    """True if anybody but the owner of this site can put a page on it or a link behind it, as far as we know."""
    if any(end in _LISTED for end in _ends(host)):
        return True
    if _SUFFIXES.extract_str(host, include_psl_private_domains=True).is_private:
        return True
    owner = proven_owner(host)
    return platform(read_link(f"https://{host}/x")) is not None or bool(owner and _is_all_users(owner[1]))


def _place(host: str) -> tuple[Optional[str], bool]:
    """
    ``(the listed place that this host belongs to, True if the host is the site of one customer there)``.
    In doubt it is not: then the correction needs a path.
    """
    if _SERVICE_HOSTS_RE.fullmatch(host):
        return host, False
    ends = list(_ends(host))
    if storage := next((end for end in ends if end in _STORAGE), None):
        front = host[:-len(storage) - 1]
        return storage, any(not _STORAGE_NAME_RE.fullmatch(label) for label in front.split(".") if label)
    for end in ends:
        if end in _LISTED:
            front = host[:-len(end) - 1]
            if not front or front == "www":
                return end, False
            if (_PLATFORM_KIND.get(end) in _NAMES_OF_CUSTOMERS
                    or _SUFFIXES.extract_str(host, include_psl_private_domains=True).is_private):
                return end, True
            return end, (end in _CUSTOMERS_TOO and front not in _SERVICE_NAMES
                         and not _DATA_CENTRE_RE.fullmatch(front))
    return None, False


def _shared_by(host: str) -> Optional[str]:
    """The listed place or the company whose pages of many people this host shows, None for the site of one owner."""
    end, is_customers = _place(host)
    if is_customers:
        return None
    return end or (proven_owner(host) or (None, None))[1]


def _with_and_without_www(host: str) -> set[str]:
    """
    ``{"site.example", "www.site.example"}`` for either of the two, if the site has one owner.  Only the host itself
    where names in front belong to customers, for the sites of companies, and if nothing in it can be registered.
    """
    bare = host.removeprefix("www.")
    if "." not in bare or bare.startswith("www.") or _is_ip_address(host):
        return {host}
    both = {bare, f"www.{bare}"}
    suffix = _SUFFIXES.extract_str(bare, include_psl_private_domains=True)
    if not suffix.domain or suffix.is_private or any(_place(name)[0] or proven_owner(name) for name in both):
        return {host}
    return both


def _same_hosts(host: str) -> set[str]:
    """The names that show the same pages as this one."""
    end = _shared_by(host)
    if not end:
        return _with_and_without_www(host)
    if end in _STORAGE:
        return {host}
    # Where names in front belong to customers, m is one of them
    names = {"www"} if _PLATFORM_KIND.get(end) in _NAMES_OF_CUSTOMERS or end in _CUSTOMERS_TOO else _SAME_PAGES
    same = {end, *(f"{name}.{end}" for name in names)}
    return same if host in same else {host}


def _imitates(host: str) -> Optional[str]:
    """What a reader is told if this name looks like that of a company, else None."""
    found = lookalike(read_link(f"https://{host}/"))
    return found.reason if found and found.kind in _IMITATIONS else None


def _is_official(domain: str, path: str) -> bool:
    official = [start.strip("/").lower() for place in _PLACES.get(domain, ())
                for start in place.get("official_paths") or ()]
    official += _LISTS["official_paths"].get(domain, ())
    return any((path + "/").startswith(start + "/") for start in (*official, *_OF_THE_SERVICE))


def check(kind: str, address: Address) -> None:
    """
    Raises:
        Wrong: If this kind of correction must not be made for this address.
    """
    host = address.host
    if kind == REVIEWED:
        if address.port is not None:
            raise Wrong("Leave out the port. A review holds for the usual port only.")
        if _is_ip_address(host):
            raise Wrong("This is an IP address, not a name. We can't say who will use it next month.")
        if _is_anyones(host):
            raise Wrong("Anyone can put up a page or a link there, so it can't be marked as reviewed.")
        if address.path:
            raise Wrong("A review holds for the whole site. Leave out the path.")
        if imitation := _imitates(host):
            raise Wrong(f"{imitation} A site like this can't be marked as reviewed.")
        return
    shared, is_customers = _place(host)
    owner = proven_owner(host)
    if is_customers or not shared and not owner:
        return
    if not address.path:
        raise Wrong("Many people have pages there. Enter the path of the page too." if shared else
                    f"This is a site of {owner[0][0]}. Enter the path of the page too.")
    path = _decoded_all(address.path).lower()
    path = _COUNTRY_RE.sub("", path, count=1) or path
    if _is_official(shared or owner[1], path):
        raise Wrong("This is a page of the service itself, not of one of its users.")
    parts = path.split("/")
    if all(part in _CONTAINERS or part.isdigit() and len(part) <= 2 or _LANGUAGE_RE.fullmatch(part)
           or _PROGRAM_RE.fullmatch(part) for part in parts):
        if _BY_VALUES_RE.fullmatch(parts[-1]):
            raise Wrong("Many pages have this path, and only what follows the ? tells them apart. A correction would "
                        "reach pages of other people, so it isn't possible.")
        raise Wrong("Pages of many people start like this. Enter the whole path of the one that is meant.")


# ---------------------------------------------------------------------------
# Which links a correction holds for
# ---------------------------------------------------------------------------

def _spellings(path: str) -> set[str]:
    """What different programs may take this path for."""
    found: set[str] = set()
    for _ in range(_MOST_CODES):
        found.update(_tidy(text) for text in (path, re.split(r"[?#]", path, maxsplit=1)[0]))
        plain = unquote(path)
        if plain == path:
            break
        path = plain
    return found


def _places_of(url: str) -> dict[str, set[str]]:
    """Every site that this link may open -> the paths there."""
    places: dict[str, set[str]] = {}
    text = _seen(url)
    found = find(text)
    for spelling in dict.fromkeys((text, readable(text))):
        try:
            parts = read_link(spelling)
        except ValueError:
            continue
        places.setdefault(parts.host, set()).update(_spellings(parts.path))
    if found and found.site and found.site not in places:
        # After a backslash: paypal.com\@site.example/login, or with codes
        behind = re.split(r"@", unquote(re.split(r"[?#]", readable(text), maxsplit=1)[0]).replace("\\", "/"))[-1]
        places[found.site] = _spellings(behind.partition("/")[2])
    for host in list(places):
        for other in _same_hosts(host) - {host}:
            places.setdefault(other, set()).update(places[host])
        # [::ffff:203.0.113.9] is 203.0.113.9
        if ":" in host and (inside := ipaddress.ip_address(host).ipv4_mapped):
            places.setdefault(str(inside), set()).update(places[host])
    return places


def _is_at(path: str, wanted: str) -> bool:
    return path == wanted or path.startswith(wanted + "/")


def _is_phishing(correction: SiteCorrection, places: dict[str, set[str]]) -> bool:
    paths = places.get(correction.host)
    if paths is None:
        return False
    if not correction.path:
        return True
    wanted, place = _decoded_all(correction.path), _shared_by(correction.host)
    if not place:
        # One owner: other capitals are more likely a way around the correction than another page
        return any(_is_at(path.casefold(), wanted.casefold()) for path in paths)
    if proven_owner(correction.host):
        # paypal.com/us/paypalme/evil shows paypal.com/paypalme/evil
        short = _COUNTRY_ANY_RE.sub("", wanted, count=1)
        wanted = short if _starts_with_word(short) else wanted
        if _starts_with_word(wanted):
            paths = paths | {_COUNTRY_ANY_RE.sub("", path, count=1) for path in paths}
    return any(_is_at(_same_letters(path, place), _same_letters(wanted, place)) for path in paths)


def _starts_with_word(path: str) -> bool:
    return path.partition("/")[0].lower() in _CONTAINERS


def _same_letters(path: str, place: str) -> str:
    """A path on a place of many people, in small letters as far as capitals don't matter there."""
    parts = path.split("/")
    first, name = parts[0].lower(), None
    if place in _NAMED and not first.startswith("+"):       # t.me/+AbC is a code
        name = 1 if first in _BEFORE_NAMES else 0 if first not in _CONTAINERS else None
    # What follows the name can be a code again: reddit.com/r/name/s/AbC
    return "/".join(part.casefold() if number == name or part.lower() in _CONTAINERS else part
                    for number, part in enumerate(parts))


def _has_visitors(path: str) -> bool:
    """True for a path under which sites often keep what their visitors wrote or sent."""
    return any(part in _USERS_PARTS or part == "wp-content"
               for spelling in _spellings(path) for part in spelling.casefold().split("/"))


# The visitor's own account, and nothing below it.  /user/ada is somebody's page
_ACCOUNT_PAGE_RE = re.compile(r"/(?:users?|account|profile)/(?:settings|login|logout|register|password|orders|"
                              r"preferences|notifications)/?")


def _is_ordinary_path(path: str) -> bool:
    return _is_plain_path(path) and (bool(_ACCOUNT_PAGE_RE.fullmatch(path)) or not _has_visitors(path))


# What may follow the ?, by its name in small letters and with _ for -
_EMAILS = frozenset("email mail e_mail user_email login_email".split())
_WORDS_ONLY = frozenset("ref from location code".split())       # of the names that _sends_on() knows
# Codes that a site makes for itself -> the most characters.  Not "state", in which sign-in pages keep where to go
# next, and not "key" or "id", which can name a file or a page of somebody
_CODES = {**dict.fromkeys("token sid session sessionid session_id csrf csrf_token nonce sig signature hash".split(), 64),
          **dict.fromkeys("gclid fbclid msclkid".split(), 200)}
_NAME_RE = re.compile(r"[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_EMAIL_RE = re.compile(rf"(?=[^@]{{1,64}}@.{{1,253}}$)[A-Za-z0-9_-]+(?:[.+][A-Za-z0-9_-]+)*@(?:{_LABEL}\.)+[A-Za-z]{{2,24}}")
_CODE_RE = re.compile(r"[A-Za-z0-9_-]*")
_OWN_PATH_RE = re.compile(r"/[A-Za-z0-9/._-]*")


def _is_ordinary_query(query: str, host: str, is_inside: bool = False) -> bool:
    """
    True if nothing after the ? can name another site, as far as the text shows.

    Args:
        query:     As it stands in the link.
        host:      The site of the link.
        is_inside: It belongs to an address that is itself a value.  No name there may lead on.
    """
    seen: set[str] = set()
    for pair in filter(None, query.split("&")):
        name, _, value = pair.partition("=")
        name, value = unquote(name), unquote(value)     # once, as the site does.  A % that is left is refused below
        if not _NAME_RE.fullmatch(name) or not _is_plain_value(name):
            return False
        # Programs differ in which of two they take, and in how they read a - in a name
        same = re.sub(r"[-_]", "", name.lower())
        if same in seen:
            return False
        seen.add(same)
        if not _is_plain_query(pair) if name.lower() in _CAMPAIGN else not _is_ordinary_value(name, value, host, is_inside):
            return False
    return True


def _is_ordinary_value(name: str, value: str, host: str, is_inside: bool) -> bool:
    kind = name.lower().replace("-", "_")
    if is_inside and _sends_on(name, any_word=True):
        return False
    if kind in _EMAILS:
        return _is_plain_value(value) or bool(_EMAIL_RE.fullmatch(value))
    if kind in _CODES:
        return (len(value) <= _CODES[kind] and bool(_CODE_RE.fullmatch(value))
                and not _may_be_number(value) and not _hides_address(value))
    if kind in _WORDS_ONLY:
        return ((_is_plain_value(value) or kind == "code" and _is_plain_code(value) and not _may_be_number(value))
                and not _FOUR_NUMBERS_RE.fullmatch(value) and not _hides_address(value))
    if _sends_on(name, any_word=True):
        return _is_own_address(value, host)
    return _is_plain_value(value)


def _is_own_address(value: str, host: str) -> bool:
    """``/account`` or ``https://site.example/account``, for the site that the link itself leads to."""
    own = f"https://{host}"
    if value == own:
        return True
    path, _, query = value.removeprefix(own).partition("?")
    return (bool(_OWN_PATH_RE.fullmatch(path)) and _is_ordinary_path(path)
            and _is_ordinary_query(query, host, is_inside=True))


# 203-0-113-9 is read as an IP address by some services
_FOUR_NUMBERS_RE = re.compile(r"\d{1,3}(?:[-_]\d{1,3}){3}")


def _may_be_number(code: str) -> bool:
    """True for every way to write an IP address as one number: 3405803785, 0xCB007109, 031300070411, CB007109."""
    plain = re.sub(r"[-_]", "", code)
    return bool(re.match(r"0x", plain, re.I) or re.fullmatch(r"\d{8,}|[0-9a-f]{8}", plain, re.I)
                or _FOUR_NUMBERS_RE.fullmatch(code))


_CODES_IN_CODES = 4
_SHORT_TEXT, _LONG_TEXT = 8, 12      # random codes seldom give so many letters: as a whole, in a part
_READABLE_RES = {least: re.compile(rb"[ -~]{%d,}" % least) for least in (4, 7, 10)}
# Part of an address in a longer text: evil.example, //, %2F, https:, 2001:db8::1, 203.0.113.9
_ADDRESS_RE = re.compile(rb"[a-z0-9-]{2,}\.[a-z]{2,}|[a-z0-9-]\.[a-z]{3,}|[/\\]{2}[a-z0-9\[]|[a-z0-9\]][/\\]{2}|"
                         rb"%[2-7][0-9a-f]|localhost|https?:|:s?ptth|::[0-9a-f]|\d{1,3}(?:\.\d{1,3}){3}", re.I)
_SHORT_ADDRESS_RE = re.compile(rb"[a-z0-9-]+\.[a-z0-9-]+", re.I)          # t.co, also from behind
_MAYBE_CODE_RE = re.compile(rb"[A-Za-z0-9_+/-]{7,}")
# Two alphabets.  Hex digits alone are read as hex
_BASE32 = ((r"[A-Za-z2-7]{7,}", base64.b32decode), (r"(?=[0-9A-Fa-f]*[G-Vg-v])[0-9A-Va-v]{7,}", base64.b32hexdecode))


def _readings(code: str) -> Iterable[tuple[bytes, bool, bool]]:
    """
    What a code of letters, numbers, - and _ stands for as hex, base32 and base64, wherever it begins in the text.
    With it True if that is nearly all of the text, and True if it is written in a way that nobody uses:
    base32 in capitals and small letters.
    """
    for text in dict.fromkeys((code, re.sub(r"[-_]", "", code))):
        for run in re.findall(r"[0-9A-Fa-f]{8,}", text):
            for start in range(2):
                yield bytes.fromhex(run[start:len(run) - (len(run) - start) % 2]), len(run) > len(text) - 4, False
        for letters, read in _BASE32:
            for run in re.findall(letters, text):
                is_mixed, run = not (run.isupper() or run.islower()), run.upper()
                for start in range(min(8, len(run) - 6)):
                    part = run[start:]
                    part = part[:len(part) - {1: 1, 3: 1, 6: 1}.get(len(part) % 8, 0)]      # no whole letter
                    yield read(part + "=" * (-len(part) % 8)), len(run) > len(text) - 4, is_mixed
        for start in range(min(4, max(0, len(text) - 5))):
            part = text[start:]
            part = part[:len(part) - (len(part) % 4 == 1)]
            yield base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)), True, False


def _hides_address(code: str, depth: int = _CODES_IN_CODES) -> bool:
    """
    True if an address or any other text can be read out of a code, forwards or backwards, also if it was coded
    several times.  What a random code gives is no text.
    """
    code = re.sub(r"[^A-Za-z0-9_-]", "-", code)                  # the spaces between plain words
    if re.search("localhost|tsohlacol", code, re.I):
        return True
    for text in (code, code[::-1]):
        for data, is_all, is_mixed in _readings(text):
            data = data.replace(b"\0", b"")                     # letters of two bytes
            if len(data) < 6 and _SHORT_ADDRESS_RE.fullmatch(data):
                return True
            if len(data) >= (_SHORT_TEXT if is_all else _LONG_TEXT) and _is_text(data):
                return True
            # A long random code has more of everything, so there a part must be longer to count
            least = 10 if is_mixed and not (is_all and len(data) < 16) else 4 if len(data) < 12 else 7
            runs = _READABLE_RES[least].findall(data)
            if any(_ADDRESS_RE.search(run) or len(data) < 24 and _ADDRESS_RE.search(run[::-1]) for run in runs):
                return True
            if depth > 1 and any(_hides_address(run.decode().replace("+", "-").replace("/", "_"), depth - 1)
                                 for run in _MAYBE_CODE_RE.findall(data)):
                return True
    return False


def _is_text(data: bytes) -> bool:
    """True for letters and signs of any language.  The last byte may be half of something."""
    for part in (data, data[:-1] if len(data) > _SHORT_TEXT else b"\0"):
        try:
            if re.sub(r"[\t\r\n]", "", part.decode()).isprintable():
                return True
        except UnicodeDecodeError:
            pass
    return False


def _has_trick(url: str, parts: Parts) -> bool:
    """As has_trick() in link_rules/places.py, with more that may follow the ?."""
    query = url.strip().partition("#")[0].partition("?")[2]     # read_link() has undone double codes in parts.query
    return (not _PLAIN_START_RE.match(url.strip())          # words before an @, backslashes, a broken start
            or parts.written_host.lower() != parts.host     # codes or foreign letters in the name
            or is_request_page(url, parts.host)
            or any(_sends_on(label) for label in parts.host.split(".")[:-2])
            or not _is_ordinary_path(parts.path)
            or not _is_ordinary_query(query, parts.host)
            or not _is_plain_value(unquote(parts.fragment)))


def _is_reviewed(correction: SiteCorrection, url: str) -> bool:
    try:
        parts = read_link(url)
    except ValueError:
        return False
    usual = {"https": 443, "http": 80}.get(url.strip().partition(":")[0].lower(), 80)
    return not (parts.host != correction.host or parts.port not in (None, usual) or find(url) or _has_trick(url, parts)
                or hides_destination(parts) or service_at(url, parts) or platform(parts) or _is_anyones(parts.host)
                or _imitates(parts.host))


def _open():
    """SQL: corrections that hold now."""
    return SiteCorrection.ended_at.is_(None) & or_(SiteCorrection.expires_at.is_(None),
                                                   SiteCorrection.expires_at > func.now())


def find_for(session: Session, links: Sequence[tuple[Optional[str], bool]]) -> list[Optional[SiteCorrection]]:
    """
    The correction that holds for each link now, None if there is none.  One query for all.

    Args:
        links: ``(the submitted link or None, True if a message was submitted with it)``.
               Links inside a message are not corrected.
    """
    places = [_places_of(url) if url else {} for url, _ in links]
    hosts = {host for found in places for host in found}
    if not hosts:
        return [None] * len(links)
    by_host: dict[str, list[SiteCorrection]] = {}
    for row in session.scalars(select(SiteCorrection).where(SiteCorrection.host.in_(hosts), _open())
                               .order_by(SiteCorrection.id.desc())):
        by_host.setdefault(row.host, []).append(row)
    answers: list[Optional[SiteCorrection]] = []
    for (url, has_message), found in zip(links, places):
        near = sorted((row for host in found for row in by_host.get(host, ())), key=lambda row: -row.id)
        answers.append(
            next((row for row in near if row.kind == PHISHING and _is_phishing(row, found)), None)
            or next((row for row in near if row.kind == REVIEWED and not has_message and _is_reviewed(row, url)), None))
    return answers


def level(own: str, correction: Optional[SiteCorrection]) -> str:
    """The level that people see."""
    return LEVELS[correction.kind] if correction else own


def describe(correction: Optional[SiteCorrection]) -> Optional[dict[str, Any]]:
    """For the API."""
    if correction is None:
        return None
    day = correction.created_at.astimezone(timezone.utc).date()
    when = f"{day.day} {day:%B %Y}"
    text = (f"A person at {PRODUCT_NAME} reviewed this and marked it as known phishing on {when}."
            if correction.kind == PHISHING else
            f"A person at {PRODUCT_NAME} reviewed this site on {when} and found no phishing. "
            "That does not prove it is safe.")
    return {"kind": correction.kind, "reviewed_on": day.isoformat(), "text": text}


# ---------------------------------------------------------------------------
# Making and ending one, for the admin site
# ---------------------------------------------------------------------------

def need_room(session: Session, kind: str, address: Address) -> None:
    """
    Nobody else can make a correction for this site until the transaction ends.

    Raises:
        Wrong: If this one is not possible, or if there is one that does not go with it.
    """
    check(kind, address)
    names = _with_and_without_www(address.host)
    # One change at a time for a site, until the transaction ends.  Both names have the same lock
    session.execute(select(func.pg_advisory_xact_lock(_LOCK_SPACE, func.hashtext(min(names, key=len)))))
    for row in session.scalars(select(SiteCorrection).where(SiteCorrection.host.in_(names), _open())):
        # As it was entered, if that was the other of the two names
        entered = "" if row.host == address.host else f" It was entered as {written(row.host, row.path)}."
        if row.kind != kind:
            raise Wrong(f"There is a correction of the other kind for this site.{entered} End that one first.")
        if row.path == address.path and (kind == PHISHING or not entered):
            raise Wrong(f"There is a correction for this address already.{entered}")


def make(session: Session, kind: str, address: Address) -> SiteCorrection:
    """
    Raises:
        Wrong: As need_room().
    """
    need_room(session, kind, address)
    # One that has expired must not keep its address
    session.execute(update(SiteCorrection).where(SiteCorrection.host == address.host, SiteCorrection.ended_at.is_(None),
                                                 SiteCorrection.expires_at <= func.now())
                    .values(ended_at=SiteCorrection.expires_at).execution_options(**_NO_SYNC))
    row = SiteCorrection(kind=kind, host=address.host, path=address.path,
                         expires_at=func.now() + timedelta(days=REVIEWED_DAYS) if kind == REVIEWED else None)
    session.add(row)
    session.flush()
    return row


def end(session: Session, correction_id: int) -> bool:
    """False if it has ended already, or if there is no such correction."""
    return session.execute(update(SiteCorrection).where(SiteCorrection.id == correction_id, _open())
                           .values(ended_at=func.now()).execution_options(**_NO_SYNC)).rowcount == 1
