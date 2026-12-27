"""
backend/url_extractor/link_signals.py
=====================================
Signs in the text of a link that the 23 features of the first model do not see.
Text only: nothing here opens, resolves or looks up a link.

    signal_features(link)   numbers for a model, in the order of SIGNAL_NAMES
    reasons(link)           the same findings in plain words, strongest first

Four groups, which scripts/measure_link_signals.py can measure one by one:

  lookalike    The site uses the name of a well-known company (companies.json)
               and is not on the company's list: micros0ft, paypa1, faceboook,
               paypal-login, paypal.com.evil.example, names in foreign letters.
  platform     Anyone can make a page there: site builders, cloud hosting, shared
               files, forms, short links, free names for home computers.
  hidden       The real destination is not what it seems: an address inside the
               link, an IP address, words before an @, letters written as codes.
  misleading   The shape of the site name: ".com" in the middle, many hyphens,
               "https" or "www" as part of a name, an unusual port.

Rules that keep ordinary names out of the lookalike group
----------------------------------------------------------
  * A site under any address of any listed company never counts, unless anyone can
    make pages there (sites.google.com).
  * A company name that is also a word or a short code (Apple, Chase, Visa, UPS)
    counts only as a whole word beside a pressing word such as "login", or with a
    digit in place of a letter (app1e).  "purchase" and "pineapple" do not count.
  * One wrong letter counts only for names of six letters or more, and not if the
    result is a known word or another firm (NEAR_WORDS).
  * An exact name with another ending (company.xx) is reported apart.  It may be a
    genuine national site that the list does not have.

A question mark and what follows it: almost no genuine link in the first data set
had one, because of how it was collected.  So no number here says that a link has
a query or how long it is.  Only what is hidden in it is reported, in the signals
named in QUERY_SIGNALS, which can be measured only on data whose genuine links
kept their queries.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from pathlib import Path
from typing import NamedTuple, Optional
from urllib.parse import unquote

import idna

from backend.message_checks.user_pages import is_user_page
from backend.url_extractor.feature_extractor import _SUFFIXES, _URL_SHORTENERS, _is_ip_address
from backend.utils.helpers import extract_hostname

# The company list of the message checks.  Their code is not used, apart from
# user_pages.py: a change to it must not change the score of a link.
COMPANIES_PATH = Path(__file__).resolve().parent.parent / "message_checks" / "companies.json"

# ---------------------------------------------------------------------------
# Reading a link
# ---------------------------------------------------------------------------

_IGNORED_RE = re.compile(r"[\t\r\n]")
_SCHEME_RE = re.compile(r"^(?:https?|ftp):[/\\]*", re.I)
# "%2520" is "%20" that was encoded again, which some programs do to every link
_ENCODED_AGAIN_RE = re.compile(r"%(?:25)+(?=[0-9a-f]{2})", re.I)


def is_under(host: str, domain: str) -> bool:
    """True for the domain itself and for every name in front of it."""
    return host == domain or host.endswith("." + domain)


def site_of(host: str) -> str:
    """
    The part of a host that one owner controls: ``a.bank.com`` -> ``bank.com``.

    Private suffixes count here, so two names on github.io are two sites.
    """
    if not host or _is_ip_address(host):
        return host
    found = _SUFFIXES.extract_str(host, include_psl_private_domains=True)
    return f"{found.domain}.{found.suffix}" if found.domain and found.suffix else host


class Parts(NamedTuple):
    """A link taken apart, without changing its letters."""

    host: str                 # as a browser would open it, lowercase and in ASCII
    before_at: str            # user name and password in front of an "@"
    written_host: str         # the host as it was written
    port: Optional[int]
    path: str
    query: str
    fragment: str


def read_link(url: str) -> Parts:
    """
    Raises:
        ValueError: If the link has no valid host.
    """
    host = extract_hostname(url)
    text = _ENCODED_AGAIN_RE.sub("%", _IGNORED_RE.sub("", url).strip())
    scheme = _SCHEME_RE.match(text)
    text = text[scheme.end():] if scheme else text.lstrip("/\\")
    authority = re.split(r"[/\\?#]", text, maxsplit=1)[0]
    rest, _, fragment = text[len(authority):].partition("#")
    path, _, query = rest.partition("?")
    before_at, _, written = authority.rpartition("@")
    port = re.search(r"(?<=[^:]):(\d{1,5})$", written)
    return Parts(host, before_at, written[:port.start()] if port else written,
                 int(port.group(1)) if port else None, path, query, fragment)


# ---------------------------------------------------------------------------
# Company names
# ---------------------------------------------------------------------------

# Names that are also words, places, people or short codes.  Beside the names that
# companies.json marks with exact_case.
_ORDINARY = frozenset("""
    outlook office windows azure android messenger skype booking meta live audible teams
    amazon steam discover evri correos wise poste firstbank usbank accessbank incometax
    standardbank singpost revenue santander sparkasse aws amex cra ato sbi gtco posb
    rbc td citi nab anz ing dbs fnb absa uba irs nhs dvla sars firs iras ups gls dpd
    msn bing ameli elster indiapost anpost nzpost dhl usps itau jpmorgan intuit
    income mygov canada stanbic gmail telegram royalbank
""".split())
# Labels of company domains that say nothing about the company
_NOT_NAMES = frozenset("""
    me mac a x g goo fb db ml td nu gov my ros tax cloud force site aka lnkd wa bank
    primevideo icici hdfc theaccesscorporation revenue canada disney bofa correosexpress
    banco mabanque youtu myhermes secureserver media-amazon gstatic windows office live azure android echosign news sbi singpass
""".split())

# Real words, people and firms that are one letter away from a company name
NEAR_WORDS = frozenset("""
    goggle goggles googly gogle boogle foogle google amazons amazona amazing amazonia
    tweeter twister witter twitters stripes binary balance balances finance adore abode
    barclay barkley berkeleys linked linkedln linkin revolt revolute dropbar droplox
    walmarts samson samsun spotty spotlight shopify shoppe shopper shoppee
    natwist western netfix netflux gitlab githubs telegrams telegraph telegraf
    instagrams fedora venom vemo klara klarnas airbnbs airbus sales salesforces
    oktan docusigns facebooks whatsapps payday paypals paypoint payal
    metamark metamasks coinbases coinbox bradescos westpacs westpark aramix aramexx
    singpasses nubanks unibank newbank paystacks paystub payslack scotiabanks
    citibanks citybank capitalones barclaycards zenithbanks mastercards youtubers youtubes
    hotmails hotmall xboxes shopees
    jumias jumbos icloud cloud clouds iclouds adobes gmails quickbook quickbooking
    paypay mcloud vcloud ncloud ecloud mastercare postal postnet adobo dove acloud atwitter
    haystack palpal papal parpal postil ramex titter twinter twitten twittery zwitter moneygrams royalmails postnls ebays ebay hsbc
""".split())

# Words that beside a company name ask for something
_PRESSING = frozenset("""
    login logon signin sign secure security secured safe verify verified verification
    verif account accounts acct support help helpdesk helpcenter update updates confirm confirmation
    service services servicing billing invoice bill pay payment payments wallet recovery recover
    unlock restore online auth authenticate authentication portal customer client clients
    center centre appeal case claim refund delivery track tracking parcel package redelivery
    reward rewards gift bonus prize password reset alert notice notification warning
    suspended limited blocked id user users access webmail mail validate validation activate
    connect web app official team desk care cs info
    conta cliente clientes seguro segura seguridad acceso cuenta verificar pago pagos entrega
    compte connexion securite suivi livraison colis kunde kunden konto sicherheit anmelden
    paket verifica accesso sicurezza cliente entrar
""".split())


# Beside an ordinary word these say nothing: "wise-online", "slack-team", "steam-center"
_MILD = frozenset("online web app info team care center centre desk pay gift user cs".split())
# Words too, but long and particular enough for a wrong letter beside a pressing word
_PARTICULAR = frozenset("amazon telegram messenger santander sparkasse".split())


def _plain(name: str) -> str:
    """``Itaú`` -> ``itau``, ``Disney+`` -> ``disney``"""
    letters = unicodedata.normalize("NFKD", name.lower())
    return "".join(ch for ch in letters if ch.isascii() and ch.isalnum())


class _Names(NamedTuple):
    strong: dict[str, str]          # name as in a link -> company
    ordinary: dict[str, str]        # names that are also words or short codes
    by_shape: dict[str, str]        # shape -> name, see _shape()
    one_letter_off: dict[str, str]  # wrong spelling -> name
    official: dict[str, set[str]]   # address -> companies


# Characters that look alike, for a reader in a hurry
_SAME_SHAPE = str.maketrans({"0": "o", "1": "l", "i": "l", "3": "e", "4": "a", "5": "s", "7": "t",
                             "8": "b", "9": "g", "2": "z"})


def _shape(word: str) -> str:
    """Two words with the same shape look alike: ``rnicr0soft`` and ``microsoft``."""
    return word.replace("rn", "m").replace("vv", "w").translate(_SAME_SHAPE)


def _one_letter_off(name: str) -> set[str]:
    """Every spelling with one letter missing, added, wrong or two swapped."""
    letters = "abcdefghijklmnopqrstuvwxyz"
    cuts = [(name[:at], name[at:]) for at in range(len(name) + 1)]
    return ({a + b[1:] for a, b in cuts if b} | {a + b[1] + b[0] + b[2:] for a, b in cuts if len(b) > 1}
            | {a + ch + b[1:] for a, b in cuts if b for ch in letters}
            | {a + ch + b for a, b in cuts for ch in letters}) - {name}


def _load_names() -> _Names:
    listed = json.loads(COMPANIES_PATH.read_text(encoding="utf-8"))["companies"]
    strong, ordinary, official = {}, {}, {}
    for company in listed:
        domains = [*company["domains"], *company.get("unconfirmed", ())]
        for domain in domains:
            official.setdefault(domain, set()).add(company["name"])
        names = [_plain(name) for name in (company["name"].removesuffix(".com"),
                                           *company.get("also", ()))]
        # The domain says how the name is written in a link: americanexpress, hotmail
        labels = [_SUFFIXES.extract_str(domain).domain for domain in domains]
        names += [_plain(label) for label in labels if label not in _NOT_NAMES and len(label) >= 5]
        for position, name in enumerate(names):
            if len(name) < 3 or name in _NOT_NAMES:
                continue
            is_word = name in _ORDINARY or (position == 0 and company.get("exact_case"))
            (ordinary if is_word else strong).setdefault(name, company["name"])
    for name in ordinary:
        strong.pop(name, None)
    every = {**ordinary, **strong}
    wrong: dict[str, str] = {}
    for name in [*strong, *(_PARTICULAR & ordinary.keys())]:
        # Short bank names are one letter apart from each other: ubank, tcbank, netbank
        if len(name) >= 6 and not (name.endswith("bank") and len(name) < 8):
            for spelling in _one_letter_off(name):
                if spelling not in every and spelling not in NEAR_WORDS:
                    wrong.setdefault(spelling, name)
    return _Names(strong, ordinary, {_shape(name): name for name in every if len(name) >= 4},
                  wrong, official)


_NAMES = _load_names()


def _company(name: str) -> str:
    return _NAMES.strong.get(name) or _NAMES.ordinary[name]


def owners(host: str) -> set[str]:
    """The listed companies that a host belongs to, confirmed or not."""
    labels = host.split(".")
    return set().union(*(_NAMES.official.get(".".join(labels[start:]), ()) for start in range(len(labels))))


# Letters of other alphabets that look like Latin ones
_FOREIGN_SHAPES = str.maketrans(
    "абвгԁеёһіїјкӏмнорԛгѕтцԝхуѵʏαβεηικνορτυχωıłɑɡɩոսօցհⅼοøđħŧ",
    "abbrdeehiijklmhopqrstuwxyvyabenikvoptuxwiiaginuoghloodht")


def _latin_shape(label: str) -> str:
    """How a label in foreign letters reads at a glance: ``раураl`` -> ``paypal``."""
    # NFKD takes accents off, so "ł" and similar need the table above
    return _plain(label.translate(_FOREIGN_SHAPES))


def _script(letter: str) -> str:
    return unicodedata.name(letter, "UNKNOWN").split(" ")[0]


# Written together in one word by genuine names
_JAPANESE = {"CJK", "HIRAGANA", "KATAKANA", "KATAKANA-HIRAGANA", "FULLWIDTH", "IDEOGRAPHIC"}


def _mixes_alphabets(label: str) -> bool:
    """Latin beside Greek, Cyrillic or similar in one word."""
    scripts = {_script(ch) for ch in label if ch.isalpha()} - _JAPANESE - {"HANGUL", "LATIN"}
    has_latin = any(_script(ch) == "LATIN" for ch in label if ch.isalpha())
    return len(scripts) > 1 or bool(scripts & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"} and has_latin)


def _in_letters(label: str) -> str:
    """``xn--mnchen-3ya`` -> ``münchen``"""
    if not label.startswith("xn--"):
        return label
    try:
        return idna.decode(label)
    except (idna.IDNAError, UnicodeError):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label


# ---------------------------------------------------------------------------
# a. Lookalike names
# ---------------------------------------------------------------------------

class Lookalike(NamedTuple):
    kind: str
    company: str
    reason: str


_WORD_RE = re.compile(r"[a-z]+|\d+")
# "paypal.com" inside a host, followed by a dot or a hyphen: paypal.com-login.example
_PRESSING_LONG = tuple(sorted((word for word in _PRESSING if len(word) >= 4), key=len, reverse=True))


def _tokens(label: str) -> list[str]:
    return [token for token in re.split(r"[-_]", label) if token]


def _only_pressing(rest: str) -> bool:
    """True if letters run together are pressing words: ``securelogin24``."""
    rest = rest.strip("0123456789")
    if not rest:
        return True
    return rest in _PRESSING or any(
        rest.startswith(word) and _only_pressing(rest[len(word):]) for word in _PRESSING_LONG)


def _is_pressed(tokens: list[str], skip: str) -> bool:
    return any(_only_pressing(token) and not token.isdigit() for token in tokens if token != skip)


def _compare_word(word: str, pressed: bool = False) -> Optional[tuple[str, str]]:
    """``(kind, name)`` for one word that imitates a company name but is not the name."""
    if word in _NAMES.strong or word in _NAMES.ordinary or word in NEAR_WORDS:
        return None
    name = _NAMES.by_shape.get(_shape(word)) if len(word) >= 4 else None
    if name:
        letter_for_digit = any(ch.isdigit() for ch in word)
        two_for_one = any(pair in word and pair not in name for pair in ("rn", "vv"))
        # Without a digit only long names count: "appie" is a word, "lnstagram" is not
        if letter_for_digit or (len(name) >= 6 and (two_for_one or name in _NAMES.strong)):
            return "swap", name
    name = _NAMES.one_letter_off.get(word)
    # "telegrram-web" is meant to be Telegram, "telegrar" alone may be anything
    return ("typo", name) if name and (name in _NAMES.strong or pressed) else None


def _look_at_label(label: str, others: list[str]) -> Optional[tuple[str, str]]:
    """
    ``(kind, name)`` for one label of a host.

    Args:
        others: Words of the other labels, which can hold the pressing word.
    """
    tokens = _tokens(label)
    joined = "".join(tokens)
    # "l-cloud" is not "icloud": single letters are not run together
    together = [joined] if all(len(token) > 1 for token in tokens) else []
    for word in dict.fromkeys([*tokens, *together]):
        # "faceb00k2" and "paypa1-24": try the word without digits at its end too
        for form in dict.fromkeys([word, word.rstrip("0123456789")]):
            found = _compare_word(form, _is_pressed(tokens, word))
            # "ntt-west" is not "natwest"
            if found and (found[0] == "swap" or word in tokens):
                return found

    if joined in _NAMES.strong:
        return ("exact", joined) if len(tokens) == 1 else ("added", joined)
    if joined in _NAMES.ordinary:
        return ("exact_word", joined)

    words = [*tokens, *others]
    for token in tokens:
        bare = token.strip("0123456789")
        for form in (token, bare):
            if form in _NAMES.strong:
                pressed = _is_pressed(words, token)
                return ("pressed" if pressed else "added"), form
            if form in _NAMES.ordinary and _is_pressed([t for t in tokens if t not in _MILD], token):
                return "pressed", form

    # Written together: paypallogin, securepaypal, whatsappweb
    for token in tokens:
        for name in _NAMES.strong:
            if len(name) < 5 or name not in token:
                continue
            before, _, after = token.partition(name)
            if _only_pressing(before) and _only_pressing(after):
                return "pressed", name
            if len(name) >= 8 and (not before or not after):
                return "added", name
        # An ordinary word only if nothing but a pressing word is beside it
        for name in _NAMES.ordinary:
            if len(name) >= 5 and token != name and name in token:
                before, _, after = token.partition(name)
                rest = (before + after).strip("0123456789")
                if len(rest) >= 5 and not (before and after) and _only_pressing(rest):
                    return "pressed", name
        # The same with a digit in place of a letter: paypa1login
        if any(ch.isdigit() for ch in token) and len(token) > 6:
            for name in _NAMES.strong:
                if len(name) >= 6 and name not in token:
                    at = _shape(token).find(_shape(name))
                    if at >= 0 and any(ch.isdigit() for ch in token[at:at + len(name)].strip("0123456789")):
                        return "swap", name
    return None


# {part} is "The site name" or, for a name in front of the real site, words that say so
_NOT_LISTED = "This address is not one of the {company} sites that we know, but our list is not complete."
_WORDS_FOR_KIND = {
    "foreign": "{part} has letters from another alphabet and reads like {company}.",
    "swap": "{part} looks like {company}, but some characters are different.",
    "typo": "{part} is almost spelled like {company}: one letter is different, missing, extra or swapped.",
    "front": "The link shows a web address of {company} at the start, but it goes to {site}.",
    "pressed": "{part} has the name {company} together with a word such as “login” or “support”. " + _NOT_LISTED,
    "added": "{part} contains the name {company}. " + _NOT_LISTED,
    "exact": "{part} is {company}, with an ending that we do not know from this company. "
             "It may be a genuine site: our list is not complete.",
    # Also true of genuine sites, so it says no more than what is there
    "subdomain": "The name {company} is in front of the real site, {site}. A name in front does not show who runs "
                 "a site, and genuine sites use such names too.",
    "path": "The name {company} is only in the part after the site name.",
}
LOOKALIKE_KINDS = tuple(_WORDS_FOR_KIND)


def lookalike(parts: Parts) -> Optional[Lookalike]:
    """The strongest sign that a link imitates a listed company, or None."""
    host = parts.host
    if _is_ip_address(host):
        return None
    may_be_anyones = is_user_page("https://" + host + (parts.path or "/"), host)
    owned_by = owners(host)
    if owned_by and not may_be_anyones:
        return None

    site, labels = _site_and_labels(host, may_be_anyones)
    name, in_front = labels[-1] if labels else "", labels[:-1]
    if in_front and in_front[0] == "www":
        in_front = in_front[1:]
    if not name:
        return None

    def result(kind: str, found: str) -> Optional[Lookalike]:
        company = _company(found)
        if company in owned_by:             # onedrive.live.com is Microsoft's
            return None
        return Lookalike(kind, company, _WORDS_FOR_KIND[kind].format(
            company=company, site=real_site, part=(
                f"The part in front of the real site ({real_site})" if seen_in_front else "The site name")))

    # What a reader is told is the real site: the registered name, also on a platform
    registered = _SUFFIXES.extract_str(host)
    real_site = f"{registered.domain}.{registered.suffix}" if registered.suffix else ".".join(host.split(".")[-2:])
    name_is_in_front = name != real_site.split(".")[0]
    seen_in_front = name_is_in_front
    for label in (name, *in_front):
        seen_in_front = name_is_in_front or label is not name
        if label.startswith("xn--"):
            letters = _in_letters(label)
            seen = _latin_shape(letters)
            company = _NAMES.strong.get(seen) or _NAMES.ordinary.get(seen)
            if company and _plain(company) == _plain(letters) and not _mixes_alphabets(letters):
                continue                    # "itaú": the company's own spelling
            if company:
                return result("foreign", seen)
            found = _look_at_label("-".join(_latin_shape(token) for token in _tokens(letters)), [])
            if found and found[0] in ("pressed", "added", "exact"):
                return result("foreign", found[1])

    seen_in_front = name_is_in_front
    if front := _address_in_front(name, in_front):
        return result("front", front)

    others = [token for label in in_front for token in _tokens(label)]
    found = _look_at_label(name, others)
    if found and found[0] != "exact_word":
        return result(*found)
    seen_in_front = True
    for label in reversed(in_front):
        found = _look_at_label(label, [])
        if found and found[0] in ("swap", "typo"):
            return result(*found)
        if found and found[0] in ("pressed", "added", "exact"):
            return result("subdomain", found[1])

    for piece in re.split(r"[/.]", unquote(parts.path).lower()):
        for token in (_plain(piece), *re.split(r"[-_+ ]", piece)):
            if token in _NAMES.strong:
                return result("path", token)
    return None


def _site_and_labels(host: str, may_be_anyones: bool) -> tuple[str, list[str]]:
    """
    The part one owner controls, and the labels up to the name that this owner chose.

    ``a.b.evil.co.uk`` -> ``evil.co.uk``, ``["a", "b", "evil"]``.  On a platform the
    name in front of it is the chosen one: ``pay.weebly.com`` -> ``["pay"]``.
    """
    site = site_of(host)
    labels = host.split(".")
    if site == host and not _SUFFIXES.extract_str(host).suffix:
        return site, labels[:-1]
    own = len(site.split("."))
    chosen = labels[:len(labels) - own]
    is_private = _SUFFIXES.extract_str(host, include_psl_private_domains=True).is_private
    if may_be_anyones and not is_private:
        return site, chosen
    return site, chosen + [site.split(".")[0]]


def _address_in_front(name: str, in_front: list[str]) -> Optional[str]:
    """A whole company address before the real name: ``paypal.com.evil.example``."""
    text = ".".join([*in_front, name])
    for found in re.finditer(r"(?:^|[.-])([a-z0-9-]+?)[.-](com|net|org|co|de|fr|it|es|uk|nl|jp|br|me|us)(?=[.-])", text):
        label = _plain(found.group(1).split("-")[-1])
        if label in _NAMES.strong or (label in _NAMES.ordinary and f"{label}.{found.group(2)}" in _NAMES.official):
            return label
    return None


# ---------------------------------------------------------------------------
# b. Pages anyone can make
# ---------------------------------------------------------------------------

# Written from general knowledge.  Services with customer names are also covered by
# the private part of the Public Suffix List, and more places by user_pages.json.
_PLATFORMS: dict[str, tuple[str, ...]] = {
    "builder": (
        "weebly.com", "weeblysite.com", "wixsite.com", "wixstudio.io", "wixstudio.com", "editorx.io",
        "godaddysites.com", "webflow.io", "squarespace.com", "framer.app", "framer.website", "framer.ai",
        "wordpress.com", "blogspot.com", "blogger.com", "sites.google.com", "strikingly.com",
        "mystrikingly.com", "site123.me", "jimdosite.com", "jimdofree.com", "jimdo.com", "carrd.co",
        "webnode.com", "webnode.page", "ucraft.net", "tilda.ws", "yolasite.com", "simplesite.com", "bravesites.com",
        "duda.co", "notion.site", "gitbook.io", "typedream.app", "softr.app", "bubbleapps.io",
        "myshopify.com", "square.site", "ecwid.com", "bigcartel.com", "odoo.com", "teachable.com",
        "webador.com", "zyrosite.com", "hostingersite.com", "swipepages.net", "unbouncepages.com",
        "clickfunnels.com", "myclickfunnels.com", "leadpages.co", "lpages.co", "instapage.com",
        "hubside.fr", "e-monsite.com", "over-blog.com", "tumblr.com", "livejournal.com",
        "substack.com", "medium.com", "my.canva.site", "canva.site", "studio.site", "adobe.site",
        "express.adobe.com", "new.express.adobe.com", "myportfolio.com", "pixieset.com", "daftpage.com",
        "linktr.ee", "linkin.bio", "beacons.ai", "bio.link", "taplink.cc", "about.me", "campsite.bio",
        "solo.to", "lnk.bio", "linkr.bio", "heylink.me", "hopp.bio", "milkshake.app", "flow.page",
        "biolinky.co", "keepo.io", "allmylinks.com", "gamma.site", "gamma.app", "lovable.app",
        "000webhostapp.com", "byethost.com", "epizy.com", "rf.gd", "infinityfreeapp.com", "42web.io",
        "atspace.com", "freehostia.com", "webcindario.com", "altervista.org", "serv00.net", "neocities.org",
        "tripod.com", "angelfire.com", "ucoz.com", "ucoz.net", "zohosites.com", "sway.office.com",
        "sway.cloud.microsoft", "powerappsportals.com", "telegra.ph", "glitch.me",
    ),
    "cloud": (
        "github.io", "gitlab.io", "bitbucket.io", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
        "r2.dev", "web.app", "firebaseapp.com", "appspot.com", "run.app", "cloudfunctions.net",
        "storage.googleapis.com", "firebasestorage.googleapis.com", "script.google.com",
        "storage.cloud.google.com", "amazonaws.com", "amplifyapp.com", "cloudfront.net", "awsapprunner.com",
        "azurewebsites.net", "azureedge.net", "azurefd.net", "azurestaticapps.net", "windows.net",
        "cloudapp.azure.com", "cloudapp.net", "herokuapp.com", "onrender.com", "render.com", "fly.dev",
        "railway.app", "surge.sh", "replit.app", "replit.dev", "repl.co", "ondigitalocean.app",
        "digitaloceanspaces.com", "backblazeb2.com", "wasabisys.com", "linodeobjects.com", "myqcloud.com",
        "aliyuncs.com", "oraclecloud.com", "oraclecloudapps.com", "appdomain.cloud", "pantheonsite.io",
        "wpenginepowered.com", "wpengine.com", "myftpupload.com", "cloudwaysapps.com", "kinsta.cloud", "plesk.page",
        "codeanyapp.com", "csb.app", "stackblitz.io", "webcontainer.io", "deno.dev", "streamlit.app",
        "hf.space", "cleverapps.io", "vultrobjects.com", "sharepoint.com",
    ),
    "ipfs": ("ipfs.io", "dweb.link", "w3s.link", "nftstorage.link", "cloudflare-ipfs.com", "cf-ipfs.com",
             "gateway.pinata.cloud", "mypinata.cloud", "fleek.co", "fleek.cool", "4everland.io", "infura-ipfs.io"),
    "tunnel": ("ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok.dev", "trycloudflare.com", "loca.lt",
               "localhost.run", "lhr.life", "serveo.net", "devtunnels.ms", "duckdns.org", "ddns.net",
               "no-ip.org", "no-ip.com", "hopto.org", "zapto.org", "sytes.net", "myftp.org", "servehttp.com",
               "dynv6.net", "dynu.net", "ddnsfree.com", "ddnss.de", "gotdns.com", "dyndns.org", "dyndns.info",
               "freeddns.org", "mydns.jp", "nip.io", "sslip.io", "work.gd", "linkpc.net", "publicvm.com"),
    "file": ("docs.google.com", "drive.google.com", "1drv.ms", "onedrive.live.com", "dropbox.com", "dropboxusercontent.com",
             "box.com", "mega.nz", "mediafire.com", "wetransfer.com", "we.tl", "icloud.com", "docsend.com",
             "acrobat.adobe.com", "indd.adobe.com", "issuu.com", "scribd.com", "4shared.com", "pcloud.link",
             "sync.com", "gofile.io", "sendspace.com", "zippyshare.com", "filesusr.com", "notion.so",
             "canva.com", "figma.com", "miro.com", "gist.github.com", "raw.githubusercontent.com", "pastebin.com",
             "marq.com", "flipsnack.com", "genially.com", "genial.ly", "padlet.com", "trello.com", "evernote.com",
             "lookerstudio.google.com", "clickup.com", "zohopublic.com", "workdrive.zohopublic.com"),
    "form": ("forms.gle", "forms.google.com", "forms.office.com", "forms.cloud.microsoft",
             "customervoice.microsoft.com", "jotform.com", "typeform.com", "surveymonkey.com", "formstack.com",
             "wufoo.com", "cognitoforms.com", "123formbuilder.com", "formsite.com", "paperform.co", "tally.so",
             "zohopublic.eu", "airtable.com", "smartsheet.com", "formspree.io", "getform.io", "fillout.com",
             "hsforms.com", "aidaform.com", "formaloo.me", "surveysparrow.com", "qualtrics.com"),
    "short": tuple(sorted(_URL_SHORTENERS)) + (
        "lnkd.in", "fb.me", "db.tt", "tiny.cc", "rb.gy", "t.ly", "v.gd", "s.id", "dlvr.it", "trib.al",
        "bl.ink", "soo.gd", "tr.im", "urlz.fr", "qr.ae", "l.ead.me", "ead.me", "qrco.de", "qr.codes", "q-r.to",
        "qrfy.io", "me-qr.com", "did.li", "shorten.is", "surl.li", "zpr.io", "lnk.to", "page.link", "app.link",
        "onelink.me", "smarturl.it", "snip.ly", "short.gy", "dub.sh", "urlr.me", "u.to", "clck.ru", "shrtco.de",
        "tny.im", "ouo.io", "linkvertise.com", "shortest.link", "t2m.io", "tinyurl.is", "encurtador.com.br",
        "encurtador.dev", "kutt.it", "da.gd", "x.gd", "n9.cl", "acortar.link", "shorturl.asia", "shorturl.gg",
        "flowcode.com", "hubs.ly", "hubs.li", "amzn.to", "amzn.eu", "youtu.be", "wa.link", "vk.cc",
        "linkr.it", "qr-codes.io", "scnv.io", "flowpage.com", "tiny.one", "rebrandly.com", "bitly.com", "reurl.cc",
    ),
    "tracker": (
        "list-manage.com", "mailchi.mp", "mandrillapp.com", "sendgrid.net", "mailgun.org",
        "sparkpostmail.com", "hubspotlinks.com", "hubspotemail.net", "exacttarget.com", "exct.net",
        "pardot.com", "mktoweb.com", "rs6.net", "cmail19.com", "cmail20.com", "createsend.com",
        "createsend1.com", "klclick.com", "klclick1.com", "klaviyomail.com", "awstrack.me",
        "mjt.lu", "customeriomail.com", "sendibt2.com", "sendibt3.com",
        "activehosted.com", "sendgrid.com", "doubleclick.net",
                                        "ct.sendgrid.net", "braze.com", "app.adjust.com", "bluecore.com"),
}
_PLATFORM_KIND = {host: kind for kind, hosts in _PLATFORMS.items() for host in hosts}
_REAL_FILE_HOSTS = {"dropbox.com", "icloud.com", "box.com", "canva.com", "figma.com", "miro.com", "notion.so",
                    "trello.com", "evernote.com", "airtable.com", "clickup.com", "jotform.com", "typeform.com",
                    "surveymonkey.com", "smartsheet.com", "wetransfer.com", "squarespace.com", "webador.com",
                    "medium.com", "tumblr.com", "wordpress.com", "blogger.com", "weebly.com", "odoo.com",
                    "strikingly.com", "teachable.com", "instapage.com", "unbouncepages.com", "clickfunnels.com",
                    "jimdo.com", "webnode.com", "render.com", "wpengine.com", "qualtrics.com", "rebrandly.com",
                    "bitly.com", "flowcode.com", "braze.com", "sendgrid.com", "formstack.com", "no-ip.com",
                    "ecwid.com", "bigcartel.com", "substack.com", "pixieset.com", "leadpages.co", "duda.co"}
# Sold like ordinary endings by private companies
_RESOLD_ENDINGS = frozenset("""
    sa.com us.com uk.com ru.com eu.com za.com jpn.com br.com cn.com de.com gb.net hu.net jp.net se.net
    uk.net us.org in.net it.com com.de co.com com.se gr.com eu.org mex.com kr.com qc.com ae.org africa.com
""".split())
_WORDS_FOR_PLATFORM = {
    "builder": "Anyone can make a page on this service. Its name does not tell you who made this page.",
    "cloud": "The page is on a hosting service where anyone can put up a site.",
    "ipfs": "The page is on a public network for sharing files, where anyone can put up a page.",
    "tunnel": "The site uses a free address service, often used for a computer at home.",
    "file": "This is on a service for sharing files or pages. Any user can put something there.",
    "form": "This is on a service where anyone can make a form. Do not type a password into it.",
    "short": "This is a short link. You cannot see from it where it goes.",
    "tracker": "This link goes through a service that counts clicks. You may not see from it where it goes.",
    "proxy": "The page is shown through a translation service, so the address is not that of the original site.",
    "social": "This is on a well-known service, but its users write the pages, not the service.",
    "resold": "The last part of this address belongs to a company that sells names under it. Anyone can buy one.",
}
PLATFORM_KINDS = tuple(_WORDS_FOR_PLATFORM)


def platform(parts: Parts) -> Optional[str]:
    """What kind of place the page is in, or None for an ordinary site."""
    host = parts.host
    if _is_ip_address(host):
        return None
    if is_under(host, "translate.goog"):
        return "proxy"
    labels = host.split(".")
    has_path = len(parts.path.strip("/\\")) > 0
    for start in range(len(labels) - 1):
        domain, in_front = ".".join(labels[start:]), labels[:start]
        if domain in _RESOLD_ENDINGS and in_front:
            return "resold"
        kind = _PLATFORM_KIND.get(domain)
        if not kind:
            continue
        # The start page of the service itself, such as www.dropbox.com
        if domain in _REAL_FILE_HOSTS and in_front in ([], ["www"]) and not has_path:
            return None
        return kind
    found = _SUFFIXES.extract_str(host, include_psl_private_domains=True)
    if found.is_private:
        # The list also has endings of public bodies: service.gov.uk, gov.scot
        return None if re.search(r"(?:^|\.)(?:gov|gob|gouv|edu|ac)(?:\.|$)", found.suffix) else "cloud"
    return "social" if is_user_page("https://" + host + (parts.path or "/"), host) else None


# ---------------------------------------------------------------------------
# c. Hidden destinations
# ---------------------------------------------------------------------------

_INNER_ADDRESS_RE = re.compile(r"(?:https?|hxxps?):/{1,2}([^/?#&\s\"'<>]+)", re.I)
_BARE_PARAMETER_RE = re.compile(
    r"(?:^|[?&;])(?:url|u|uri|link|goto|go|to|target|dest|destination|redirect|redirect_?ur[il]|"
    r"redir|return|return_?(?:to|url)|next|continue|out|rurl|r)=/{0,2}((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/?&#;]|$)", re.I)
_CODED_RE = re.compile(r"(?:aHR0c|SFRUU)[A-Za-z0-9+/_=-]{8,}")       # "http" in base64
_EMAIL_RE = re.compile(r"[\w.+-]{1,64}(?:@|%40)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", re.I)
# %61 is "a": a genuine program never writes plain letters and digits as codes
_NEEDLESS_CODE_RE = re.compile(r"%(?:3[0-9]|4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a])", re.I)


def _other_site(text: str, own: str) -> bool:
    """True if ``text`` holds a web address of another site, also written as codes."""
    for _ in range(3):
        for address in _CODED_RE.findall(text):
            padded = address.replace("-", "+").replace("_", "/").rstrip("=")
            try:
                plain = base64.b64decode(padded + "=" * (-len(padded) % 4)).decode("utf-8", "ignore")
            except (binascii.Error, ValueError):
                continue
            if _names_other_site(plain, own):
                return True
        if _names_other_site(text, own):
            return True
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return False


def _names_other_site(text: str, own: str) -> bool:
    found = [*_INNER_ADDRESS_RE.findall(text), *_BARE_PARAMETER_RE.findall(text)]
    for address in found:
        try:
            host = extract_hostname(address)
        except ValueError:
            continue
        if "." in host and site_of(host) != own and not host.endswith((".html", ".php", ".aspx")):
            return True
    return False


def hidden(parts: Parts) -> dict[str, int]:
    """1 for every way in which the link hides where it goes or whom it is for."""
    own = site_of(parts.host)
    is_ip = _is_ip_address(parts.host)
    written = parts.written_host.strip("[]").rstrip(".").lower()
    return {
        "address_in_path": int(_other_site(parts.path, own)),
        "address_in_query": int(_other_site(parts.query, own)),
        "email_in_path": int(bool(_EMAIL_RE.search(parts.path))),
        "email_in_query": int(bool(_EMAIL_RE.search(parts.query) or _EMAIL_RE.search(parts.fragment))),
        "ip_address": int(is_ip),
        # http://3221226219/ and http://0xC0.0.2.235/ are IP addresses too
        "odd_ip_address": int(is_ip and ":" not in parts.host and written != parts.host),
        "words_before_at": int(bool(parts.before_at)),
        "coded_letters": int(bool(_NEEDLESS_CODE_RE.search(parts.path) or "%" in parts.written_host)),
    }


_WORDS_FOR_HIDDEN = {
    "odd_ip_address": "The address is a number written in an unusual way, so it is hard to see where it goes.",
    "words_before_at": "Everything before the @ is ignored. The link goes to the site after it.",
    "ip_address": "The link goes to a number (an IP address) instead of a site name.",
    "address_in_query": "The link has the address of another site inside it and may send you there.",
    "address_in_path": "The link has the address of another site inside it and may send you there.",
    "email_in_query": "The link has an email address inside it. If it is yours, the page can tell who opened it.",
    "email_in_path": "The link has an email address inside it. If it is yours, the page can tell who opened it.",
    "coded_letters": "Ordinary letters are written as codes, so the address is hard to read.",
}
HIDDEN_NAMES = tuple(_WORDS_FOR_HIDDEN)
QUERY_SIGNALS = ("address_in_query", "email_in_query")


# ---------------------------------------------------------------------------
# d. Misleading parts
# ---------------------------------------------------------------------------

_WELL_KNOWN_ENDINGS = frozenset("com net org gov edu".split())
_WEB_WORDS_RE = re.compile(r"^(?:https?|www)(?=[a-z0-9]{3})|^(?:https?|www)$")


def _chosen_labels(host: str) -> list[str]:
    """The names in a host without a leading www and without the ending."""
    labels = host.removeprefix("www.").split(".")
    own = len(_SUFFIXES.extract_str(host).suffix.split("."))
    return labels[:-own] or labels[:1]


def _chosen_words(host: str) -> list[str]:
    return [word for label in _chosen_labels(host) for word in _tokens(label)]


def misleading(parts: Parts) -> dict[str, int]:
    """Numbers about the shape of the site name."""
    host = parts.host
    if _is_ip_address(host):
        return {**dict.fromkeys(MISLEADING_NAMES, 0), "odd_port": int(parts.port not in (None, 80, 443))}
    labels = host.removeprefix("www.").split(".")
    chosen, words = _chosen_labels(host), _chosen_words(host)
    name = chosen[-1]
    return {
        # paypal.com.evil.example and com-login.example, not "dot-com"
        "ending_in_the_middle": int(any(label in _WELL_KNOWN_ENDINGS for label in chosen[:-1])
                                    or any(label.split("-")[0] in _WELL_KNOWN_ENDINGS and "-" in label
                                           for label in chosen)),
        "web_word_in_name": int(any(_WEB_WORDS_RE.match(word) for word in words)),
        "hyphens_in_name": sum(label.count("-") for label in chosen if not label.startswith("xn--")),
        "names_in_front": len(chosen) - 1,
        "longest_name": max(map(len, chosen)),
        "digits_in_name": sum(ch.isdigit() for ch in name),
        "pressing_words_in_name": sum(word in _PRESSING_LONG for word in words),
        "foreign_letters": int(any(label.startswith("xn--") for label in labels)),
        "mixed_alphabets": int(any(_mixes_alphabets(_in_letters(label)) for label in chosen
                                   if label.startswith("xn--"))),
        "odd_port": int(parts.port not in (None, 80, 443)),
    }


MISLEADING_NAMES = ("ending_in_the_middle", "web_word_in_name", "hyphens_in_name", "names_in_front",
                    "longest_name", "digits_in_name", "pressing_words_in_name", "foreign_letters",
                    "mixed_alphabets", "odd_port")


def _web_words(parts: Parts) -> str:
    """
    Which of “www”, “http” and “https” the names of a site begin with.

    "httpstatus" is "http" and "status", so “https” is said only if it stands alone.
    """
    seen = [match.group() if word == match.group() else match.group().removesuffix("s")
            for word in _chosen_words(parts.host) if (match := _WEB_WORDS_RE.match(word))]
    return " and ".join(f"“{word}”" for word in dict.fromkeys(seen))


def _misleading_reasons(found: dict[str, int], parts: Parts, foreign_named: bool) -> list[str]:
    texts = []
    if found["mixed_alphabets"]:
        texts.append("The address mixes letters from different alphabets, and some of them look alike.")
    elif found["foreign_letters"] and not foreign_named:
        texts.append("The site name has letters from outside the basic alphabet. "
                     "Some look like ordinary letters.")
    if found["ending_in_the_middle"]:
        texts.append("There is a part such as “com” in the middle of the site address. Look at its last part to see the real site.")
    if found["web_word_in_name"]:
        texts.append(f"The site address has {_web_words(parts)} inside a name. "
                     "There it is only part of the name and says nothing about safety.")
    if found["hyphens_in_name"] >= 3:
        texts.append("The site address has many hyphens (-).")
    if found["odd_port"]:
        texts.append(f"There is a number after the site name (:{parts.port}). Most websites do not need one.")
    return texts


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# Columns by group, so that each group can be measured or left out alone
SIGNAL_GROUPS: dict[str, tuple[str, ...]] = {
    "lookalike": tuple(f"lookalike_{kind}" for kind in LOOKALIKE_KINDS),
    "platform": tuple(f"platform_{kind}" for kind in PLATFORM_KINDS),
    "hidden": HIDDEN_NAMES,
    "misleading": MISLEADING_NAMES,
}
SIGNAL_NAMES: list[str] = [name for names in SIGNAL_GROUPS.values() for name in names]


def signal_features(url: str) -> dict[str, int]:
    """
    Every signal as a number, in the order of SIGNAL_NAMES.

    Raises:
        ValueError: If the link has no valid host.
    """
    parts = read_link(url)
    copy, place = lookalike(parts), platform(parts)
    values = {f"lookalike_{kind}": int(copy is not None and copy.kind == kind) for kind in LOOKALIKE_KINDS}
    values |= {f"platform_{kind}": int(place == kind) for kind in PLATFORM_KINDS}
    values |= hidden(parts) | misleading(parts)
    return {name: values[name] for name in SIGNAL_NAMES}


# Too common on genuine sites to be worth a sentence
_SILENT_KINDS = ("path",)


def _is_front_page(parts: Parts) -> bool:
    """True for the page of a short-link or click-counting service itself, such as bit.ly with nothing after it."""
    return not parts.path.strip("/\\") and _PLATFORM_KIND.get(parts.host.removeprefix("www.")) in ("short", "tracker")


def reasons(url: str) -> list[str]:
    """
    What a reader should know about this link, strongest first.

    These are facts about the address.  They do not say that a link is dangerous.

    Raises:
        ValueError: If the link has no valid host.
    """
    parts = read_link(url)
    copy, place = lookalike(parts), platform(parts)
    found, shape = hidden(parts), misleading(parts)
    texts = [copy.reason] if copy and copy.kind not in _SILENT_KINDS else []
    texts += [text for name, text in _WORDS_FOR_HIDDEN.items() if found[name]]
    if place and not _is_front_page(parts):
        texts.append(_WORDS_FOR_PLATFORM[place])
    texts += _misleading_reasons(shape, parts, bool(copy and copy.kind == "foreign"))
    return list(dict.fromkeys(texts))
