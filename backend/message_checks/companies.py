"""
backend/message_checks/companies.py
===================================
Compares where a link says it goes, or who a message says it is from, with where
the link really goes.  Rules only, for English wording.

1. The words of a link name one site and the link goes to another.  An address
   such as https://bank.com@evil.example, which only looks like bank.com, counts too.
2. The message claims to come from a well-known company, or to be about the
   reader's account there, and has a link that does not belong to the company.

What counts as a claim (a name that is only mentioned does not):
  * a "From:" line, "this is X", "message from X", "X:" as the first words
  * a line that starts with "X security team", "X support" or similar, the name
    alone under a closing such as "Regards", or a copyright line
  * "your X account", parcel, card or similar, with a pressing word nearby
    such as verify, suspended or unpaid
  * the words of a link, such as "Sign in to X"

Rule 2 looks at every claimed company on its own.  For one company, a link
  belongs    if it is on a confirmed domain of the company (companies.json)
  is unclear if it is on an unconfirmed domain of the company, on the site of
             another company in the list, or on a mail service that counts clicks.
             So is the site of a public authority (police.uk, gov.uk), but only
             beside a link of the company and without trouble with an account
  is foreign otherwise.  Short links and pages that anyone can make
             (user_pages.json) are always foreign, also on the company's own site.

A foreign link causes a warning if no link belongs to the claimed company.  A company
that is only named as "your X card" is excused if the sender's own link is there: a
PayPal receipt names your Visa card.

Genuine newsletters and receipts link to partners, social pages and the like
beside their own site.  So a foreign link causes a warning only if the message asks
the reader to act on it.  That is
  * a request around it about something of value: "Release the funds", "Verify it"
  * an address with a word such as login, or
  * any link in a message that reports trouble with the reader's account, except one
    that is there to be read ("Read our tips") or that names someone ("Corner Books").
A link that the reader cannot see in the text, such as a picture, a form or a wrapped
address, is judged by the whole message.  This applies when
  * the company is excused, or has a link of its own, or
  * it is a page of a social network, or
  * it is a page that anyone can make on the company's own site, such as a shared
    document or a repository, or a request that anyone can write, such as an invoice
    on paypal.com.
Someone can avoid the warning with a genuine link and harmless words.  The result
then still names the foreign link, and never says that the links fit.

Special hosts:
  * Mail services that count clicks (list-manage.com and others) are used by
    genuine senders all the time, so they do not cause a warning.  The answer
    says that their end point is not known.
  * Link shorteners do cause a warning.  They hide the end point in the same way,
    but anyone can use them, and a company seldom needs one to reach its own site.
  * Wrappers such as Safe Links hold the real address, which is used instead.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Callable, NamedTuple, Optional
from urllib.parse import unquote

from backend.message_checks.links import (
    Link, Message, addresses_in_words, has_real_suffix, is_under, refang, site_of,
)
from backend.message_checks.user_pages import is_request_page, is_user_page
from backend.url_extractor.feature_extractor import _SUFFIXES, _URL_SHORTENERS
from backend.link_rules.before_at import readable
from backend.utils.helpers import extract_hostname

COMPANIES_PATH = Path(__file__).with_name("companies.json")


class Company(NamedTuple):
    name: str
    domains: tuple[str, ...]         # confirmed
    unconfirmed: tuple[str, ...]


class Comparison(NamedTuple):
    """``warnings`` are sentences for the reader.  None means that there was nothing to compare."""

    link_text: Optional[list[str]]
    company: Optional[list[str]]
    company_notes: list[str]     # what was found when there is no warning
    hidden_ends: list[str]       # click-counting services in the links


_MAIL_TRACKERS = (
    "list-manage.com", "mailchi.mp", "mandrillapp.com", "sendgrid.net", "mailgun.org",
    "sparkpostmail.com", "hubspotlinks.com", "hubspotemail.net", "exacttarget.com", "exct.net",
    "pardot.com", "mktoweb.com", "rs6.net", "cmail19.com", "cmail20.com", "createsend.com",
    "createsend1.com", "klclick.com", "klclick1.com", "klaviyomail.com", "awstrack.me",
    "mjt.lu", "customeriomail.com", "sendibt2.com", "sendibt3.com",
)
_SOCIAL_SITES = (
    "facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "youtube.com",
    "tiktok.com", "pinterest.com",
)
# Beside the list of the URL model, which must stay as it was in training
_SHORT_LINKS = _URL_SHORTENERS | {
    "lnkd.in", "fb.me", "db.tt", "tiny.cc", "rb.gy", "t.ly", "v.gd", "s.id", "dlvr.it", "trib.al",
}


def _load() -> tuple[dict[str, Company], re.Pattern]:
    """The companies by the spelling of their names, and one pattern for all names."""
    by_name, any_case, exact = {}, [], []
    for entry in json.loads(COMPANIES_PATH.read_text(encoding="utf-8"))["companies"]:
        company = Company(entry["name"], tuple(entry["domains"]), tuple(entry.get("unconfirmed", ())))
        for name in (entry["name"], *entry.get("also", ())):
            by_name[name.lower()] = company
            (exact if entry.get("exact_case") else any_case).append(re.escape(name))
    any_case.sort(key=len, reverse=True)
    exact.sort(key=len, reverse=True)
    pattern = rf"(?<![\w@./-])(?:(?i:{'|'.join(any_case)})|{'|'.join(exact)})(?![\w@-]|\.\w)"
    return by_name, re.compile(pattern)


_BY_NAME, _NAME_RE = _load()


def _names_by_domain(field: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for company in _BY_NAME.values():
        for domain in getattr(company, field):
            found.setdefault(domain, set()).add(company.name)
    return found


_CONFIRMED = _names_by_domain("domains")
_UNCONFIRMED = _names_by_domain("unconfirmed")


# No site can have a longer name (RFC 1035).  The time to look at a name grows with the square
# of its parts, so one made-up name of 10,000 characters would keep the server busy for seconds.
MAX_HOST_LENGTH = 253


def is_possible_host(host: str) -> bool:
    return 0 < len(host) <= MAX_HOST_LENGTH


def _is_users(url: str, host: str) -> bool:
    """is_user_page(), and False for a site that cannot exist."""
    return is_possible_host(host) and is_user_page(url, host)


def _owners(host: str, domains: dict[str, set[str]]) -> set[str]:
    """Names of the companies whose domain is the host or an ending of it."""
    if not is_possible_host(host):
        return set()
    labels = host.split(".")
    return set().union(*(domains.get(".".join(labels[start:]), ()) for start in range(len(labels))))


# Looked at in the short pieces of text before and after a name
_BEFORE = 60
_AFTER = 60
_NEARBY = 150

_SENDER_LINE_RE = re.compile(r"(?:^|\n)[ \t>]*from:[ \t]*[\"'\u201c]?[^\n]{0,30}$", re.I)
_SPEAKER_RE = re.compile(
    r"\b(?:this is|we are|we're|here at|on behalf of|sent by"
    r"|(?:message|notice|notification|alert|update|e-?mail|letter|text) from)\s+(?:the\s+)?$", re.I)
_COPYRIGHT_RE = re.compile(r"(?:\u00a9|\(c\)|copyright)\s*(?:\d{4}\s*)?(?:by\s+)?$", re.I)
_LINE_START_RE = re.compile(r"(?:^|\n)[ \t>*]*(?:(?:the|your)[ \t]+)?$", re.I)
_CLOSING_RE = re.compile(
    r"\b(?:regards|sincerely|thanks|thank you|cheers|yours truly|faithfully)[,.!]?\s*$", re.I)
_TEAM_RE = re.compile(
    r"(?:['\u2019]s)?[ \t]+(?:[\w&]+[ \t]+){0,2}?(?:team|support|security|department|help ?desk"
    r"|service desk|billing|customer (?:service|care)|alerts?|notifications?|notice|cent(?:re|er))"
    r"[ \t]*(?:[\n:,.!|-]|$)", re.I)
_YOURS_RE = re.compile(r"\byour\s+(?:\w+\s+)?$", re.I)
# "Pay by card or with your PayPal account": a way to pay, not a claim
_WAY_TO_PAY_RE = re.compile(
    r"\b(?:pay|paid|donat\w+|give|check ?out)\b[^.!?\n]{0,40}\b(?:via|with|using|through|from|by)"
    r"\s+your\s+(?:\w+\s+)?$", re.I)
_THING_RE = re.compile(
    r"(?:['\u2019]s)?\s+(?:\w+\s+)?(?:account|password|id|card|parcel|package|delivery|shipment|order"
    r"|wallet|subscription|membership|mailbox|sign-?in|login|payment|invoice|refund|profile"
    r"|storage)\b", re.I)
_PRESSING_RE = re.compile(
    r"\b(?:verif\w+|confirm\w*|suspend\w*|limited|locked|restrict\w*|unusual|suspicious|expir\w+"
    r"|unpaid|overdue|fail\w*|declin\w+|on hold|held|reactivat\w+|within \d+ (?:hours|days)"
    r"|immediately|urgent\w*|customs|cancel\w*|deactivat\w+|closed|blocked"
    r"|unauthori[sz]ed|update your|sign in to|log ?in to)\b", re.I)
_LINK_ACTION_RE = re.compile(
    r"\b(?:log ?in|sign ?in|go to|visit|verify|confirm|access|track|unlock|restore|account|website)\b",
    re.I)
_GOES_TO_RE = re.compile(r"\b(?:at|to|on|visit|open|via|into)\s+$", re.I)


# What the reader is asked to do, or why it is said to be pressing
_ACT_RE = re.compile(
    r"\b(?:verif\w+|validat\w+|confirm\w*|sign[ -]?in|log[ -]?in|restor\w+|unlock\w*|re-?activat\w+"
    r"|update (?:your|the)|pay|payment (?:is |was )?(?:due|failed|declined|required)|claim|reset"
    r"|secure your|review your|appeal"
    r"|suspend\w*|limited|locked|restrict\w*|unusual|suspicious|expir\w+|unpaid|overdue"
    r"|on hold|blocked|unauthori[sz]ed|within \d+ (?:hours|days)|immediately|urgent\w*"
    r"|(?:or|you(?:['\u2019]ll| will)?) lose|to avoid|otherwise)\b", re.I)
_ACT_IN_ADDRESS_RE = re.compile(
    r"log-?in|sign-?in|verif|account|secur|unlock|confirm|password|wallet|billing|suspend", re.I)

# Things worth stealing.  Any request about one counts, whatever its verb.
_VALUE = (
    r"(?:accounts?|passwords?|passcode|pin|codes?|identity|id|passport|licen[cs]e|cards?|bank|e-?mail"
    r"|details|data|information|profile|wallet|money|funds?|balance|payments?|refunds?|transfers?"
    r"|transactions?|invoices?|bills?|statements?|fees?|amount|cash|prize|reward|bonus|gift"
    r"|deposit|savings|salary|pay-?slips?|payroll|debt|charges?|case|activity|access|devices?|phone"
    r"|address|membership|subscription|number)")
# A sentence or part of one that starts with a verb: "Release the funds"
_REQUEST_RE = re.compile(
    r"(?:^\s*|[.!?:,;\n>-]\s*|\b(?:please|to|must|and|or|now|then|should|can)\s+)"
    # Not a request: "about your account", "read the statement by our chairman"
    r"(?!(?:about|for|with|from|on|in|of|to|at|by|and|or|is|are|was|as|like|under|into|via|per|if|when"
    r"|that|than|using|regarding|after|before|not|read|learn|follow|watch|listen|discover|hear|explore"
    r"|find)\b)"
    r"[a-z]{2,}(?: (?:us|on|off|in|out|up|back|into))?\s+"
    rf"(?:your|the|this|that|these|any|all|a|an)\s+(?:\w+\s+){{0,3}}?{_VALUE}\b", re.I)
# "Confirm your time zone", "claim your seat": nothing of value is asked for
_HARMLESS_RE = re.compile(
    r"\b(?:confirm|verify|validate|update|review|claim|reset)\s+(?:your|the)\s+"
    rf"(?!(?:\w+\s+){{0,2}}?{_VALUE}\b)\w+", re.I)

# The message says that something is wrong with the reader's account or money
_ALARM_RE = re.compile(
    r"\b(?:suspend\w*|limited|locked|frozen|restrict\w*|unusual|suspicious|unauthori[sz]ed|blocked"
    r"|on hold|overdue|unpaid|declined|disabled|deactivat\w+|compromised|clos(?:ed|ure)|expir(?:ed|es|ing))\b",
    re.I)
_ABOUT_READER_RE = re.compile(r"\b(?:you|your|we)\b", re.I)
# Advice, not a report: "If your card is locked, call us"
_GENERAL_RE = re.compile(r"\b(?:if|when|never|how to|about|avoid|spot|as you asked)\b", re.I)
# Words before a link that is there to be read or to name someone else
_ASIDE_RE = re.compile(
    r"\b(?:read|learn|follow|watch|listen|unsubscribe|privacy|terms|apps?|tips?|guide|advice|article"
    r"|blog|news|stor(?:e|y)|shop|merchant|seller|partners?|sponsor|survey|feedback|weather|maps?"
    r"|event|video|company)\b", re.I)
_NAME_LABEL_RE = re.compile(r"\s*(?:[A-Z][\w&'\u2019.-]*\s+){1,4}[A-Z][\w&'\u2019.-]*\s*:?\s*")
# "Customer Care Team" is a place to get help, not somebody else's name
_HELP_DESK_RE = re.compile(r"\b(?:support|help|care|team|service|cent(?:re|er)|desk)\b", re.I)
# "Click here": what the reader is asked to do stands in the sentence before
_POINTER_RE = re.compile(
    r"\b(?:click|tap|press|here|link|button|below|continue|follow|open|visit|go to|get|start|view|see"
    r"|check|proceed)\b", re.I)
_SENTENCE_END_RE = re.compile(r"[.!?](?=\s)|\n")
_WEB_ADDRESS_RE = re.compile(r"(?:https?|ftps?):\S+", re.I)
_CONTEXT = 200
# A link's words can stand in several places.  With more, the place counts as unknown.
_MOST_PLACES = 5


def _has_request(words: str) -> bool:
    words = _HARMLESS_RE.sub(" ", words)
    return bool(_ACT_RE.search(words) or _REQUEST_RE.search(words))


class _Text:
    """The visible text of a message, to judge what it asks around a link."""

    def __init__(self, text: str) -> None:
        self.text = text
        plain = [part for part in _SENTENCE_END_RE.split(_WEB_ADDRESS_RE.sub(" ", text))
                 if not _GENERAL_RE.search(part)]
        self.alarms = any(
            _ALARM_RE.search(part) and _ABOUT_READER_RE.search(part) for part in plain)
        self.asks = self.alarms or any(_has_request(part) for part in plain)

    def _asks_at(self, start: int, shown: str, words: str) -> bool:
        before = self.text[max(0, start - _CONTEXT):start].rstrip()
        ends = [match.end() for match in _SENTENCE_END_RE.finditer(before)]
        sentence = before[ends[-1]:] if ends else before
        # The words after an earlier link in the same sentence belong to this one
        own = _WEB_ADDRESS_RE.split(sentence)[-1]
        if len(own.split()) > 2:
            sentence = own
        end = start + len(shown)
        after = _SENTENCE_END_RE.split(self.text[end:end + 90], maxsplit=1)[0]
        after = _WEB_ADDRESS_RE.split(after)[0]
        if _has_request(sentence) or _has_request(after):
            return True
        label = f"{sentence} {words}"
        if self.alarms and not _ASIDE_RE.search(label):
            is_name = (_NAME_LABEL_RE.fullmatch(label) and not _POINTER_RE.search(label)
                       and not _HELP_DESK_RE.search(label)
                       and not re.search(rf"\b{_VALUE}\b", label, re.I))
            return not is_name
        if len(sentence.split()) < 3 or _POINTER_RE.search(label):
            # A pointer belongs to what stands after the link before it
            if sentence.strip():
                before = _WEB_ADDRESS_RE.split(before)[-1]
            return _has_request(before)
        return False

    def asks_at(self, link: Link) -> Optional[bool]:
        """
        True if the reader is asked to act on a link, for an account or money.  None if
        the reader cannot see where it is, as for a picture or a form, and the whole
        message asks for something.
        """
        words = link.text or ""
        if _ACT_IN_ADDRESS_RE.search(link.url) or _has_request(words):
            return True
        shown = words or link.shown or link.url
        places = [match.start() for match in islice(
            re.finditer(re.escape(shown), self.text), _MOST_PLACES + 1)] if shown.strip() else []
        if places and len(places) <= _MOST_PLACES:
            return any(self._asks_at(start, shown, words) for start in places)
        return None if self.asks else False


def _claims_in(text: str) -> tuple[dict[str, Company], set[str]]:
    """The claimed companies by name, and the names of those that seem to be the sender."""
    claimed: dict[str, Company] = {}
    senders: set[str] = set()
    first_words = len(text) - len(text.lstrip(" \t\r\n[*\"'"))
    for match in _NAME_RE.finditer(text):
        company = _BY_NAME[match.group(0).lower()]
        if company.name in senders:
            continue
        before = text[max(0, match.start() - _BEFORE):match.start()]
        after = text[match.end():match.end() + _AFTER]
        starts_line = bool(_LINE_START_RE.search(before))
        alone = starts_line and re.match(r"[ \t.]*(?:\n|$)", after)
        near = text[max(0, match.start() - _NEARBY):match.end() + _NEARBY]
        if (_SENDER_LINE_RE.search(before) or _SPEAKER_RE.search(before)
                or _COPYRIGHT_RE.search(before)
                or (match.start() == first_words and re.match(r"\]?[ \t]*:|\]", after))
                or (starts_line and _TEAM_RE.match(after))
                or (alone and _CLOSING_RE.search(before.rstrip(" \t>*")))):
            claimed[company.name] = company
            senders.add(company.name)
        elif (_YOURS_RE.search(before) and not _WAY_TO_PAY_RE.search(before)
                and _THING_RE.match(after)
                and _PRESSING_RE.search(near)):
            claimed[company.name] = company
    return claimed, senders


def _claims_in_link(words: str) -> list[Company]:
    names = [_BY_NAME[match.group(0).lower()] for match in _NAME_RE.finditer(words)]
    is_only_name = bool(names) and _NAME_RE.sub("", words).strip(" .!>\u00bb\u2192") == ""
    return names if is_only_name or _LINK_ACTION_RE.search(words) else []


def _same_owner(first: str, link: Link) -> bool:
    """True if a host and a link belong together, as far as we can tell."""
    if first.removeprefix("www.") == link.host.removeprefix("www."):
        return True
    if _is_users(link.url, link.host):
        return False
    known = [_owners(host, _CONFIRMED) | _owners(host, _UNCONFIRMED) for host in (first, link.host)]
    return site_of(first) == link.site or bool(known[0] & known[1])


def _host_before_at(link: Link) -> Optional[str]:
    """The host that https://bank.com@evil.example pretends to go to."""
    rest = re.sub(r"^[a-z]+:[/\\]*", "", readable(link.url), flags=re.I)
    authority = re.split(r"[/\\?#]", rest, maxsplit=1)[0]
    bait = re.split(r"[:@/]", unquote(authority.rpartition("@")[0]), maxsplit=1)[0]
    try:
        host = extract_hostname(bait) if bait else ""
    except ValueError:
        return None
    return host if host and has_real_suffix(host) and not _same_owner(host, link) else None


def _named_host(link: Link) -> Optional[str]:
    """
    The host that a link names, in its words or before an @, if it goes elsewhere.

    The words must be an address, hold one with https:// or www., or say "at",
    "to" or "visit" in front of it.  "Node.js and ASP.NET news" names no site.
    """
    if bait := _host_before_at(link):
        return bait
    addresses = addresses_in_words(link.text or "")
    hosts = []
    for address in addresses:
        before = link.text[:max(link.text.find(address), 0)]
        if (link.text.strip(" .!>()[]\"'") == address
                or re.match(r"https?:|www\.", address, re.I) or _GOES_TO_RE.search(before)):
            try:
                hosts.append(extract_hostname(address))
            except ValueError:
                pass
    if not hosts or any(_same_owner(host, link) for host in hosts):
        return None
    return hosts[0]


def is_mail_tracker(host: str) -> bool:
    return any(is_under(host, name) for name in _MAIL_TRACKERS)


def _is_short_link(host: str) -> bool:
    return host.removeprefix("www.") in _SHORT_LINKS


def misleading_links(links: list[Link]) -> list[Link]:
    """Links that name another site.  Mail trackers are left out."""
    return [link for link in links if link.host and (link.text or "@" in readable(link.url))
            and not is_mail_tracker(link.host) and _named_host(link)]


def _name_warning(link: Link) -> str:
    start = "The address of a link starts with" if _host_before_at(link) else "The words of a link name"
    return f"{start} {site_of(_named_host(link))}, but the link goes to {link.site}."


# Endings kept for public authorities, such as police.uk.  "go" is listed by country:
# go.it is an ordinary regional ending.
_AUTHORITY_RE = re.compile(
    r"(?:.+\.)?(?:(?:gov|mil|gob|gouv|gub)(?:\.[a-z]{2})?|police\.uk|govt\.nz"
    r"|go\.(?:jp|kr|th|id|ke|tz|ug|cr))")


def _is_authority(link: Link) -> bool:
    """A page of a public authority.  Such sites get broken into, so not if it asks to sign in."""
    suffix = _SUFFIXES.extract_str(link.host).suffix
    return bool(_AUTHORITY_RE.fullmatch(suffix)) and not _ACT_IN_ADDRESS_RE.search(link.url)


BELONGS, UNCLEAR, FOREIGN, FOREIGN_IF_ASKED = "belongs", "unclear", "foreign", "foreign if asked"


def _relation(link: Link, company: Company, authority_is_unclear: bool = False) -> str:
    """How a link relates to a claimed company.  The rules are at the top of this file."""
    host = link.host
    if is_mail_tracker(host):
        return UNCLEAR
    if _is_short_link(host):
        return FOREIGN
    owners = _owners(host, _CONFIRMED)
    if _is_users(link.url, host):
        is_social = any(is_under(host, name) for name in _SOCIAL_SITES)
        return FOREIGN_IF_ASKED if is_social or company.name in owners else FOREIGN
    if company.name in owners:
        return FOREIGN_IF_ASKED if is_request_page(link.url, host) else BELONGS
    if owners or company.name in _owners(host, _UNCONFIRMED):
        return UNCLEAR
    if authority_is_unclear and _is_authority(link):
        return UNCLEAR
    return FOREIGN_IF_ASKED if any(is_under(host, name) for name in _SOCIAL_SITES) else FOREIGN


def _asks_about(text: _Text) -> Callable[[Link], bool]:
    """A function that says if the reader is asked to act on a link."""
    @lru_cache(maxsize=None)
    def asked(link: Link) -> bool:
        answer = text.asks_at(link)
        if answer is None:       # an icon of a social page is found in every kind of mail
            return not any(is_under(link.host, name) for name in _SOCIAL_SITES)
        return answer
    return asked


def compare(message: Message) -> Comparison:
    links = [link for link in message.links if link.host]
    hidden_ends = sorted({link.site for link in links if is_mail_tracker(link.host)})
    misleading = misleading_links(links)

    link_text = None
    if message.shows_targets or misleading:
        link_text = list(dict.fromkeys(_name_warning(link) for link in misleading))

    claimed, senders = _claims_in(message.text)
    by_link = [(link, company) for link in links if link.text
               for company in _claims_in_link(link.text)]
    everyone = {**claimed, **{company.name: company for _, company in by_link}}
    if not links or not everyone:
        return Comparison(link_text, None, [], hidden_ends)

    warnings, notes = [], []
    warned = set()
    text = _Text(refang(message.text))
    asked = _asks_about(text)
    for link, company in by_link:
        relation = _relation(link, company)
        if relation == FOREIGN or (relation == FOREIGN_IF_ASKED and (
                _LINK_ACTION_RE.search(link.text) or asked(link))):
            warnings.append(_company_warning(company, link, "The words of a link name"))
            warned.add(company.name)

    has_genuine = {name for name, company in claimed.items()
                   if any(_relation(link, company) == BELONGS for link in links)}
    for company in everyone.values():
        authority_is_unclear = company.name in has_genuine and not text.alarms
        relations = [(link, _relation(link, company, authority_is_unclear)) for link in links]
        foreign = [link for link, relation in relations if relation in (FOREIGN, FOREIGN_IF_ASKED)]
        if company.name in claimed and company.name not in warned:
            wrong = next((link for link in foreign if asked(link)), None)
            excused = company.name in has_genuine or (
                company.name not in senders and has_genuine & senders)
            if wrong is None and not excused:
                wrong = next((link for link, relation in relations if relation == FOREIGN), None)
            if wrong:
                warnings.append(
                    _company_warning(company, wrong, "The message claims to be from or about"))
                continue
        if company.name not in warned:
            notes.append(_company_note(company, foreign, all(
                relation == BELONGS for _, relation in relations)))
    return Comparison(link_text, list(dict.fromkeys(warnings)), notes, hidden_ends)


def _company_warning(company: Company, link: Link, start: str) -> str:
    if _is_short_link(link.host):
        return (f"{start} {company.name}, but the link is a {link.site} short link, "
                "which hides where it ends.")
    if _is_users(link.url, link.host):
        return (f"{start} {company.name}, but the link goes to {link.host}, "
                "where anyone can make a page.")
    if is_request_page(link.url, link.host):
        return (f"A link goes to a real {company.name} page that shows a request. Anyone can write "
                "such a request, so check that you know who is asking and why.")
    return (f"{start} {company.name}, but the link goes to {link.site}, "
            f"which is not on our list of {company.name} sites.")


def _company_note(company: Company, foreign: list[Link], all_belong: bool) -> str:
    """What to say without a warning.  It must not calm the reader."""
    if foreign:
        sites = list(dict.fromkeys(
            f"{link.site} (where anyone can make a page)" if _is_users(link.url, link.host)
            else f"{link.site} (a request that anyone can write)"
            if is_request_page(link.url, link.host) else link.site for link in foreign))
        more = f" and {len(sites) - 3} more" if len(sites) > 3 else ""
        return (f"The message names {company.name}, but some links are not {company.name}'s own pages: "
                f"{', '.join(sites[:3])}{more}.")
    if all_belong:
        return (f"We found no link outside our list of {company.name} sites. "
                "That does not prove who sent the message.")
    return f"Some links go to sites that we cannot compare with {company.name}."
