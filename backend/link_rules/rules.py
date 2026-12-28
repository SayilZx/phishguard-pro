"""
backend/link_rules/rules.py
===========================
Rules for links that people use every day, on top of the link model.

    judge(links, model_scores)      -> one Judged for each link, in the same order

This is the one entry point.  The app and the test scripts call the same function.  It
needs no Flask, opens nothing, looks nothing up and gives the same answer every time.

Scores are on the app's scale: MEDIUM_RISK from 0.40, HIGH_RISK above 0.70.

What the rules do, in this order
--------------------------------
  1. short_link     A short link (bit.ly/x) is always MEDIUM_RISK, because nobody can see
                    from it where it goes.  Only words before an @, or an imitated company
                    in a name that anyone can choose (paypal-login.page.link), are a reason
                    of their own.  Then a higher score of the model stays.
  2. shared_place   In a place where anyone can make a page (github.io, Google Drive) the
                    score is converted with the limits in settings.json, now the usual ones.  They never
                    lower a link with words before an @ or with an imitated name.
  3. company_site   A page on a proven site of a listed company is never HIGH_RISK for how
                    it is written.  Not if the link has a trick, see places.has_trick():
                    words before an @, pages of users, an odd port, or anything after the
                    site name that ordinary pages do not have.  Any doubt counts as a trick.
                    Not either for a name in front or a path where others may write, see
                    places.is_vouched_for().
  4. lookalike      A clear imitation of a listed company is at least MEDIUM_RISK.
  5. words_before_at
                    A link with text before an @ in the site part is at least MEDIUM_RISK, and
                    HIGH_RISK if the text looks like a website or has the name of a listed
                    company.  Disguised forms count too, see before_at.py.

2 and 3 exclude each other: a page that anyone can make is not a page of the company.
4 and 5 come last, so that no other rule takes their floors away: paypal-login.github.io
is at least MEDIUM_RISK whatever the limits of github.io are.  3 and 4 cannot meet, because
an address of a listed company is never a lookalike.  5 never lowers a score, and it comes
after a short link too.  Rules 1 to 4 look at the real site behind the @.

``Judged.rules`` names only the rules that changed the score, and short_link where it decided.  So "lookalike" is there
exactly if the link would be LOW_RISK without that rule.

The facts (Judged.facts) are the same whether the rules are applied or not.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple, Optional, Sequence

from backend.link_rules import before_at
from backend.link_rules.before_at import BeforeAt
from backend.link_rules.names import listed_owners, lookalike, proven_owner
from backend.link_rules.places import (
    Service, hides_destination, is_named_by_anyone, is_place_itself, own_site, service_at,
)
from backend.message_checks.user_pages import is_request_page
from backend.url_extractor import link_signals
from backend.url_extractor.link_signals import Lookalike
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM, RiskCutoffs, verdict_of
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

RULES_VERSION = "1.1"
SETTINGS_PATH = Path(__file__).resolve().parent / "settings.json"

# The middle of MEDIUM_RISK.  The score of the model says nothing about a hidden destination.
SHORT_LINK_SCORE = 0.55
# Text before an @: the middle of MEDIUM_RISK, and of HIGH_RISK if the text pretends to be the site
BEFORE_AT_SCORE = 0.55
NAME_BEFORE_AT_SCORE = 0.85

CANNOT_TELL = "We can't tell where this link goes."
# What people do on a service, by the word in shared_places.json
_DOINGS = {"site": "put up a site", "page": "make a page", "file": "share a file", "form": "make a form",
           "shop": "open a shop", "video": "put up a video", "group invite": "make a group and invite people",
           "channel": "make a channel or a group", "payment page": "make a payment page",
           "chat": "have a chat link", "copy of a page": "save a copy of a page"}
MODEL_SAYS = {
    "LOW_RISK": "The link model found no strong warning signs in the address.",
    "MEDIUM_RISK": "The link model found some warning signs in the address.",
    "HIGH_RISK": "The link model found strong warning signs in the address.",
}


class Facts(NamedTuple):
    """What can be read in the address.  None of it is proof."""

    destination_hidden: bool = False
    service: Optional[Service] = None
    company: Optional[tuple[str, str]] = None       # whose proven site it is, and its address
    lookalike: Optional[Lookalike] = None
    has_bait: bool = False                          # words before an @, also a disguised one
    signs: tuple[str, ...] = ()                     # all of it in plain words
    site_of: Optional[tuple[str, str]] = None       # like company, if we cannot tell that the company made the page
    before_at: Optional[BeforeAt] = None            # what stands before the @, None without that trick


class Judged(NamedTuple):
    score: Optional[float]              # after the rules; None if the model had no score
    model_score: Optional[float]
    rules: tuple[str, ...]              # the rules that changed the score
    why: tuple[str, ...]                # the result in plain words
    facts: Optional[Facts]              # None if the address could not be read

    @property
    def verdict(self) -> Optional[str]:
        return None if self.score is None else verdict_of(self.score)


@lru_cache(maxsize=1)
def shared_place_limits() -> RiskCutoffs:
    """
    Model scores from which a page on a shared place is MEDIUM_RISK and HIGH_RISK.

    Raises:
        ValueError: If they are not 0 < medium_from < high_above < 1.
    """
    if not SETTINGS_PATH.is_file():
        return RiskCutoffs(MEDIUM_FROM, HIGH_ABOVE)
    values = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))["shared_places"]
    limits = RiskCutoffs(float(values["medium_from"]), float(values["high_above"]))
    if not 0 < limits.medium < limits.high < 1:
        raise ValueError("The limits for shared places are not usable.")
    return limits


# ---------------------------------------------------------------------------
# Facts
# ---------------------------------------------------------------------------

def read_facts(url: str) -> Facts:
    """
    Raises:
        ValueError: If the link has no valid host.
    """
    bait = before_at.find(url)
    if bait:
        url = bait.readable
    parts = link_signals.read_link(url)
    hidden = hides_destination(parts)
    service = None if hidden else service_at(url, parts)
    company = own_site(url, parts)
    is_named = is_named_by_anyone(parts.host)           # paypal-login.page.link
    has_name = is_named if hidden else not is_place_itself(parts.host)
    copy = lookalike(parts, is_named or service is not None) if has_name else None
    owner = None if hidden or service or company else proven_owner(parts.host)
    return Facts(hidden, service, company, copy, bool(bait or parts.before_at),
                 tuple(_signs(url, parts, hidden, service, company, copy, bait)), owner and (owner[0][0], owner[1]), bait)


def describe_service(service: Service) -> str:
    runs = f", a service of {service.run_by}" if service.run_by and service.run_by != service.name else ""
    return (f"This is on {service.name}{runs}".rstrip(".") + f". Anyone can {_DOINGS.get(service.what or '', 'make a page')} there, "
            "so the address does not show who made this one.")


def _signs(url, parts, hidden, service, company, copy, bait) -> list[str]:
    """The findings of link_signals.reasons(), with the sentences that this package knows better."""
    texts = [copy.reason] if copy else []
    texts += [bait.reason] if bait else []
    if hidden:
        texts.append(CANNOT_TELL)
    elif service:
        texts.append(describe_service(service))
    elif company:
        texts.append(f"This address belongs to {company[0]} ({company[1]}). That does not show who sent you the link.")
    if is_request_page(url, parts.host):
        texts.append("This is a company's own page, but anyone can write the request that it shows.")

    replaced = {text for kind, text in link_signals._WORDS_FOR_PLATFORM.items()
                if kind not in ("tracker", "proxy", "resold")}
    weaker = link_signals.lookalike(parts)
    if weaker and (copy or hidden or (listed_owners(parts.host) and not service)):
        replaced.add(weaker.reason)
    if bait:
        replaced.add(link_signals._WORDS_FOR_HIDDEN["words_before_at"])
    return list(dict.fromkeys([*texts, *(text for text in link_signals.reasons(url) if text not in replaced)]))


# ---------------------------------------------------------------------------
# The rules
# ---------------------------------------------------------------------------

def judge(links: Sequence[str], model_scores: Sequence[Optional[float]], apply: bool = True,
          limits: Optional[RiskCutoffs] = None) -> list[Judged]:
    """
    Args:
        links:        The links as they were entered.
        model_scores: The link model's score for each, on the app's scale.  None: no score.
                      The model reads before_at.readable(link).
        apply:        False keeps every score of the model and only adds the facts.
        limits:       For shared places, instead of those in settings.json.

    A link that cannot be read keeps the score of the model and has no facts.
    """
    if len(links) != len(model_scores):
        raise ValueError("Every link needs a score, or None.")
    limits = limits or (shared_place_limits() if apply else None)
    return [_judge_one(link, score, apply, limits) for link, score in zip(links, model_scores)]


def _judge_one(link: str, model_score: Optional[float], apply: bool, limits: Optional[RiskCutoffs]) -> Judged:
    judged = _judge_site(link, model_score, apply, limits)
    bait = judged.facts.before_at if judged.facts else None
    if bait is None or judged.score is None or not apply:
        return judged
    floor = NAME_BEFORE_AT_SCORE if bait.is_name else BEFORE_AT_SCORE
    if judged.score >= floor:
        return judged._replace(why=(*judged.why, bait.reason))
    return judged._replace(score=floor, rules=(*judged.rules, "words_before_at"), why=(bait.reason,))


def _judge_site(link: str, model_score: Optional[float], apply: bool, limits: Optional[RiskCutoffs]) -> Judged:
    """Rules 1 to 4, which look at the real site."""
    try:
        facts = read_facts(link)
    except Exception as exc:  # noqa: BLE001 — one odd link must not stop a scan
        log.warning("The facts of a link could not be read: %s", describe_exception(exc))
        # Text before an @ must not get through because something else in the link is odd
        bait = before_at.find(link)
        facts = Facts(has_bait=True, signs=(bait.reason,), before_at=bait) if bait else None
    if model_score is None:
        return Judged(None, None, (), (), facts)
    if facts is None or not apply:
        return Judged(model_score, model_score, (), tuple(_model_words(model_score, facts)), facts)

    has_other_reason = facts.has_bait or facts.lookalike is not None
    if facts.destination_hidden:
        score = max(model_score, SHORT_LINK_SCORE) if has_other_reason else SHORT_LINK_SCORE
        why = _model_words(score, None) if score > SHORT_LINK_SCORE else [CANNOT_TELL]
        return Judged(score, model_score, ("short_link",) if score != model_score or not has_other_reason else (), tuple(why), facts)
    score, rules = model_score, []
    if facts.service:
        score = limits.convert(model_score)
        if has_other_reason:
            score = max(score, model_score)
        if score != model_score:
            rules.append("shared_place")
    why = _model_words(score, facts)
    if facts.company and score > HIGH_ABOVE:
        score = HIGH_ABOVE
        rules.append("company_site")
        why = [f"{MODEL_SAYS['HIGH_RISK']} But this is a site of {facts.company[0]} itself, "
               "so we rate it medium risk."]
    if facts.lookalike and score < MEDIUM_FROM:
        score = MEDIUM_FROM
        rules.append("lookalike")
        why = [f"The name looks like that of {facts.lookalike.company}, but we do not know this site as theirs, so we rate this at least medium risk."]
    return Judged(score, model_score, tuple(rules), tuple(why), facts)


def _model_words(score: float, facts: Optional[Facts]) -> list[str]:
    words = [MODEL_SAYS[verdict_of(score)]]
    if facts and facts.service and verdict_of(score) == "LOW_RISK":
        words.append(f"We cannot vouch for a page on {facts.service.name}, because we do not know who made it.")
    return words
