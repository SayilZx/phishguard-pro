"""
backend/message_checks/run.py
=============================
Runs every check of a message that needs no message model and describes the
results in plain words.
"""

from __future__ import annotations

from typing import Callable, NamedTuple, Optional, Sequence

from backend.link_rules.before_at import find, readable
from backend.link_rules.rules import (
    BEFORE_AT_SCORE, MODEL_SAYS as LINK_MODEL_SAYS, NAME_BEFORE_AT_SCORE, Facts, Judged, judge,
)
from backend.message_checks import companies, job_requests
from backend.message_checks.links import Link, read_message
from backend.nlp_engine.preprocessor import is_english
from backend.url_extractor.url_risk import verdict_of

# Links of one message that the link model scores.  The rest are counted and
# named as not checked.
MAX_LINKS_CHECKED = 300

# Scores of many addresses, in the same order.  None: that one could not be scored.
ScoreLinks = Callable[[Sequence[str]], Sequence[Optional[float]]]

class MessageFindings(NamedTuple):
    checks: dict[str, dict]      # by name, see schemas.CheckResult
    links: dict                  # see schemas.MessageLinks
    warnings: list[dict]         # see schemas.MessageWarning
    notices: list[str]
    links_score: Optional[float]
    raised_by: list[str]         # names from combine.FLOORS


def check_result(status: str, reasons: list[str], score: Optional[float] = None,
                 verdict: Optional[str] = None) -> dict:
    if score is not None:
        verdict = verdict_of(score)
    return {"status": status, "score": score, "verdict": verdict, "reasons": reasons}


def rule_result(found: bool, reasons: list[str]) -> dict:
    """A rule has no score.  It says MEDIUM_RISK or nothing, never LOW_RISK."""
    return check_result("completed", reasons, verdict="MEDIUM_RISK" if found else None)


def describe_link(judged: Judged) -> list[str]:
    """What the link model and the rules said about an address and what can be seen in it."""
    signs = judged.facts.signs if judged.facts else ()
    bait = judged.facts.before_at if judged.facts else None
    return [*judged.why, *(sign for sign in signs if not (bait and sign in judged.why))]


def _judge_impossible(url: str) -> Optional[Judged]:
    """
    For a link that no browser can open, because its site name is too long.  In
    https://paypal.com.<long>\\@evil.example other programs still go to evil.example, so the
    rule for text before an @ holds.  None if the link leads nowhere at all.
    """
    bait = find(url)
    if bait is None or not companies.is_possible_host(bait.site):
        return None
    return Judged(NAME_BEFORE_AT_SCORE if bait.is_name else BEFORE_AT_SCORE, None, ("words_before_at",),
                  (bait.reason,), Facts(has_bait=True, before_at=bait))


def _in_checking_order(links: list[Link]) -> list[Link]:
    """
    Links with misleading words first, then one link of every site, then the rest.
    A message with many harmless links cannot push a new site to the end that way.
    """
    misleading = companies.misleading_links(links)
    seen, first, rest = set(), [], []
    for link in links:
        if link in misleading:
            continue
        (rest if link.site in seen else first).append(link)
        seen.add(link.site)
    return misleading + first + rest


def _check_links(links: list[Link], score_links: Optional[ScoreLinks], has_rules: bool
                 ) -> tuple[dict, dict, list[str], Optional[float]]:
    chosen = _in_checking_order(links)[:MAX_LINKS_CHECKED]
    usable = [link.url for link in chosen if companies.is_possible_host(link.host)]
    scores = score_links([readable(url) for url in usable]) if score_links and usable else [None] * len(usable)
    results = dict(zip(usable, judge(usable, scores, apply=has_rules)))
    if score_links and has_rules:
        results.update((link.url, judged) for link in chosen
                       if link.host and link.url not in results and (judged := _judge_impossible(link.url)))
    details, baits = [], {}
    for link in chosen:
        judged = results.get(link.url)
        facts = judged.facts if judged else None
        if judged is None or judged.score is None:
            status = "failed" if score_links else "not_run"
            entry = check_result(status, [
                "The site name in this link is too long to be real, so this link was not checked."
                if link.host and not companies.is_possible_host(link.host) else "This link could not be checked."])
        else:
            entry = check_result("completed", describe_link(judged), judged.score)
        if facts and facts.before_at:
            baits[link.url] = facts.before_at.reason
        details.append({
            "url": link.url, "site": link.site, "text": link.text, **entry,
            "destination_hidden": facts.destination_hidden if facts else None,
            "service": facts.service._asdict() if facts and facts.service else None})

    scores = [entry["score"] for entry in details if entry["score"] is not None]
    summary = {
        "found": len(links), "checked": len(scores), "not_checked": len(links) - len(scores),
        "limit": MAX_LINKS_CHECKED, "links": details,
    }
    if not links:
        return check_result("not_run", ["No links were found in the message."]), summary, [], None
    if not scores:
        reason = ("The links could not be checked." if score_links
                  else "The link model is not available.")
        return (check_result("failed" if score_links else "not_run", [reason]), summary,
                [f"None of the {len(links)} links in the message were checked."
                 if len(links) > 1 else "The link in the message was not checked."], None)

    highest = max(scores)
    risky = [entry for entry in details if entry["verdict"] in ("MEDIUM_RISK", "HIGH_RISK")]
    if risky:
        words = {"MEDIUM_RISK": "medium risk", "HIGH_RISK": "high risk"}
        risky.sort(key=lambda entry: -entry["score"])
        reasons = [f"A link in the message to {entry['site']} is {words[entry['verdict']]}."
                   + (" We can't tell where it goes." if entry["destination_hidden"] else "")
                   + (f" {baits[entry['url']]}" if entry["url"] in baits else "")
                   for entry in risky[:3]]
        if len(risky) > 3:
            reasons.append(f"{len(risky) - 3} more links in the message have warning signs.")
    else:
        reasons = ["The link model found no strong warning signs in the links it checked."]
    notices = []
    if summary["not_checked"]:
        limit = f" We check up to {MAX_LINKS_CHECKED}." if len(links) > MAX_LINKS_CHECKED else ""
        notices.append(f"{summary['not_checked']} of the {len(links)} links in the message "
                       f"were not checked.{limit}")
    return check_result("completed", list(dict.fromkeys(reasons)), highest), summary, notices, highest


def check_contents(raw: str, score_links: Optional[ScoreLinks], has_rules: bool = False
                   ) -> MessageFindings:
    """
    Args:
        raw:         The message as it was submitted.
        score_links: Gives the risk scores of addresses from their text alone.
                     None instead of a function: no link model.
        has_rules:   True if the link rules may change these scores.
    """
    message = read_message(raw)
    links_check, summary, notices, links_score = _check_links(message.links, score_links, has_rules)
    compared = companies.compare(message)
    asks_to_run = job_requests.asks_to_run_something(message)
    checks = {"message_links": links_check}
    warnings, raised_by = [], []
    if summary["not_checked"]:
        raised_by.append("unchecked_links")

    if compared.link_text is None:
        checks["link_text"] = check_result(
            "not_run", ["The text has no links behind words, so there was nothing to compare."])
        notices.append(
            "Links behind words or buttons are lost when a message is copied as plain text. We "
            "could not compare what such a link says with where it goes.")
    else:
        checks["link_text"] = rule_result(bool(compared.link_text), compared.link_text or [
            "No link was found whose words name another site."])
    if compared.company is not None:
        checks["claimed_company"] = rule_result(bool(compared.company), compared.company or compared.company_notes)
    elif message.links:
        checks["claimed_company"] = rule_result(
            False, ["We did not recognise a well-known company as the sender."])
    else:
        checks["claimed_company"] = check_result(
            "not_run", ["There was no link to compare with the sender."])
    checks["run_request"] = rule_result(asks_to_run, [job_requests.WARNING] if asks_to_run else [
        "We did not recognise a job message that asks you to run something."])

    for name, code, texts in (
        ("link_text", "LINK_TEXT_MISMATCH", compared.link_text),
        ("claimed_company", "COMPANY_MISMATCH", compared.company),
        ("run_request", "RUN_REQUEST", [job_requests.WARNING] if asks_to_run else []),
    ):
        warnings += [{"code": code, "text": text} for text in texts or []]
        if texts:
            raised_by.append(name)

    if message.has_unread_target:
        notices.append("The message has a link or button whose target could not be read, because "
                       "a script decides where it goes.")
    if compared.hidden_ends:
        notices.append(f"Links through {', '.join(compared.hidden_ends[:3])} are counted by a mail "
                       "service. We do not know where they end.")
    if not is_english(message.text)[0]:
        notices.append("The message does not look like English. Our message checks are made for "
                       "English, so they can miss warning signs in it.")
    return MessageFindings(checks, summary, warnings, notices, links_score, raised_by)
