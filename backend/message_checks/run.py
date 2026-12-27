"""
backend/message_checks/run.py
=============================
Runs every check of a message that needs no message model and describes the
results in plain words.
"""

from __future__ import annotations

import re
from typing import Callable, NamedTuple, Optional, Sequence

from backend.message_checks import companies, job_requests
from backend.message_checks.links import Link, read_message
from backend.message_checks.user_pages import is_user_page
from backend.nlp_engine.preprocessor import is_english
from backend.url_extractor.feature_extractor import _URL_SHORTENERS, _is_ip_address
from backend.url_extractor.url_risk import verdict_of

# Links of one message that the link model scores.  The rest are counted and
# named as not checked.
MAX_LINKS_CHECKED = 300

# Scores of many addresses, in the same order.  None: that one could not be scored.
ScoreLinks = Callable[[Sequence[str]], Sequence[Optional[float]]]

LINK_MODEL_SAYS = {
    "LOW_RISK": "The link model found no strong warning signs in the address.",
    "MEDIUM_RISK": "The link model found some warning signs in the address.",
    "HIGH_RISK": "The link model found strong warning signs in the address.",
}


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


def describe_link(url: str, host: str, score: float) -> list[str]:
    """What the link model said about an address and what can be seen in it."""
    reasons = [LINK_MODEL_SAYS[verdict_of(score)]]
    authority = re.split(r"[/\\?#]", re.sub(r"^(?:http|ftp)s?:[/\\]*", "", url, flags=re.I), maxsplit=1)[0]
    if "@" in authority:
        reasons.append("Everything before the @ is ignored by browsers, so it can be bait.")
    if _is_ip_address(host):
        reasons.append("The address is a number instead of a name.")
    if host.removeprefix("www.") in _URL_SHORTENERS:
        reasons.append("It is a shortened link, so the address where it ends is hidden.")
    if is_user_page(url, host):
        reasons.append("It is in a place where anyone can put up a page.")
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("The name has letters from outside the basic alphabet. "
                       "Some look like ordinary letters.")
    return reasons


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


def _check_links(links: list[Link], score_links: Optional[ScoreLinks]
                 ) -> tuple[dict, dict, list[str], Optional[float]]:
    chosen = _in_checking_order(links)[:MAX_LINKS_CHECKED]
    usable = [link.url for link in chosen if link.host]
    results = dict(zip(usable, score_links(usable))) if score_links and usable else {}
    details = []
    for link in chosen:
        score = results.get(link.url)
        if score is None:
            status = "failed" if score_links else "not_run"
            entry = check_result(status, ["This link could not be checked."])
        else:
            entry = check_result("completed", describe_link(link.url, link.host, score), score)
        details.append({"url": link.url, "site": link.site, "text": link.text, **entry})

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


def check_contents(raw: str, score_links: Optional[ScoreLinks]
                   ) -> MessageFindings:
    """
    Args:
        raw:         The message as it was submitted.
        score_links: Gives the risk scores of addresses from their text alone.
                     None instead of a function: no link model.
    """
    message = read_message(raw)
    links_check, summary, notices, links_score = _check_links(message.links, score_links)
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
