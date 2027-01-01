"""
backend/api/routes.py
======================
Flask Blueprint containing all REST API route handlers for PhishGuard Pro.

Registered on the app under the ``/api/v1`` prefix in ``backend/app.py``.

Endpoints
---------
  POST  /api/v1/scan      Full phishing scan (URL and/or message text)
  POST  /api/v1/report    The caller's answer on one of their own scans
  GET   /api/v1/history   The caller's last N scan records
  GET   /api/v1/stats     Aggregate detection statistics
  GET   /api/v1/health    Liveness / readiness probe (public)

Every endpoint except /health needs a bearer token or the session of a signed-in
person.  backend/api/auth.py checks it, and the rate limits below are applied, before a
handler reads the body.

Scan pipeline (POST /api/v1/scan)
----------------------------------
  1. Validate input with ScanRequest (Pydantic).
  2. If URL provided → link model 3 if a committed record approves it, otherwise
     2.1, and WHOIS and DNS under one time limit.  The model's output is converted
     to the app's risk scale (url_risk.py).  WHOIS and DNS are shown, not scored.
     If version 3 fails for the link, 2.1 scores the whole scan.  The link rules
     (backend/link_rules) then add facts about the link, and change its score only
     if a committed record approves them.
  3. If message provided → approved DistilBERT classifier, on the same scale.
  4. If neither check was completed by a trained model → 503, nothing saved.  If the
     CERT list has the link, that answer also carries its warning, without a score.
  5. If message provided → its links get the link model from their text alone (no
     WHOIS, no DNS, never opened) and the same link rules, and the rules in
     backend/message_checks run.
     These also run when the message model is off.
  6. Compare the message with community reports, if the message check completed,
     and with the attack stories, if they are turned on.
  7. The highest score counts.  Rules and likeness can only raise it, to the
     floors in combine.py.
       < 0.40  → LOW_RISK
       0.40–0.70 → MEDIUM_RISK
       > 0.70  → HIGH_RISK
  8. Save ScanRecord for the token owner.  url_score is the submitted URL and
     nlp_score the text model only.  What the links and rules of the message
     added shows only in combined_score.
  9. Return ScanResponse, naming the checks that failed.  A link in the message
     that was not checked makes the answer partial and at least MEDIUM_RISK.

Error handling
--------------
Validation errors return 422 without echoing input, database failures return
503 (handler in backend/app.py) and unexpected errors return 500.  Log entries
describe exceptions by type and location because messages can quote user input.
"""

from __future__ import annotations

from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable, NamedTuple, Optional, Sequence

from flask import Blueprint, request, jsonify, current_app, g
from limits.errors import StorageError
from pydantic import BaseModel, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from backend import corrections
from backend.api import reasons as wording
from backend.api.auth import refuse_paused
from backend.api.combine import combine_scores
from backend.api.guidance import guidance, why_medium
from backend.api.schemas import (
    ScanRequest, ReportRequest,
    ScanResponse, URLResult, NLPResult, SimilarityResult,
    ReportResponse, StatsResponse, HistoryResponse, HealthResponse,
)
from backend.community_db import feedback
from backend.community_db.db_connector import get_db, ping_db
from backend.community_db.queries import (
    get_all_embeddings,
    get_recent_scans,
    get_stats,
    is_paused_now,
    save_scan_record,
)
from backend.extensions import client_ip, limiter
from backend.known_lists import check as known_lists
from backend.known_lists import wording as wording_of_lists
from backend.known_lists.cert import check as cert_list
from backend.known_lists.on_a_list import NOT_RUN, for_answer, guidance_on_lists, is_match, own_result
from backend.link_rules.before_at import readable
from backend.link_rules.rules import Facts, Judged, judge
from backend.message_checks.run import check_contents, check_result, rule_result
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM, verdict_of
from backend.utils.helpers import extract_hostname, loggable_host
from backend.utils.logger import describe_exception, get_logger
from config.settings import settings

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Blueprint
# ---------------------------------------------------------------------------
api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

CHECK_URL = "url"
CHECK_MESSAGE = "message"

# "no" keeps Google out of this one check, for example because a choice could not be saved
GOOGLE_HEADER = "X-Google-Check"

# Rounding error allowed on a model score
_SCORE_TOLERANCE = 1e-6


# ---------------------------------------------------------------------------
# Rate limits (keyed by account or token, see backend/extensions.py)
# ---------------------------------------------------------------------------

SCANS_PER_MINUTE = 10       # an admin can set another number for an account
SCANS_PER_DAY = 100         # and for this one, also for a key of an organisation


def _has_own_limit() -> bool:
    """True when the token owner has an explicit rate_limit_rpm."""
    return g.api_consumer["rate_limit_rpm"] is not None


def _minute_limit() -> str:
    rpm = g.api_consumer["rate_limit_rpm"]
    if rpm is None:
        rpm = max(settings.RATE_LIMIT_PER_MINUTE, g.api_consumer["checks_per_minute"] or 0)
    return f"{max(rpm, 0)} per minute"


def _scan_minute_limit() -> str:
    return f"{g.api_consumer['checks_per_minute'] or SCANS_PER_MINUTE} per minute"


def _scan_day_limit() -> str:
    return f"{g.api_consumer['checks_per_day'] or SCANS_PER_DAY} per day"


def _day_limit() -> str:
    """More checks than usual are requests on top, so that they can be used."""
    more = max(0, (g.api_consumer["checks_per_day"] or 0) - SCANS_PER_DAY)
    return f"{settings.RATE_LIMIT_PER_DAY + more} per day"


# One allowance shared by all protected routes
_minute_allowance = limiter.shared_limit(_minute_limit, scope="api-minute")
_day_allowance = limiter.shared_limit(_day_limit, scope="api-day")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _error(message: str, status: int = 400, details: Any = None) -> tuple:
    """Return a structured JSON error response."""
    body = {"error": message}
    if details is not None:
        body["details"] = details
    return jsonify(body), status


def _parse_body(schema: type[BaseModel]) -> tuple[Optional[BaseModel], Optional[tuple]]:
    """
    Validate the JSON body.  Returns (model, None) or (None, 422 response).

    Pydantic's own error objects contain the submitted values, and unknown
    field names are also user input, so only safe parts are reported.
    """
    try:
        body = request.get_json(silent=True)
    except RecursionError:   # absurdly nested JSON
        body = None
    if not isinstance(body, dict):
        return None, _error("The request body must be a JSON object.", 422)

    try:
        return schema.model_validate(body), None
    except ValidationError as exc:
        details = [
            {
                "field": (
                    str(err["loc"][0])
                    if err["loc"] and err["loc"][0] in schema.model_fields
                    else None
                ),
                "type": err["type"],
                "message": err["msg"],
            }
            for err in exc.errors(include_input=False, include_url=False, include_context=False)
        ]
        log.info("%s rejected: %s", schema.__name__, sorted({d["type"] for d in details}))
        return None, _error("Invalid request body.", 422, details)


def _probability(value: Any) -> float:
    """A model output as a probability with four decimals."""
    return round(_model_output(value), 4)


def _model_output(value: Any) -> float:
    """
    Return a model output as a number between 0 and 1.

    Anything clearly outside [0, 1] means the model is broken or not a
    classifier, so the check fails instead of being clamped to a verdict.
    """
    number = float(value)
    if not (-_SCORE_TOLERANCE <= number <= 1 + _SCORE_TOLERANCE):   # also rejects NaN
        raise ValueError("Model score is not a probability.")
    return min(max(number, 0.0), 1.0)


class LinkScorer(NamedTuple):
    """
    One link model.  Scores of two models are never mixed in one scan, because the
    same score does not mean the same thing in both.
    """

    version: Optional[str]
    score: Callable[[Sequence[str]], list[float]]      # the app's risk scores, from text alone


def _link_scorers() -> list[LinkScorer]:
    """The loaded link models: version 3 first if it is in use, then version 2.1."""
    config, scorers = current_app.config, []
    if (model := config.get("LINK_MODEL_V3")) is not None:
        scorers.append(LinkScorer(model.version, model.scores))
    if config.get("XGB_MODEL") is not None and config.get("URL_CUTOFFS") is not None:
        scorers.append(LinkScorer(config["MODEL_VERSIONS"]["url"], _score_with_v2))
    return scorers


def _score_rows(rows: list) -> list[float]:
    """Version 2.1: the app's risk scores for rows from extract_model_features()."""
    import numpy as np
    import xgboost as xgb
    from backend.url_extractor.feature_extractor import FEATURE_NAMES

    outputs = current_app.config["XGB_MODEL"].predict(
        xgb.DMatrix(np.array([[row[name] for name in FEATURE_NAMES] for row in rows], dtype=float),
                    feature_names=FEATURE_NAMES))
    if len(outputs) != len(rows):
        raise ValueError("The link model did not answer for every address.")
    # Only the converted scores are used, saved and shown
    convert = current_app.config["URL_CUTOFFS"].convert
    return [convert(_model_output(output)) for output in outputs]


def _score_with_v2(urls: Sequence[str]) -> list[float]:
    from backend.url_extractor.feature_extractor import extract_model_features

    return _score_rows([extract_model_features(url) for url in urls])


def _run_scorer(scorer: LinkScorer, urls: Sequence[str]) -> list[float]:
    """
    Raises:
        Exception: If the model has no usable score for every link.
    """
    scores = scorer.score(urls)
    if len(scores) != len(urls):
        raise ValueError("The link model did not answer for every address.")
    return [_model_output(score) for score in scores]


def _score_message_links(urls: Sequence[str], scorer: Optional[LinkScorer] = None
                         ) -> list[Optional[float]]:
    """
    Scores of the links inside a message, None for a link that could not be scored.

    This must cause no network request at all.  All scores come from ``scorer``: a
    link that it cannot score counts as not checked, and no other model steps in.
    """
    scorer = scorer or _link_scorers()[0]
    try:
        return list(_run_scorer(scorer, urls))
    except Exception as exc:  # noqa: BLE001
        log.warning("The links in a message are scored one by one: %s", describe_exception(exc))
    scores: list[Optional[float]] = []
    for url in urls:
        try:
            scores += _run_scorer(scorer, [url])
        except Exception as exc:  # noqa: BLE001
            log.warning("A link in a message could not be scored: %s", describe_exception(exc))
            scores.append(None)
    return scores


def _look_up(host: str) -> dict[str, dict]:
    """
    Public records about a site.  They are shown and never scored.

    Both lookups run at the same time under one time limit.  One without an answer
    has the status "failed", so that it cannot pass for a finding.
    """
    from backend.url_extractor import dns_checker, whois_lookup
    from backend.url_extractor.time_limit import LOOKUP_SECONDS, run_in_time

    answers = run_in_time(LOOKUP_SECONDS, lambda: whois_lookup.read_whois(host),
                          lambda: dns_checker.read_dns(host))
    records = {}
    for name, answer, unknown in zip(("whois", "dns"), answers,
                                     (whois_lookup.no_whois, dns_checker.no_dns)):
        if isinstance(answer, BaseException):
            log.warning("%s lookup failed: %s", name.upper(), describe_exception(answer))
            answer = unknown("failed")
        records[name] = answer
    return records


def _rules_for(scorer: Optional[LinkScorer]) -> Optional[Any]:
    """The link rules if they are on and were approved with this link model."""
    rules = current_app.config.get("LINK_RULES_IN_USE")
    return rules if rules and scorer and rules.fit(scorer.version) else None


def _link_facts(facts: Optional[Facts]) -> dict:
    """The facts about a link as fields of an answer.  All None if there are none."""
    return {
        "destination_hidden": facts.destination_hidden if facts else None,
        "link_service": facts.service._asdict() if facts and facts.service else None,
        "link_company": dict(zip(("name", "site"), facts.company)) if facts and facts.company else None,
        "link_site_of": dict(zip(("name", "site"), facts.site_of)) if facts and facts.site_of else None,
    }


def _link_note(url: str, verdict: str, has_rules: bool) -> Optional[str]:
    """How to read this level for this kind of link.  None if there is nothing to add."""
    try:
        from backend.url_extractor.link_notes import link_note

        return link_note(url, verdict, has_rules)
    except Exception as exc:  # noqa: BLE001
        log.warning("The note on a link could not be made: %s", describe_exception(exc))
        return None


def _check_url(url: str, include_features: bool, scorers: Sequence[LinkScorer],
               when_scored: Callable[[], None] = lambda: None) -> tuple[Optional[dict], Optional[LinkScorer]]:
    """
    Score a URL with the first link model that can.  ``when_scored`` runs before the lookups, so that
    other questions about the link can wait together with them.

    Returns:
        The result and the model it came from, or (None, None).  If version 3 fails
        for this link, version 2.1 scores the whole scan, and the answer names it.
    """
    if not scorers:
        log.warning("URL check unavailable: no trained link model with its details is loaded.")
        return None, None

    try:
        from backend.url_extractor.feature_extractor import extract_features

        # The same address, unless an @ in it is disguised
        plain = readable(url)
        host = extract_hostname(plain)
        features = extract_features(plain)          # shown to the user
    except Exception as exc:  # noqa: BLE001
        log.error("URL check failed: %s", describe_exception(exc))
        return None, None

    for scorer in scorers:
        try:
            [url_score] = _run_scorer(scorer, [plain])
        except Exception as exc:  # noqa: BLE001
            log.error("Link model %s failed for a link: %s", scorer.version, describe_exception(exc))
            continue
        [judged] = judge([url], [url_score], apply=_rules_for(scorer) is not None)
        when_scored()
        return {
            "url_score": judged.score,
            "judged":    judged,
            "features":  features if include_features else None,
            **_look_up(host),
        }, scorer
    return None, None


def _known_lists(google_says: Optional[dict], cert_says: Optional[dict], level: str,
                 usual_guidance: Optional[dict], on_lists: Callable[..., Optional[dict]]) -> dict:
    """
    The part of an answer about lists of others, only those in use.  A match of Google may only be
    shown until it ends, so ``after_expiry`` has what the result says from then on.  If the CERT list
    has the site too, that stays HIGH_RISK, with the words for that list.

    Args:
        on_lists: on_lists(google, cert) is the guidance while these have the link, see on_a_list.py.
    """
    lists: dict[str, dict] = {}
    if google_says is not None:
        lists["google"] = {**for_answer(google_says), "after_expiry": {
            "verdict": "HIGH_RISK" if is_match(cert_says) else level,
            "guidance": on_lists(None, cert_says) or usual_guidance,
            "text": wording_of_lists.ended(google_says["is_test"]),
        } if is_match(google_says) else None}
    if cert_says is not None:
        lists["cert"] = for_answer(cert_says)
    return lists


def _with_list_warning(refusal: tuple, scan_req: ScanRequest) -> Optional[tuple]:
    """
    Our own check could not run, but the CERT list has the link: the same answer, with the warning of
    the list added to it.  It has no verdict and no score, and nothing is saved.  None without a match.
    """
    cert = cert_list.of(current_app)
    says = cert.of_scan(scan_req.url, scan_req.message) if cert else None
    if not is_match(says):
        return None
    with get_db() as session:
        if is_paused_now(session, g.api_consumer["owner"].get("user_id")):
            return refuse_paused()
    response, status = refusal
    return jsonify({**response.get_json(), "guidance": guidance_on_lists(None, says, NOT_RUN, has_message=bool(scan_req.message)),
                    "known_lists": {"cert": for_answer(says)}}), status


def _message_model_is_loaded() -> bool:
    classifier = current_app.config.get("NLP_CLASSIFIER")
    return bool(classifier and classifier.is_loaded
                and current_app.config.get("MESSAGE_CUTOFFS"))


def _check_message(message: str) -> Optional[dict]:
    """Score text with the approved classifier, or None if that is impossible."""
    classifier = current_app.config.get("NLP_CLASSIFIER")
    cutoffs = current_app.config.get("MESSAGE_CUTOFFS")
    if not _message_model_is_loaded():
        log.warning("Message check unavailable: no approved message model is loaded.")
        return None

    try:
        from backend.nlp_engine.preprocessor import clean_text, extract_urls_from_text

        if not clean_text(message):
            log.info("Message check not possible: no text left after cleaning.")
            return None

        output = classifier.predict_with_cues(message)
        # Keyword scores are a heuristic, not an analysis by a trained model
        if output.get("mode") != "neural":
            log.warning("Message check unavailable: the trained model did not run.")
            return None

        score = cutoffs.convert(_model_output(output["probability"]))
        return {
            "nlp_score":          score,
            "nlp_label":          "phishing" if score >= MEDIUM_FROM else "legitimate",
            "mode":               output["mode"],
            "cues":               output.get("cues"),
            "cue_keywords_found": output.get("cue_keywords_found"),
            "embedded_urls":      extract_urls_from_text(message),
            "shortened":          bool(output.get("shortened")),
        }
    except Exception as exc:  # noqa: BLE001
        log.error("Message check failed: %s", describe_exception(exc))
        return None


def _check_similarity(message: str) -> tuple[Optional[dict], dict]:
    """
    Compare a message with community reports.

    Returns:
        (similarity_result or None, CheckResult)
    """
    encoder = current_app.config.get("SENTENCE_ENCODER")
    if not encoder or not encoder.is_loaded:
        return None, check_result("not_run", ["This comparison is not turned on."])

    with get_db() as session:
        store = get_all_embeddings(session)
    if not store:
        return None, check_result("not_run", ["There are no confirmed messages to compare with."])

    failed = check_result("failed", ["The comparison could not be finished."])
    try:
        match = encoder.is_known_threat(message, store)
        score = _probability(match["similarity"])
    except Exception as exc:  # noqa: BLE001
        log.warning("Similarity check failed: %s", describe_exception(exc))
        return None, failed

    # The encoder answers 0.0 when it could not encode the text, so this is
    # not a result that should be shown or saved.
    if score == 0.0:
        return None, failed

    is_known = bool(match["is_threat"])
    return {
        "similarity_score": score,
        "is_known_threat":  is_known,
        "best_match_text":  None,   # could be another user's message
    }, rule_result(is_known, [
        "The message is similar to one that was confirmed as phishing." if is_known
        else "The message is not similar to one that was confirmed as phishing."])


def _check_stories(message: str) -> dict:
    """Compare a message with the attack stories.  Returns a CheckResult."""
    stories = current_app.config.get("ATTACK_STORIES")
    if stories is None:
        return check_result("not_run", ["This comparison is not turned on."])
    try:
        from backend.nlp_engine.attack_stories import FAMILIES

        match = stories.compare(message)
    except Exception as exc:  # noqa: BLE001
        log.warning("Attack story check failed: %s", describe_exception(exc))
        match = None
    if match is None:
        return check_result("failed", ["The comparison could not be finished."])
    return rule_result(match.is_match, [
        f"The message reads like {FAMILIES[match.family]}." if match.is_match
        else "The message is not close to an attack story we know."])


def _describe_message(nlp_data: Optional[dict]) -> dict:
    """CheckResult of the message model."""
    if nlp_data is None:
        if not _message_model_is_loaded():
            return check_result("not_run", ["The message model is not turned on, so the wording "
                                            "of the message was not checked."])
        return check_result("failed", ["The wording of the message could not be checked."])
    score = nlp_data["nlp_score"]
    return check_result("completed", [{
        "LOW_RISK": "The message model found no strong warning signs in the wording.",
        "MEDIUM_RISK": "The message model found some warning signs in the wording.",
        "HIGH_RISK": "The message model found strong warning signs in the wording.",
    }[verdict_of(score)]], score)


def _overall_reasons(checks: dict[str, dict]) -> list[str]:
    """Reasons of every check that says MEDIUM_RISK or HIGH_RISK, without repeats."""
    return list(dict.fromkeys(
        reason for check in checks.values()
        if check["verdict"] in ("MEDIUM_RISK", "HIGH_RISK") for reason in check["reasons"]))


def _describe_url(url_data: Optional[dict], has_model: bool) -> dict:
    """
    CheckResult of the submitted URL.

    It says only what the model and the rules said.  What can be seen in the address is
    in ``link_signs``: the model does not tell which of it mattered for the score.
    """
    if url_data is None:
        if not has_model:
            return check_result("not_run", ["The link model is not available."])
        return check_result("failed", ["The link could not be checked."])
    judged: Judged = url_data["judged"]
    return check_result("completed", list(judged.why), judged.score)


# ---------------------------------------------------------------------------
# POST /api/v1/scan
# ---------------------------------------------------------------------------

@api_bp.route("/scan", methods=["POST"])
@_minute_allowance
@_day_allowance
@limiter.limit(_scan_minute_limit, exempt_when=_has_own_limit)
@limiter.limit(_scan_day_limit)
def scan():
    """
    Main phishing scan endpoint.

    Accepts JSON body matching ScanRequest schema.  Runs the checks the input
    asks for, combines the scores, saves a ScanRecord for the caller and
    returns a ScanResponse.
    """
    scan_req, error = _parse_body(ScanRequest)
    if error:
        return error

    try:
        log.info(
            "Scan request — host=%s message_chars=%d ip=%s",
            loggable_host(scan_req.url and readable(scan_req.url)), len(scan_req.message or ""), client_ip(),
        )

        requested = [
            name for name, value in (
                (CHECK_URL, scan_req.url), (CHECK_MESSAGE, scan_req.message),
            ) if value
        ]
        scorers = _link_scorers()
        # None while the check is off.  The header can only keep Google out, never let it in
        google = known_lists.of(current_app)
        google = google and google.of_scan(scan_req.url, g.account, request.headers.get(GOOGLE_HEADER) != "no")
        url_data, scorer = (_check_url(scan_req.url, scan_req.include_features, scorers,
                                       google.start if google else lambda: None)
                            if scan_req.url else (None, None))
        # One link model for the whole scan, also for the links inside the message
        scorer = scorer or (scorers[0] if scorers else None)
        rules = _rules_for(scorer)
        judged: Optional[Judged] = url_data["judged"] if url_data else None
        facts = judged.facts if judged else None
        nlp_data = _check_message(scan_req.message) if scan_req.message else None

        completed = [
            name for name, data in ((CHECK_URL, url_data), (CHECK_MESSAGE, nlp_data)) if data
        ]
        failed = [name for name in requested if name not in completed]

        # ── Fail safely: no analysis means no verdict ────────────────────────
        if not completed:
            log.error("Scan refused: none of the requested checks could be completed.")
            refusal = _error(
                "The scan could not be completed: no trained model was able to "
                "analyse this input. This is not a sign that it is safe.",
                503,
                {"checks_requested": requested, "checks_failed": failed},
            )
            return _with_list_warning(refusal, scan_req) or refusal

        url_score = url_data["url_score"] if url_data else None
        nlp_score = nlp_data["nlp_score"] if nlp_data else None

        checks: dict[str, dict] = {}
        notices: list[str] = []
        raised_by: list[str] = []
        findings = similarity_data = None
        if scan_req.url:
            checks["url"] = _describe_url(url_data, bool(scorers))
        if scan_req.message:
            checks["message"] = _describe_message(nlp_data)
            findings = check_contents(
                scan_req.message, partial(_score_message_links, scorer=scorer) if scorer else None,
                has_rules=rules is not None)
            checks.update(findings.checks)
            raised_by += findings.raised_by
            if nlp_data:
                similarity_data, checks["community_reports"] = _check_similarity(scan_req.message)
            else:
                # Supporting signal only: it needs a completed message check
                checks["community_reports"] = check_result(
                    "not_run", ["This comparison needs the message model."])
            checks["attack_stories"] = _check_stories(scan_req.message)
            raised_by += [name for name in ("community_reports", "attack_stories")
                          if checks[name]["verdict"]]
        similarity_score = similarity_data["similarity_score"] if similarity_data else None

        scores = [url_score, nlp_score, findings.links_score if findings else None]
        combined_score = combine_scores(scores, raised_by)
        verdict = verdict_of(combined_score)
        reasons = _overall_reasons(checks)
        links_missed = findings.links["not_checked"] if findings else 0
        if links_missed and verdict == "MEDIUM_RISK":
            reasons.append("Not every link in the message was checked, so we do not call it low risk.")

        if CHECK_URL in failed:
            notices.append("The link you entered was not checked.")
        if url_data and scorer is not scorers[0]:
            notices.append("The newer link model could not score this link, so the older one did.")
        if CHECK_MESSAGE in failed:
            notices.append(
                "The wording of the message was not checked. Only its links and a few warning "
                "rules were.")
        elif nlp_data and nlp_data["shortened"]:
            notices.append("The message is long. The message model read only the first part of it.")
        notices += findings.notices if findings else []
        cues_detected  = [
            cue for cue, active in ((nlp_data or {}).get("cues") or {}).items() if active
        ]
        if judged:
            reasons += wording.about_address(scan_req.url, facts.signs if facts else (),
                                             bool(facts and facts.company))
        reasons += wording.about_message(cues_detected, (nlp_data or {}).get("cue_keywords_found"))
        if url_data:
            reasons += wording.about_registration(scan_req.url, url_data["whois"])
        link_note = _link_note(scan_req.url, verdict_of(url_score), rules is not None) if url_data else None
        medium_because = why_medium(
            verdict, raised_by, url=scan_req.url, judged=judged, link_note=link_note,
            whois=url_data["whois"] if url_data else None, findings=findings, cues=cues_detected,
            highest_score=combine_scores(scores))
        is_partial = bool(failed or links_missed)
        if len(completed) == 2:
            scan_type = "combined"
        else:
            scan_type = "url" if url_data else "text"

        google_says = google.result() if google else None
        cert = cert_list.of(current_app)
        cert_says = cert.of_scan(scan_req.url, scan_req.message) if cert else None
        is_listed = is_match(google_says) or is_match(cert_says)

        with get_db() as session:
            if is_paused_now(session, g.api_consumer["owner"].get("user_id")):
                return refuse_paused()          # paused while the check ran: nothing is saved
            # What a person at Tabbas decided is only shown.  Our own result is what gets saved
            [correction] = corrections.find_for(session, [(scan_req.url, bool(scan_req.message))])
            without_lists = corrections.level(verdict, correction)
            shown = "HIGH_RISK" if is_listed else without_lists
            usual_guidance = guidance(
                without_lists, medium_because, is_corrected=correction is not None, has_message=bool(scan_req.message),
                is_partial=is_partial, destination_hidden=bool(facts and facts.destination_hidden), link_note=link_note)
            on_lists = partial(
                guidance_on_lists, own=own_result(verdict, medium_because, is_partial), has_message=bool(scan_req.message),
                is_known_phishing=correction is not None and correction.kind == corrections.PHISHING)
            if shown == "LOW_RISK":
                notices.append("Low risk does not prove that something is safe.")
            record = save_scan_record(
                session,
                url_scanned      = scan_req.url or None,
                message_scanned  = scan_req.message or None,
                url_score        = url_score,
                nlp_score        = nlp_score,
                similarity_score = similarity_score,
                combined_score   = combined_score,
                verdict          = "phishing" if combined_score > HIGH_ABOVE else "legitimate",
                cues_detected    = cues_detected,
                scan_type        = scan_type,
                ip_address       = client_ip()[:45],
                medium_because   = medium_because,
                **g.api_consumer["owner"],
            )
            response_data = ScanResponse(
                scan_id           = record.id,
                verdict           = shown,
                own_verdict       = verdict,
                correction        = corrections.describe(correction),
                shares            = feedback.shares(scan_req.url, scan_req.message, url_score),
                combined_score    = combined_score,
                url_result        = URLResult(**url_data) if url_data else None,
                nlp_result        = NLPResult(**nlp_data) if nlp_data else None,
                similarity_result = SimilarityResult(**similarity_data)
                                    if similarity_data else None,
                cues_detected     = cues_detected,
                scan_type         = scan_type,
                timestamp         = datetime.now(tz=timezone.utc).isoformat(),
                checks_requested  = requested,
                checks_completed  = completed,
                checks_failed     = failed,
                partial           = is_partial,
                guidance          = on_lists(google_says, cert_says) or usual_guidance,
                checks            = checks,
                reasons           = list(dict.fromkeys(reasons)),
                warnings          = findings.warnings if findings else [],
                message_links     = findings.links if findings else None,
                notices           = notices,
                model_versions    = {**current_app.config["MODEL_VERSIONS"],
                                     "url": scorer.version if scorer else None,
                                     "link_rules": rules.label if rules else None},
                link_signs        = list(facts.signs) if facts else None,
                link_note         = link_note,
                link_model_score  = judged.model_score if judged else None,
                link_rules        = list(judged.rules) if judged else [],
                **_link_facts(facts),
            )
        answer = response_data.model_dump(mode="json")
        if google_says is not None or cert_says is not None:
            answer["known_lists"] = _known_lists(google_says, cert_says, without_lists, usual_guidance, on_lists)
        return jsonify(answer), 200

    except (SQLAlchemyError, StorageError):
        raise   # answered with 503 by the application error handler
    except Exception as exc:
        log.error("Unhandled exception in /scan: %s", describe_exception(exc))
        return _error("Internal server error during scan.", 500)


# ---------------------------------------------------------------------------
# POST /api/v1/report
# ---------------------------------------------------------------------------

@api_bp.route("/report", methods=["POST"])
@_minute_allowance
@_day_allowance
@limiter.limit("20 per hour")
@limiter.limit("50 per day")
def report():
    """
    Save what the caller says one of their own scans really was.

    ``answer`` is "phishing", "genuine" or "unsure", and may be sent again to change it.  The
    first two count for the site and path of the submitted link, once for each person, see
    backend/community_db/feedback.py.  ``may_improve`` is the caller's consent to use them to
    improve the checks.

    The older ``confirmed`` still works, once for each scan: true is the answer "phishing",
    and false only stays with the scan.  Unknown scans and other users' scans both answer 404.
    """
    report_req, error = _parse_body(ReportRequest)
    if error:
        return error

    owner = g.api_consumer["owner"]
    is_older = report_req.answer is None
    answer = report_req.answer or (feedback.PHISHING if report_req.confirmed else feedback.GENUINE)
    try:
        with get_db() as session:
            if feedback.lock_owner(session, **owner):
                return refuse_paused()
            try:
                saved = feedback.save_answer(session, report_req.scan_id, owner, answer, report_req.may_improve,
                                             once=is_older, counts=not is_older or bool(report_req.confirmed))
            except feedback.AlreadyAnswered:
                return _error("This scan has already been reported.", 409)
            if saved is None:
                return _error("Scan not found.", 404)

        response = ReportResponse(
            success     = True,
            message     = _thanks(answer, saved.link, is_older),
            report_id   = saved.report_id,
            answer      = answer,
            may_improve = saved.may_improve,
            shared_link = saved.link,
        )
        is_new = bool(saved.link) if is_older else saved.is_new
        return jsonify(response.model_dump()), 201 if is_new else 200

    except (SQLAlchemyError, StorageError):
        raise
    except Exception as exc:
        log.error("Unhandled exception in /report: %s", describe_exception(exc))
        return _error("Internal server error while saving report.", 500)


def _thanks(answer: str, link: Optional[str], is_older: bool) -> str:
    if is_older and answer == feedback.GENUINE:
        return "Thank you for your feedback. No action taken."
    if answer == feedback.UNSURE:
        return "Thank you. We saved your answer. It counts for nothing, and you can change it at any time."
    if link is None:
        return ("We noted your answer for this scan. Nothing was added to the community list, because the scan "
                "has no link that we can share.")
    return "Report saved. Thank you for helping protect the community."


# ---------------------------------------------------------------------------
# GET /api/v1/history
# ---------------------------------------------------------------------------

@api_bp.route("/history", methods=["GET"])
@_minute_allowance
@_day_allowance
def history():
    """
    Return the caller's most recent scan records.

    Query parameters
    ----------------
    limit   int  Max records to return (default 10, max 100).
    verdict str  Filter by "phishing" or "legitimate" (optional).
    """
    limit = max(1, min(request.args.get("limit", 10, type=int), 100))
    verdict_filter = request.args.get("verdict")

    try:
        with get_db() as session:
            scans = get_recent_scans(
                session, limit=limit, verdict_filter=verdict_filter,
                **g.api_consumer["owner"],
            )
            found = corrections.find_for(
                session, [(scan["url_scanned"], bool(scan["message_scanned"])) for scan in scans])
        has_rules = _rules_for(next(iter(_link_scorers()), None)) is not None
        google = known_lists.of(current_app)
        google_says = google.of_history([scan["url_scanned"] for scan in scans], g.account) if google else None
        cert = cert_list.of(current_app)
        cert_says = cert.of_history([(scan["url_scanned"], scan["message_scanned"]) for scan in scans]) if cert else None
        for row, (scan, correction) in enumerate(zip(scans, found)):
            url = scan.get("url_scanned")
            # Of now, not of the day of the scan
            scan["correction"] = corrections.describe(correction)
            scan["risk_level"] = corrections.level(verdict_of(scan["combined_score"]), correction)
            scan["shares"] = feedback.shares(url, scan["message_scanned"], scan["url_score"])
            scored = url and scan.get("url_score") is not None
            scan["link_note"] = (_link_note(url, verdict_of(scan["url_score"]), has_rules)
                                 if scored else None)
            # Read again from the saved address: nothing of this is in the database
            facts = judge([url], [None])[0].facts if url else None
            scan.update(_link_facts(facts))
            scan["reasons"] = wording.of_saved_scan(scan, facts.signs if facts else ())
            medium_because = scan.pop("medium_because")
            scan["guidance"] = guidance(
                scan["risk_level"], medium_because, is_corrected=correction is not None,
                has_message=bool(scan["message_scanned"]), is_partial=scan["partial"],
                destination_hidden=bool(facts and facts.destination_hidden), link_note=scan["link_note"])
            if google_says is not None or cert_says is not None:
                of_google, of_cert = google_says and google_says[row], cert_says and cert_says[row]
                on_lists = partial(
                    guidance_on_lists, own=own_result(verdict_of(scan["combined_score"]), medium_because, scan["partial"]),
                    has_message=bool(scan["message_scanned"]),
                    is_known_phishing=correction is not None and correction.kind == corrections.PHISHING)
                scan["known_lists"] = _known_lists(of_google, of_cert, scan["risk_level"], scan["guidance"], on_lists)
                if listed := on_lists(of_google, of_cert):
                    scan["risk_level"], scan["guidance"] = "HIGH_RISK", listed
        response = HistoryResponse(count=len(scans), scans=scans)
        return jsonify(response.model_dump(mode="json")), 200

    except SQLAlchemyError:
        raise
    except Exception as exc:
        log.error("Unhandled exception in /history: %s", describe_exception(exc))
        return _error("Could not retrieve scan history.", 500)


# ---------------------------------------------------------------------------
# GET /api/v1/stats
# ---------------------------------------------------------------------------

@api_bp.route("/stats", methods=["GET"])
@_minute_allowance
@_day_allowance
def stats():
    """Return aggregate detection statistics for the dashboard."""
    try:
        with get_db() as session:
            raw_stats = get_stats(session)

        response = StatsResponse(**raw_stats)
        return jsonify(response.model_dump(mode="json")), 200

    except SQLAlchemyError:
        raise
    except Exception as exc:
        log.error("Unhandled exception in /stats: %s", describe_exception(exc))
        return _error("Could not retrieve statistics.", 500)


# ---------------------------------------------------------------------------
# GET /api/v1/health
# ---------------------------------------------------------------------------

@api_bp.route("/health", methods=["GET"])
def health():
    """
    Liveness and readiness probe.

    It answers for what the app offers: checking links.

      * "ok", 200:        the database and a link model are ready.
      * "degraded", 200:  links are checked, but with less than what was approved: the older
                          link model is in use, or the link rules had to be left out.
      * "error", 503:     links cannot be checked.

    The message model and the sentence encoder are reported and do not count: they are off
    on purpose until a message model is approved.
    """
    db_ok = ping_db()

    classifier   = current_app.config.get("NLP_CLASSIFIER")
    encoder      = current_app.config.get("SENTENCE_ENCODER")
    scorers      = _link_scorers()
    rules        = _rules_for(scorers[0] if scorers else None)

    distilbert_ok = bool(classifier and classifier.is_loaded)
    encoder_ok    = bool(encoder    and encoder.is_loaded)
    xgboost_ok    = bool(scorers)

    model_failed  = bool(current_app.config.get("LINK_MODEL_V3_FAILED"))
    rules_failed  = bool(current_app.config.get("LINK_RULES_FAILED"))

    if not (db_ok and xgboost_ok):
        status = "error"
    else:
        status = "degraded" if model_failed or rules_failed else "ok"

    response = HealthResponse(
        status                  = status,
        database                = db_ok,
        distilbert_loaded       = distilbert_ok,
        sentence_encoder_loaded = encoder_ok,
        xgboost_loaded          = xgboost_ok,
        link_model_version      = scorers[0].version if scorers else None,
        link_model_fallback     = model_failed,
        link_rules_version      = rules.label if rules else None,
        link_rules_failed       = rules_failed,
    )
    http_code = 503 if status == "error" else 200
    return jsonify(response.model_dump(mode="json")), http_code


# ---------------------------------------------------------------------------
# Error handlers (registered on the Blueprint)
# ---------------------------------------------------------------------------

@api_bp.errorhandler(404)
def not_found(exc):
    return _error("Endpoint not found.", 404)


@api_bp.errorhandler(405)
def method_not_allowed(exc):
    return _error("Method not allowed.", 405)


@api_bp.errorhandler(500)
def internal_error(exc):
    # Already logged by PhishGuardFlask.log_exception in backend/app.py
    return _error("Internal server error.", 500)
