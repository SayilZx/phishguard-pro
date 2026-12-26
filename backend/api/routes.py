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

Every endpoint except /health needs a bearer token.  backend/api/auth.py checks
it, and the rate limits below are applied, before a handler reads the body.

Scan pipeline (POST /api/v1/scan)
----------------------------------
  1. Validate input with ScanRequest (Pydantic).
  2. If URL provided → feature_extractor + trained XGBoost model, WHOIS, DNS.
     The model's output is converted to the app's risk scale (url_risk.py).
  3. If message provided → fine-tuned DistilBERT classifier.
  4. If neither check was completed by a trained model → 503, nothing saved.
  5. If the message check completed → compare with community reports
     (supporting signal only).
  6. Fuse scores:
       combined = (url_score × 0.5) + (nlp_score × 0.4) + (similarity_score × 0.1)
     Weights are redistributed when a pipeline did not run.
     Similarity can raise this score but never lower it.
  7. Map combined score → verdict tier:
       < 0.40  → LOW_RISK
       0.40–0.70 → MEDIUM_RISK
       > 0.70  → HIGH_RISK
  8. Save ScanRecord for the token owner.
  9. Return ScanResponse, naming the checks that failed.

Error handling
--------------
Validation errors return 422 without echoing input, database failures return
503 (handler in backend/app.py) and unexpected errors return 500.  Log entries
describe exceptions by type and location because messages can quote user input.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from flask import Blueprint, request, jsonify, current_app, g
from pydantic import BaseModel, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from backend.api.schemas import (
    ScanRequest, ReportRequest,
    ScanResponse, URLResult, NLPResult, SimilarityResult,
    ReportResponse, StatsResponse, HistoryResponse, HealthResponse,
)
from backend.community_db.db_connector import get_db, ping_db
from backend.community_db.queries import (
    claim_scan_report,
    get_all_embeddings,
    get_owned_scan,
    get_recent_scans,
    get_stats,
    save_phishing_report,
    save_scan_record,
)
from backend.extensions import client_ip, limiter
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM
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

# Rounding error allowed on a model score
_SCORE_TOLERANCE = 1e-6


# ---------------------------------------------------------------------------
# Rate limits (keyed by token owner, see backend/extensions.py)
# ---------------------------------------------------------------------------

def _has_own_limit() -> bool:
    """True when the token owner has an explicit rate_limit_rpm."""
    return g.api_consumer["rate_limit_rpm"] is not None


def _minute_limit() -> str:
    rpm = g.api_consumer["rate_limit_rpm"]
    if rpm is None:
        rpm = settings.RATE_LIMIT_PER_MINUTE
    return f"{max(rpm, 0)} per minute"


def _day_limit() -> str:
    return f"{settings.RATE_LIMIT_PER_DAY} per day"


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


def _map_verdict(combined_score: float) -> str:
    """Map a combined probability score to a three-tier risk label."""
    if combined_score < MEDIUM_FROM:
        return "LOW_RISK"
    if combined_score <= HIGH_ABOVE:
        return "MEDIUM_RISK"
    return "HIGH_RISK"


def _fuse_scores(
    url_score: Optional[float],
    nlp_score: Optional[float],
    similarity_score: Optional[float],
) -> float:
    """
    Weighted score fusion.

    Weights: URL=0.5, NLP=0.4, Similarity=0.1
    When a pipeline did not run its weight is redistributed proportionally
    among the pipelines that did run, so the result always sums to 1.0.

    Similarity may raise the score but never lower it: not resembling a known
    threat is no evidence of safety.

    Returns:
        Combined phishing probability in [0.0, 1.0].
    """
    models = [(url_score, 0.5), (nlp_score, 0.4)]

    return max(
        _weighted_average(models),
        _weighted_average(models + [(similarity_score, 0.1)]),
    )


def _weighted_average(scores: list[tuple[Optional[float], float]]) -> float:
    """Weighted average of the (score, weight) pairs that have a score."""
    active = [(score, weight) for score, weight in scores if score is not None]
    if not active:
        return 0.0

    total_weight = sum(weight for _, weight in active)
    combined = sum(score * weight for score, weight in active) / total_weight

    return round(min(max(combined, 0.0), 1.0), 4)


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


def _lookup(name: str, func, host: str) -> Optional[dict]:
    """Run a WHOIS/DNS lookup.  These add context, so failure is tolerated."""
    try:
        return func(host)
    except Exception as exc:  # noqa: BLE001
        log.warning("%s lookup failed: %s", name, describe_exception(exc))
        return None


def _check_url(url: str, include_features: bool) -> Optional[dict]:
    """Score a URL with the trained XGBoost model, or None if that is impossible."""
    model = current_app.config.get("XGB_MODEL")
    cutoffs = current_app.config.get("URL_CUTOFFS")
    if model is None or cutoffs is None:
        log.warning("URL check unavailable: no trained XGBoost model with its details is loaded.")
        return None

    try:
        import pandas as pd
        import xgboost as xgb
        from backend.url_extractor.dns_checker import check_dns
        from backend.url_extractor.feature_extractor import (
            FEATURE_NAMES, extract_features, extract_model_features,
        )
        from backend.url_extractor.whois_lookup import lookup_whois

        host = extract_hostname(url)
        features = extract_features(url)            # shown to the user
        row = pd.DataFrame([extract_model_features(url)], columns=FEATURE_NAMES)
        # From here on only the converted score is used, saved and shown
        url_score = cutoffs.convert(_model_output(model.predict(xgb.DMatrix(row))[0]))
    except Exception as exc:  # noqa: BLE001
        log.error("URL check failed: %s", describe_exception(exc))
        return None

    return {
        "url_score": url_score,
        "features":  features if include_features else None,
        "whois":     _lookup("WHOIS", lookup_whois, host),
        "dns":       _lookup("DNS", check_dns, host),
    }


def _check_message(message: str) -> Optional[dict]:
    """Score text with the fine-tuned classifier, or None if that is impossible."""
    classifier = current_app.config.get("NLP_CLASSIFIER")
    if classifier is None:
        log.warning("Message check unavailable: no classifier is loaded.")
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

        return {
            "nlp_score":          _probability(output["probability"]),
            "nlp_label":          output["label"],
            "mode":               output["mode"],
            "cues":               output.get("cues"),
            "cue_keywords_found": output.get("cue_keywords_found"),
            "embedded_urls":      extract_urls_from_text(message),
        }
    except Exception as exc:  # noqa: BLE001
        log.error("Message check failed: %s", describe_exception(exc))
        return None


def _check_similarity(message: str) -> Optional[dict]:
    """Compare a message with community reports, or None without a result."""
    encoder = current_app.config.get("SENTENCE_ENCODER")
    if not encoder or not encoder.is_loaded:
        return None

    with get_db() as session:
        store = get_all_embeddings(session)
    if not store:
        return None

    try:
        match = encoder.is_known_threat(message, store)
        score = _probability(match["similarity"])
    except Exception as exc:  # noqa: BLE001
        log.warning("Similarity check failed: %s", describe_exception(exc))
        return None

    # The encoder answers 0.0 when it could not encode the text, so this is
    # not a result that should be shown or saved.
    if score == 0.0:
        return None

    return {
        "similarity_score": score,
        "is_known_threat":  bool(match["is_threat"]),
        "best_match_text":  None,   # could be another user's message
    }


# ---------------------------------------------------------------------------
# POST /api/v1/scan
# ---------------------------------------------------------------------------

@api_bp.route("/scan", methods=["POST"])
@_minute_allowance
@_day_allowance
@limiter.limit("10 per minute", exempt_when=_has_own_limit)
@limiter.limit("100 per day")
def scan():
    """
    Main phishing scan endpoint.

    Accepts JSON body matching ScanRequest schema.  Runs the checks the input
    asks for, fuses the scores, saves a ScanRecord for the token owner and
    returns a ScanResponse.
    """
    scan_req, error = _parse_body(ScanRequest)
    if error:
        return error

    try:
        log.info(
            "Scan request — host=%s message_chars=%d ip=%s",
            loggable_host(scan_req.url), len(scan_req.message or ""), client_ip(),
        )

        requested = [
            name for name, value in (
                (CHECK_URL, scan_req.url), (CHECK_MESSAGE, scan_req.message),
            ) if value
        ]
        url_data = _check_url(scan_req.url, scan_req.include_features) if scan_req.url else None
        nlp_data = _check_message(scan_req.message) if scan_req.message else None

        completed = [
            name for name, data in ((CHECK_URL, url_data), (CHECK_MESSAGE, nlp_data)) if data
        ]
        failed = [name for name in requested if name not in completed]

        # ── Fail safely: no analysis means no verdict ────────────────────────
        if not completed:
            log.error("Scan refused: none of the requested checks could be completed.")
            return _error(
                "The scan could not be completed: no trained model was able to "
                "analyse this input. This is not a sign that it is safe.",
                503,
                {"checks_requested": requested, "checks_failed": failed},
            )

        # Supporting signal only: it needs a completed message check.
        similarity_data = _check_similarity(scan_req.message) if nlp_data else None

        url_score        = url_data["url_score"] if url_data else None
        nlp_score        = nlp_data["nlp_score"] if nlp_data else None
        similarity_score = similarity_data["similarity_score"] if similarity_data else None

        combined_score = _fuse_scores(url_score, nlp_score, similarity_score)
        verdict        = _map_verdict(combined_score)
        cues_detected  = [
            cue for cue, active in ((nlp_data or {}).get("cues") or {}).items() if active
        ]
        if len(completed) == 2:
            scan_type = "combined"
        else:
            scan_type = "url" if url_data else "text"

        with get_db() as session:
            record = save_scan_record(
                session,
                url_scanned      = scan_req.url or None,
                message_scanned  = scan_req.message or None,
                url_score        = url_score,
                nlp_score        = nlp_score,
                similarity_score = similarity_score,
                combined_score   = combined_score,
                verdict          = "phishing" if combined_score >= 0.7 else "legitimate",
                cues_detected    = cues_detected,
                scan_type        = scan_type,
                ip_address       = client_ip()[:45],
                consumer_id      = g.api_consumer["consumer_id"],
            )
            response_data = ScanResponse(
                scan_id           = record.id,
                verdict           = verdict,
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
                partial           = bool(failed),
            )
        return jsonify(response_data.model_dump(mode="json")), 200

    except SQLAlchemyError:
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
def report():
    """
    Record the caller's answer on one of their own scans, once per scan.

    ``confirmed=True`` adds the threat to ``PhishingReport`` (or increments the
    count if the URL was already reported).  ``confirmed=False`` records a false
    positive.  Unknown scans and other users' scans both answer 404.
    """
    report_req, error = _parse_body(ReportRequest)
    if error:
        return error

    consumer_id = g.api_consumer["consumer_id"]
    try:
        with get_db() as session:
            scan_row = get_owned_scan(session, report_req.scan_id, consumer_id)
            if scan_row is None:
                return _error("Scan not found.", 404)
            if scan_row.reported_at is not None:
                return _error("This scan has already been reported.", 409)

            # Encode before claiming so the row is locked only briefly
            # and only share text that the message check actually analysed
            embedding = None
            if report_req.confirmed and scan_row.nlp_score is not None:
                embedding = _encode_for_report(scan_row.message_scanned)

            if not claim_scan_report(
                session, report_req.scan_id, consumer_id, confirmed=report_req.confirmed,
            ):
                return _error("This scan has already been reported.", 409)

            if not report_req.confirmed:
                return jsonify(ReportResponse(
                    success=True,
                    message="Thank you for your feedback. No action taken.",
                ).model_dump()), 200

            phishing_report = save_phishing_report(
                session,
                url               = scan_row.url_scanned,
                message_text      = None,   # the text stays private to its owner
                message_embedding = embedding,
                attack_types      = scan_row.cues_detected or [],
                url_score         = scan_row.url_score,
                nlp_score         = scan_row.nlp_score,
                combined_score    = scan_row.combined_score,
                confidence        = scan_row.combined_score or 0.0,
                source            = "community",
                consumer_id       = consumer_id,
                scan_id           = scan_row.id,
            )
            log.info(
                "Community report confirmed — scan_id=%d report_id=%d",
                report_req.scan_id, phishing_report.id,
            )
            return jsonify(ReportResponse(
                success=True,
                message="Report saved. Thank you for helping protect the community.",
                report_id=phishing_report.id,
            ).model_dump()), 201

    except SQLAlchemyError:
        raise
    except Exception as exc:
        log.error("Unhandled exception in /report: %s", describe_exception(exc))
        return _error("Internal server error while saving report.", 500)


def _encode_for_report(message: Optional[str]) -> Optional[list[float]]:
    """Embedding for the community store, or None if it cannot be computed."""
    encoder = current_app.config.get("SENTENCE_ENCODER")
    if not message or not encoder or not encoder.is_loaded:
        return None
    try:
        vector = encoder.encode(message)
        return vector.tolist() if vector.any() else None   # all zeros = failure
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not encode message for report: %s", describe_exception(exc))
        return None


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
                consumer_id=g.api_consumer["consumer_id"],
            )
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

    Returns the operational status of every major subsystem:
    PostgreSQL, DistilBERT, SentenceEncoder, XGBoost.
    HTTP 200 when all systems are healthy; 503 when any are degraded.
    """
    db_ok = ping_db()

    classifier   = current_app.config.get("NLP_CLASSIFIER")
    encoder      = current_app.config.get("SENTENCE_ENCODER")
    xgb_model    = current_app.config.get("XGB_MODEL")

    distilbert_ok = bool(classifier and classifier.is_loaded)
    encoder_ok    = bool(encoder    and encoder.is_loaded)
    xgboost_ok    = xgb_model is not None and current_app.config.get("URL_CUTOFFS") is not None

    all_ok = all([db_ok, distilbert_ok, encoder_ok, xgboost_ok])
    some_ok = any([db_ok, distilbert_ok, encoder_ok, xgboost_ok])
    status = "ok" if all_ok else ("degraded" if some_ok else "error")

    response = HealthResponse(
        status                  = status,
        database                = db_ok,
        distilbert_loaded       = distilbert_ok,
        sentence_encoder_loaded = encoder_ok,
        xgboost_loaded          = xgboost_ok,
    )
    http_code = 200 if status == "ok" else 503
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
