"""
backend/api/routes.py
======================
Flask Blueprint containing all REST API route handlers for PhishGuard Pro.

Registered on the app under the ``/api/v1`` prefix in ``backend/app.py``.

Endpoints
---------
  POST  /api/v1/scan      Full phishing scan (URL and/or message text)
  POST  /api/v1/report    Community confirmation of a phishing scan result
  GET   /api/v1/history   Last N scan records
  GET   /api/v1/stats     Aggregate detection statistics
  GET   /api/v1/health    Liveness / readiness probe

Scan pipeline (POST /api/v1/scan)
----------------------------------
  1. Validate input with ScanRequest (Pydantic).
  2. Optional: validate API token from Authorization header.
  3. Check community DB embedding store for known-threat similarity.
  4. If URL provided → feature_extractor + XGBoost model.
  5. If message provided → preprocessor + DistilBERT classifier.
  6. Fuse scores:
       combined = (url_score × 0.5) + (nlp_score × 0.4) + (similarity_score × 0.1)
     Weights fall back gracefully when a pipeline did not run.
  7. Map combined score → verdict tier:
       < 0.40  → LOW_RISK
       0.40–0.70 → MEDIUM_RISK
       > 0.70  → HIGH_RISK
  8. Save ScanRecord to PostgreSQL.
  9. Return ScanResponse.

Error handling
--------------
All route handlers are wrapped in try/except blocks.  Validation errors
return 422; unexpected errors return 500 with a structured JSON body.
Model/DB errors never propagate raw stack traces to the client.
"""

from __future__ import annotations

import traceback
from datetime import datetime, timezone
from typing import Any, Optional

from flask import Blueprint, request, jsonify, current_app, g
from pydantic import ValidationError
from backend.extensions import limiter

from backend.api.schemas import (
    ScanRequest, ReportRequest,
    ScanResponse, URLResult, NLPResult, SimilarityResult,
    ReportResponse, StatsResponse, HistoryResponse, HealthResponse,
)
from backend.community_db.db_connector import get_db, ping_db
from backend.community_db.queries import (
    save_scan_record,
    save_phishing_report,
    get_all_embeddings,
    get_recent_scans,
    get_stats,
    validate_api_token,
)
from backend.utils.logger import get_logger
from backend.utils.helpers import sanitise_url, is_valid_url, truncate

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Blueprint
# ---------------------------------------------------------------------------
api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _error(message: str, status: int = 400, details: Any = None) -> tuple:
    """Return a structured JSON error response."""
    body = {"error": message}
    if details is not None:
        body["details"] = details
    return jsonify(body), status


def _get_client_ip() -> str:
    """Extract client IP, respecting X-Forwarded-For from a proxy."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _validate_token_if_present(session) -> Optional[dict]:
    """
    If an Authorization header is present, validate the bearer token.

    Returns:
        The token validation dict if the header was present and valid.
        None if no Authorization header was sent (anonymous scan — allowed).

    Raises:
        Nothing — returns an error tuple via _error() for the route to return.
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header:
        return None                       # anonymous request — permitted

    if not auth_header.startswith("Bearer "):
        return None                       # malformed header — ignore token check

    token = auth_header[len("Bearer "):].strip()
    result = validate_api_token(session, token)
    return result


def _map_verdict(combined_score: float) -> str:
    """Map a combined probability score to a three-tier risk label."""
    if combined_score < 0.40:
        return "LOW_RISK"
    if combined_score <= 0.70:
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

    Returns:
        Combined phishing probability in [0.0, 1.0].
    """
    weights = {
        "url":        (url_score,        0.5),
        "nlp":        (nlp_score,        0.4),
        "similarity": (similarity_score, 0.1),
    }

    active = {k: (s, w) for k, (s, w) in weights.items() if s is not None}
    if not active:
        return 0.0

    total_weight = sum(w for _, w in active.values())
    combined = sum((s * w) for s, w in active.values()) / total_weight

    return round(min(max(combined, 0.0), 1.0), 4)


# ---------------------------------------------------------------------------
# POST /api/v1/scan
# ---------------------------------------------------------------------------

@api_bp.route("/scan", methods=["POST"])
@limiter.limit("10 per minute; 100 per day")
def scan():
    """
    Main phishing scan endpoint.

    Accepts JSON body matching ScanRequest schema.
    Runs whichever analysis pipelines are appropriate for the supplied inputs,
    fuses the scores, saves a ScanRecord, and returns a ScanResponse.
    """
    # ── 1. Parse and validate request body ──────────────────────────────────
    try:
        body = request.get_json(force=False, silent=True) or {}
        scan_req = ScanRequest.model_validate(body)
    except ValidationError as exc:
        log.warning("ScanRequest validation failed: %s", exc)
        return _error("Invalid request body.", 422, exc.errors())
    except Exception as exc:
        log.error("Unexpected error parsing request: %s", exc)
        return _error("Could not parse request body.", 400)

    client_ip = _get_client_ip()
    log.info(
        "Scan request — url=%s message=%s ip=%s",
        truncate(scan_req.url or "", 60),
        truncate(scan_req.message or "", 40),
        client_ip,
    )

    # Retrieve singletons attached to the app context by create_app()
    xgb_model    = current_app.config.get("XGB_MODEL")
    classifier   = current_app.config.get("NLP_CLASSIFIER")
    encoder      = current_app.config.get("SENTENCE_ENCODER")

    url_result_data:        Optional[dict] = None
    nlp_result_data:        Optional[dict] = None
    similarity_result_data: Optional[dict] = None

    url_score:        Optional[float] = None
    nlp_score:        Optional[float] = None
    similarity_score: Optional[float] = None

    cues_detected:    list[str] = []
    embedded_urls:    list[str] = []

    try:
        with get_db() as session:

            # ── 2. Optional API token validation ────────────────────────────
            token_result = _validate_token_if_present(session)
            if token_result is not None and not token_result["valid"]:
                return _error(token_result["reason"], 401)

            # ── 3. Community DB similarity check ────────────────────────────
            if encoder and encoder.is_loaded and scan_req.message:
                try:
                    embedding_store = get_all_embeddings(session)
                    if embedding_store:
                        threat_result = encoder.is_known_threat(
                            scan_req.message,
                            embedding_store,
                        )
                        similarity_score = threat_result["similarity"]
                        similarity_result_data = {
                            "similarity_score": similarity_score,
                            "is_known_threat":  threat_result["is_threat"],
                            "best_match_text":  threat_result.get("best_match_text"),
                        }
                        log.debug(
                            "Similarity check: score=%.4f is_threat=%s",
                            similarity_score, threat_result["is_threat"],
                        )
                except Exception as exc:
                    log.warning("Similarity check failed: %s — skipping", exc)

            # ── 4. URL pipeline ──────────────────────────────────────────────
            if scan_req.url:
                try:
                    from backend.url_extractor.feature_extractor import extract_features
                    from backend.url_extractor.whois_lookup import lookup_whois
                    from backend.url_extractor.dns_checker import check_dns
                    import numpy as np

                    clean_url = sanitise_url(scan_req.url)
                    features  = extract_features(clean_url)

                    # Parse domain for WHOIS / DNS
                    from urllib.parse import urlparse
                    parsed_url = urlparse(clean_url)
                    domain     = parsed_url.netloc.split(":")[0]

                    whois_data = lookup_whois(domain)
                    dns_data   = check_dns(domain)

                    # XGBoost inference
                    if xgb_model is not None:
                        from backend.url_extractor.feature_extractor import FEATURE_NAMES
                        import pandas as pd
                        feature_row = pd.DataFrame([
                            {k: features.get(k, 0) for k in FEATURE_NAMES}
                        ])
                        import xgboost as xgb
                        dmatrix  = xgb.DMatrix(feature_row)
                        raw_prob = float(xgb_model.predict(dmatrix)[0])
                        url_score = round(min(max(raw_prob, 0.0), 1.0), 4)
                    else:
                        # Fallback: score based on suspicious feature count
                        suspicious_hits = sum([
                            features.get("has_ip_address", 0),
                            features.get("has_suspicious_keywords", 0),
                            features.get("has_url_shortener", 0),
                            features.get("has_at_symbol", 0),
                            int(features.get("num_subdomains", 0) >= 3),
                            int(features.get("url_entropy", 0) > 4.5),
                            int(whois_data.get("is_recently_registered", 0) == 1),
                            int(dns_data.get("has_mx_record", 1) == 0),
                        ])
                        url_score = round(min(suspicious_hits / 8.0, 1.0), 4)
                        log.warning(
                            "XGBoost model not loaded — using heuristic fallback "
                            "(url_score=%.4f)", url_score,
                        )

                    url_result_data = {
                        "url_score": url_score,
                        "features":  features if scan_req.include_features else None,
                        "whois":     whois_data,
                        "dns":       dns_data,
                    }

                except Exception as exc:
                    log.error(
                        "URL pipeline failed for %r: %s",
                        scan_req.url, exc, exc_info=True,
                    )
                    url_score = None   # exclude from fusion rather than crash

            # ── 5. NLP pipeline ──────────────────────────────────────────────
            if scan_req.message:
                try:
                    from backend.nlp_engine.preprocessor import (
                        clean_text, extract_urls_from_text,
                    )

                    # Extract any URLs embedded in the message body
                    embedded_urls = extract_urls_from_text(scan_req.message)

                    if classifier is not None:
                        nlp_output = classifier.predict_with_cues(scan_req.message)
                    else:
                        # Module-level singleton fallback
                        from backend.nlp_engine.distilbert_classifier import classifier as clf
                        nlp_output = clf.predict_with_cues(scan_req.message)

                    nlp_score = nlp_output["probability"]
                    active_cues: list[str] = [
                        cue for cue, active in nlp_output.get("cues", {}).items()
                        if active
                    ]
                    cues_detected = active_cues

                    nlp_result_data = {
                        "nlp_score":          nlp_score,
                        "nlp_label":          nlp_output["label"],
                        "mode":               nlp_output["mode"],
                        "cues":               nlp_output.get("cues"),
                        "cue_keywords_found": nlp_output.get("cue_keywords_found"),
                        "embedded_urls":      embedded_urls,
                    }

                except Exception as exc:
                    log.error(
                        "NLP pipeline failed: %s", exc, exc_info=True,
                    )
                    nlp_score = None

            # ── 6. Score fusion ──────────────────────────────────────────────
            combined_score = _fuse_scores(url_score, nlp_score, similarity_score)
            verdict        = _map_verdict(combined_score)

            # Determine scan_type label
            ran_url = url_score is not None
            ran_nlp = nlp_score is not None
            if ran_url and ran_nlp:
                scan_type = "combined"
            elif ran_url:
                scan_type = "url"
            else:
                scan_type = "text"

            log.info(
                "Scan complete — verdict=%s combined=%.4f url=%.4f nlp=%.4f sim=%.4f",
                verdict, combined_score,
                url_score        or 0.0,
                nlp_score        or 0.0,
                similarity_score or 0.0,
            )

            # ── 7. Compute message embedding for storage ──────────────────────
            message_embedding: Optional[list[float]] = None
            if scan_req.message and encoder and encoder.is_loaded:
                try:
                    vec = encoder.encode(scan_req.message)
                    message_embedding = vec.tolist()
                except Exception as exc:
                    log.warning("Could not encode message for storage: %s", exc)

            # ── 8. Save ScanRecord ────────────────────────────────────────────
            record = save_scan_record(
                session,
                url_scanned      = scan_req.url,
                message_scanned  = scan_req.message,
                url_score        = url_score,
                nlp_score        = nlp_score,
                similarity_score = similarity_score,
                combined_score   = combined_score,
                verdict          = "phishing" if combined_score >= 0.7 else "legitimate",
                cues_detected    = cues_detected,
                scan_type        = scan_type,
                ip_address       = client_ip,
            )

            # ── 9. Build and return ScanResponse ─────────────────────────────
            response_data = ScanResponse(
                scan_id        = record.id,
                verdict        = verdict,
                combined_score = combined_score,
                url_result     = URLResult(**url_result_data)
                                 if url_result_data else None,
                nlp_result     = NLPResult(**nlp_result_data)
                                 if nlp_result_data else None,
                similarity_result = SimilarityResult(**similarity_result_data)
                                    if similarity_result_data else None,
                cues_detected  = cues_detected,
                scan_type      = scan_type,
                timestamp      = datetime.now(tz=timezone.utc).isoformat(),
            )

            return jsonify(response_data.model_dump(mode="json")), 200

    except Exception as exc:
        log.error("Unhandled exception in /scan: %s", exc, exc_info=True)
        return _error("Internal server error during scan.", 500)


# ---------------------------------------------------------------------------
# POST /api/v1/report
# ---------------------------------------------------------------------------

@api_bp.route("/report", methods=["POST"])
@limiter.limit("20 per hour")
def report():
    """
    Community confirmation endpoint.

    Accepts a ``scan_id`` and ``confirmed`` boolean.  When ``confirmed=True``,
    retrieves the ScanRecord and saves its data to ``PhishingReport``
    (or increments the report count if the URL was already reported).
    """
    try:
        body = request.get_json(force=False, silent=True) or {}
        report_req = ReportRequest.model_validate(body)
    except ValidationError as exc:
        return _error("Invalid request body.", 422, exc.errors())

    if not report_req.confirmed:
        # User indicated false positive — no action required
        return jsonify(
            ReportResponse(
                success=True,
                message="Thank you for your feedback. No action taken.",
                report_id=None,
            ).model_dump()
        ), 200

    try:
        with get_db() as session:
            from backend.community_db.models import ScanRecord
            scan_row = (
                session.query(ScanRecord)
                .filter(ScanRecord.id == report_req.scan_id)
                .first()
            )

            if scan_row is None:
                return _error(
                    f"ScanRecord {report_req.scan_id} not found.", 404
                )

            # Re-encode message for the embedding store
            message_embedding: Optional[list[float]] = None
            encoder = current_app.config.get("SENTENCE_ENCODER")
            if encoder and encoder.is_loaded and scan_row.message_scanned:
                try:
                    vec = encoder.encode(scan_row.message_scanned)
                    message_embedding = vec.tolist()
                except Exception as exc:
                    log.warning("Could not re-encode message for report: %s", exc)

            phishing_report = save_phishing_report(
                session,
                url               = scan_row.url_scanned,
                message_text      = scan_row.message_scanned,
                message_embedding = message_embedding,
                attack_types      = scan_row.cues_detected or [],
                url_score         = scan_row.url_score,
                nlp_score         = scan_row.nlp_score,
                combined_score    = scan_row.combined_score,
                confidence        = scan_row.combined_score or 0.0,
                source            = "community",
            )

            log.info(
                "Community report confirmed — scan_id=%d report_id=%d",
                report_req.scan_id, phishing_report.id,
            )

            return jsonify(
                ReportResponse(
                    success=True,
                    message="Report saved. Thank you for helping protect the community.",
                    report_id=phishing_report.id,
                ).model_dump()
            ), 201

    except Exception as exc:
        log.error("Unhandled exception in /report: %s", exc, exc_info=True)
        return _error("Internal server error while saving report.", 500)


# ---------------------------------------------------------------------------
# GET /api/v1/history
# ---------------------------------------------------------------------------

@api_bp.route("/history", methods=["GET"])
def history():
    """
    Return the most recent scan records.

    Query parameters
    ----------------
    limit   int  Max records to return (default 10, max 100).
    verdict str  Filter by "phishing" or "legitimate" (optional).
    """
    try:
        limit = int(request.args.get("limit", 10))
        verdict_filter = request.args.get("verdict", None)
    except (ValueError, TypeError):
        limit = 10
        verdict_filter = None

    limit = max(1, min(limit, 100))

    try:
        with get_db() as session:
            scans = get_recent_scans(session, limit=limit, verdict_filter=verdict_filter)

        response = HistoryResponse(count=len(scans), scans=scans)
        return jsonify(response.model_dump(mode="json")), 200

    except Exception as exc:
        log.error("Unhandled exception in /history: %s", exc, exc_info=True)
        return _error("Could not retrieve scan history.", 500)


# ---------------------------------------------------------------------------
# GET /api/v1/stats
# ---------------------------------------------------------------------------

@api_bp.route("/stats", methods=["GET"])
def stats():
    """Return aggregate detection statistics for the dashboard."""
    try:
        with get_db() as session:
            raw_stats = get_stats(session)

        response = StatsResponse(**raw_stats)
        return jsonify(response.model_dump(mode="json")), 200

    except Exception as exc:
        log.error("Unhandled exception in /stats: %s", exc, exc_info=True)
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
    xgboost_ok    = xgb_model is not None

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
    log.error("Unhandled 500: %s", exc, exc_info=True)
    return _error("Internal server error.", 500)
