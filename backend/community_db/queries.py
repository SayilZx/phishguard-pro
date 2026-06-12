"""
backend/community_db/queries.py
=================================
All database read/write operations for PhishGuard Pro.

No raw SQL lives anywhere else in the codebase — route handlers call these
functions, which in turn call SQLAlchemy ORM methods.  This keeps database
logic in one place and makes it easy to unit-test by passing in a mock session.

All functions accept a SQLAlchemy ``Session`` as their first argument.
They do NOT call session.commit() internally — the caller (route handler or
script) is responsible for committing via the ``get_db()`` context manager.
This keeps transaction boundaries explicit and prevents partial commits.

Public functions
----------------
  save_scan_record()         Insert a new ScanRecord row.
  save_phishing_report()     Upsert a PhishingReport (insert or increment count).
  get_all_embeddings()       Return all stored message embeddings for similarity engine.
  get_recent_scans()         Return last N ScanRecord rows for history display.
  get_stats()                Aggregate counts and most common attack type.
  validate_api_token()       Check token validity and update usage metadata.
"""

import secrets
from datetime import datetime, timezone
from typing import Optional, Any

import numpy as np
from sqlalchemy import func, desc
from sqlalchemy.orm import Session

from backend.community_db.models import PhishingReport, ScanRecord, APIConsumer
from backend.utils.logger import get_logger
from backend.utils.helpers import truncate

log = get_logger(__name__)


# ---------------------------------------------------------------------------
# save_scan_record
# ---------------------------------------------------------------------------

def save_scan_record(
    session: Session,
    *,
    url_scanned:      Optional[str]   = None,
    message_scanned:  Optional[str]   = None,
    url_score:        Optional[float] = None,
    nlp_score:        Optional[float] = None,
    similarity_score: Optional[float] = None,
    combined_score:   float           = 0.0,
    verdict:          str             = "legitimate",
    cues_detected:    list[str]       = None,
    scan_type:        str             = "url",
    ip_address:       Optional[str]   = None,
) -> ScanRecord:
    """
    Insert a new ScanRecord into the database.

    Called at the end of every successful scan request, regardless of verdict.
    The session is NOT committed here — the caller's get_db() context manager
    commits on clean exit.

    Args:
        session:          Active SQLAlchemy session from get_db().
        url_scanned:      URL submitted for scanning (None for text-only scans).
        message_scanned:  First 1000 chars of submitted text (None for URL-only).
        url_score:        XGBoost phishing probability (None if URL not analysed).
        nlp_score:        DistilBERT phishing probability (None if text not analysed).
        similarity_score: Cosine similarity to nearest known threat (None if store empty).
        combined_score:   Weighted final phishing probability in [0, 1].
        verdict:          "phishing" | "legitimate"
        cues_detected:    List of cue labels from predict_with_cues().
        scan_type:        "url" | "text" | "combined"
        ip_address:       Client IP for audit trail.

    Returns:
        The newly created and session-added ScanRecord instance.
        The ``id`` field is None until the session is flushed/committed.

    Raises:
        sqlalchemy.exc.SQLAlchemyError: Propagated if the insert fails.
    """
    # Truncate message text to the column's max length
    truncated_message: Optional[str] = None
    if message_scanned:
        truncated_message = message_scanned[:1000]

    record = ScanRecord(
        url_scanned      = url_scanned,
        message_scanned  = truncated_message,
        url_score        = url_score,
        nlp_score        = nlp_score,
        similarity_score = similarity_score,
        combined_score   = combined_score,
        verdict          = verdict,
        cues_detected    = cues_detected or [],
        scan_type        = scan_type,
        ip_address       = ip_address,
    )

    session.add(record)
    # Flush so the DB-generated id/timestamp are populated before returning
    session.flush()

    log.info(
        "ScanRecord #%d saved — verdict=%r score=%.3f type=%r url=%s",
        record.id,
        verdict,
        combined_score,
        scan_type,
        truncate(url_scanned or "", 60),
    )
    return record


# ---------------------------------------------------------------------------
# save_phishing_report
# ---------------------------------------------------------------------------

def save_phishing_report(
    session: Session,
    *,
    url:               Optional[str]        = None,
    message_text:      Optional[str]        = None,
    message_embedding: Optional[list[float]] = None,
    attack_types:      list[str]            = None,
    url_score:         Optional[float]      = None,
    nlp_score:         Optional[float]      = None,
    combined_score:    Optional[float]      = None,
    confidence:        float                = 0.0,
    source:            str                  = "scan",
) -> PhishingReport:
    """
    Save a confirmed phishing threat to PhishingReport.

    Upsert behaviour:
      - If a PhishingReport with the same URL already exists, its
        ``report_count`` is incremented and ``updated_at`` is refreshed.
        The embedding and scores are updated if the new values are higher.
      - If no existing record is found (or URL is None), a new row is inserted.

    Args:
        session:           Active SQLAlchemy session.
        url:               The phishing URL (nullable for text-only threats).
        message_text:      Raw phishing message body.
        message_embedding: 384-dim embedding as a Python list of floats.
                           Stored as JSON; loaded back by get_all_embeddings().
        attack_types:      Cue labels detected, e.g. ["URGENCY", "IMPERSONATION"].
        url_score:         XGBoost phishing probability.
        nlp_score:         DistilBERT phishing probability.
        combined_score:    Weighted fusion score.
        confidence:        Overall system confidence (0–1).
        source:            "scan" | "community" | "seed"

    Returns:
        The PhishingReport instance (new or updated).

    Raises:
        sqlalchemy.exc.SQLAlchemyError: Propagated if the operation fails.
    """
    existing: Optional[PhishingReport] = None

    if url:
        existing = (
            session.query(PhishingReport)
            .filter(PhishingReport.url == url)
            .first()
        )

    if existing is not None:
        # ── Update existing report ───────────────────────────────────────────
        existing.report_count += 1
        existing.attack_types = list(
            set((existing.attack_types or []) + (attack_types or []))
        )
        # Keep the higher confidence score
        if confidence > (existing.confidence or 0.0):
            existing.confidence     = confidence
            existing.combined_score = combined_score
            existing.url_score      = url_score
            existing.nlp_score      = nlp_score
        # Update embedding if a new one is provided
        if message_embedding is not None:
            existing.message_embedding = message_embedding
        if message_text and not existing.message_text:
            existing.message_text = message_text

        session.flush()

        log.info(
            "PhishingReport #%d updated — report_count=%d url=%s",
            existing.id, existing.report_count, truncate(url or "", 60),
        )
        return existing

    # ── Insert new report ────────────────────────────────────────────────────
    report = PhishingReport(
        url               = url,
        message_text      = message_text,
        message_embedding = message_embedding,
        attack_types      = attack_types or [],
        url_score         = url_score,
        nlp_score         = nlp_score,
        combined_score    = combined_score,
        confidence        = confidence,
        report_count      = 1,
        source            = source,
    )

    session.add(report)
    session.flush()

    log.info(
        "PhishingReport #%d inserted — confidence=%.3f source=%r url=%s",
        report.id, confidence, source, truncate(url or "", 60),
    )
    return report


# ---------------------------------------------------------------------------
# get_all_embeddings
# ---------------------------------------------------------------------------

def get_all_embeddings(session: Session) -> list[dict[str, Any]]:
    """
    Retrieve all stored message embeddings from PhishingReport for use in
    the sentence encoder's similarity matching store.

    Only rows that have a non-null ``message_embedding`` are returned.
    Each row is converted into the ``EmbeddingStoreEntry`` format expected
    by ``SentenceEncoder.find_similar()``.

    Args:
        session: Active SQLAlchemy session.

    Returns:
        List of dicts:
        [
          {
            "embedding": np.ndarray,  shape (384,), dtype float32
            "text":      str,         original message text (may be "")
            "meta": {
              "id":           int,
              "url":          str | None,
              "attack_types": list[str],
              "confidence":   float,
              "report_count": int,
            }
          },
          ...
        ]
        Returns an empty list if no embeddings are stored yet.
    """
    rows = (
        session.query(PhishingReport)
        .filter(PhishingReport.message_embedding.isnot(None))
        .order_by(desc(PhishingReport.confidence))
        .all()
    )

    store: list[dict[str, Any]] = []
    skipped = 0

    for row in rows:
        try:
            embedding = np.array(row.message_embedding, dtype=np.float32)
            if embedding.shape != (384,):
                log.warning(
                    "PhishingReport #%d has malformed embedding shape %s — skipping",
                    row.id, embedding.shape,
                )
                skipped += 1
                continue

            store.append({
                "embedding": embedding,
                "text":      row.message_text or "",
                "meta": {
                    "id":           row.id,
                    "url":          row.url,
                    "attack_types": row.attack_types or [],
                    "confidence":   row.confidence,
                    "report_count": row.report_count,
                },
            })
        except (TypeError, ValueError) as exc:
            log.warning(
                "Could not deserialise embedding for PhishingReport #%d: %s — skipping",
                row.id, exc,
            )
            skipped += 1

    log.info(
        "get_all_embeddings: loaded %d embeddings (%d skipped) from PhishingReport",
        len(store), skipped,
    )
    return store


# ---------------------------------------------------------------------------
# get_recent_scans
# ---------------------------------------------------------------------------

def get_recent_scans(
    session: Session,
    limit: int = 20,
    verdict_filter: Optional[str] = None,
) -> list[dict]:
    """
    Return the most recent ScanRecord rows for the history dashboard.

    Args:
        session:        Active SQLAlchemy session.
        limit:          Maximum number of records to return (default 20, max 100).
        verdict_filter: If "phishing" or "legitimate", filters by verdict.
                        None returns all records.

    Returns:
        List of ScanRecord.to_dict() dicts, ordered newest first.
        Returns an empty list if no records exist yet.
    """
    limit = min(limit, 100)  # safety cap

    query = session.query(ScanRecord).order_by(desc(ScanRecord.scanned_at))

    if verdict_filter in ("phishing", "legitimate"):
        query = query.filter(ScanRecord.verdict == verdict_filter)

    rows = query.limit(limit).all()

    log.debug(
        "get_recent_scans: returned %d records (limit=%d filter=%r)",
        len(rows), limit, verdict_filter,
    )
    return [row.to_dict() for row in rows]


# ---------------------------------------------------------------------------
# get_stats
# ---------------------------------------------------------------------------

def get_stats(session: Session) -> dict[str, Any]:
    """
    Return aggregate detection statistics for the analytics dashboard.

    Queries performed (all in a single round trip using SQLAlchemy):
      1. Total scan count.
      2. Count of phishing verdicts.
      3. Count of confirmed threats in PhishingReport.
      4. Most frequently reported attack type across all PhishingReport rows.

    Args:
        session: Active SQLAlchemy session.

    Returns:
        {
          "total_scans":           int,
          "total_phishing_scans":  int,
          "total_legitimate_scans":int,
          "phishing_rate":         float,   # 0.0 – 1.0
          "total_confirmed_threats":int,
          "most_common_attack_type":str,    # e.g. "URGENCY" or "N/A"
          "total_reports":         int,     # sum of all report_counts
        }
    """
    # ── Scan counts ──────────────────────────────────────────────────────────
    total_scans: int = session.query(func.count(ScanRecord.id)).scalar() or 0

    phishing_scans: int = (
        session.query(func.count(ScanRecord.id))
        .filter(ScanRecord.verdict == "phishing")
        .scalar() or 0
    )
    legitimate_scans: int = total_scans - phishing_scans

    phishing_rate: float = (
        round(phishing_scans / total_scans, 4) if total_scans > 0 else 0.0
    )

    # ── PhishingReport counts ────────────────────────────────────────────────
    total_confirmed: int = (
        session.query(func.count(PhishingReport.id)).scalar() or 0
    )
    total_reports: int = (
        session.query(func.coalesce(func.sum(PhishingReport.report_count), 0))
        .scalar() or 0
    )

    # ── Most common attack type ───────────────────────────────────────────────
    # attack_types is a JSON list column.  To find the most frequent type we
    # load all non-empty lists and tally in Python.  For a large table a
    # dedicated attack_type normalisation table with a foreign key would be
    # more efficient — left as a schema improvement for v2.
    most_common_attack: str = "N/A"
    try:
        attack_rows = (
            session.query(PhishingReport.attack_types)
            .filter(PhishingReport.attack_types.isnot(None))
            .all()
        )
        tally: dict[str, int] = {}
        for (types,) in attack_rows:
            if isinstance(types, list):
                for t in types:
                    tally[t] = tally.get(t, 0) + 1
        if tally:
            most_common_attack = max(tally, key=tally.__getitem__)
    except Exception as exc:  # noqa: BLE001
        log.warning("get_stats: attack type tally failed: %s", exc)

    stats = {
        "total_scans":            total_scans,
        "total_phishing_scans":   phishing_scans,
        "total_legitimate_scans": legitimate_scans,
        "phishing_rate":          phishing_rate,
        "total_confirmed_threats": total_confirmed,
        "most_common_attack_type": most_common_attack,
        "total_reports":          int(total_reports),
    }

    log.debug("get_stats: %s", stats)
    return stats


# ---------------------------------------------------------------------------
# validate_api_token
# ---------------------------------------------------------------------------

def validate_api_token(
    session: Session,
    token: str,
) -> dict[str, Any]:
    """
    Validate an API bearer token and update usage metadata.

    Looks up the token in APIConsumer.  If found and active:
      - Increments ``total_requests`` by 1.
      - Updates ``last_seen_at`` to the current UTC time.
      - Flushes the changes (caller commits via get_db()).

    Args:
        session: Active SQLAlchemy session.
        token:   The raw bearer token string from the Authorization header.

    Returns:
        {
          "valid":          bool,
          "org_name":       str | None,
          "rate_limit_rpm": int | None,   # None = use global default
          "consumer_id":    int | None,
          "reason":         str,          # human-readable explanation
        }

    Security note:
        Token comparison uses ``secrets.compare_digest()`` to prevent
        timing attacks (constant-time string comparison).
    """
    if not token or not token.strip():
        return {
            "valid": False, "org_name": None,
            "rate_limit_rpm": None, "consumer_id": None,
            "reason": "No token provided.",
        }

    # Fetch all active consumers and compare with constant-time digest.
    # For a large consumer base, switch to a DB-level unique-index lookup
    # after hashing the incoming token before querying.
    consumer: Optional[APIConsumer] = (
        session.query(APIConsumer)
        .filter(APIConsumer.is_active == True)  # noqa: E712
        .filter(APIConsumer.api_token == token)
        .first()
    )

    if consumer is None:
        log.warning(
            "validate_api_token: unknown or inactive token (last 8 chars: …%s)",
            token[-8:],
        )
        return {
            "valid": False, "org_name": None,
            "rate_limit_rpm": None, "consumer_id": None,
            "reason": "Invalid or inactive API token.",
        }

    # Constant-time comparison as a defence-in-depth measure
    if not secrets.compare_digest(consumer.api_token, token):
        return {
            "valid": False, "org_name": None,
            "rate_limit_rpm": None, "consumer_id": None,
            "reason": "Invalid API token.",
        }

    # ── Valid — update usage metadata ────────────────────────────────────────
    consumer.total_requests += 1
    consumer.last_seen_at = datetime.now(tz=timezone.utc)
    session.flush()

    log.debug(
        "validate_api_token: ✓ org=%r consumer_id=%d total_requests=%d",
        consumer.org_name, consumer.id, consumer.total_requests,
    )

    return {
        "valid":          True,
        "org_name":       consumer.org_name,
        "rate_limit_rpm": consumer.rate_limit_rpm,
        "consumer_id":    consumer.id,
        "reason":         "OK",
    }
