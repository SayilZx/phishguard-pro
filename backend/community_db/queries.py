"""
backend/community_db/queries.py
=================================
All database read/write operations for Tabbas.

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
  save_phishing_report()     Insert a seeded PhishingReport.  People's answers: feedback.py.
  lock_links()               One change at a time for a reported link.
  get_all_embeddings()       Return the message embeddings of the seeded reports.
  get_recent_scans()         Return the last N ScanRecord rows of an account or a token.
  get_owned_scan()           Return a scan only if this account or token submitted it.
  get_stats()                Aggregate counts and most common attack type.
  hash_api_token()           SHA-256 digest under which a token is stored.
  create_api_consumer()      Issue a new random token.
  validate_api_token()       Check token validity and update usage metadata.
"""

import hashlib
import secrets
from datetime import datetime, timezone
from typing import Optional, Any

import numpy as np
from sqlalchemy import and_, desc, false, func, select, update
from sqlalchemy.orm import Session

from backend.community_db.models import APIConsumer, PhishingReport, ScanRecord, User
from backend.utils.logger import describe_exception, get_logger
from backend.utils.helpers import loggable_host

log = get_logger(__name__)


# ---------------------------------------------------------------------------
# Whose scan is it?
# ---------------------------------------------------------------------------

def owned_by(consumer_id: Optional[int] = None, user_id: Optional[int] = None):
    """
    Condition for the scans of one owner: an account, or a token without one.

    A scan never has both.  Without an owner nothing matches.
    """
    if user_id is not None:
        return and_(ScanRecord.user_id == user_id, ScanRecord.consumer_id.is_(None))
    if consumer_id is not None:
        return and_(ScanRecord.consumer_id == consumer_id, ScanRecord.user_id.is_(None))
    return false()


def is_paused_now(session: Session, user_id: Optional[int]) -> bool:
    """
    True if an admin has paused this account.  Until the transaction ends nobody can pause it.

    A check runs for seconds, so what was true when it began says nothing about the moment
    in which it is saved.  Take this lock before one on a scan: deleting an account does too.
    """
    if user_id is None:
        return False
    return session.scalar(select(User.paused_at).where(User.id == user_id)
                          .with_for_update(read=True)) is not None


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
    medium_because:   Optional[str]   = None,
    consumer_id:      Optional[int]   = None,
    user_id:          Optional[int]   = None,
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
        url_score:        Converted URL risk score (None if URL not analysed).
        nlp_score:        DistilBERT phishing probability (None if text not analysed).
        similarity_score: Cosine similarity to nearest known threat (None if store empty).
        combined_score:   Combined score in [0, 1], see api/combine.py.
        verdict:          "phishing" | "legitimate"
        cues_detected:    List of cue labels from predict_with_cues().
        scan_type:        "url" | "text" | "combined"
        ip_address:       Client IP for audit trail.
        medium_because:   Why it is MEDIUM_RISK, see api/guidance.py (None if it is not).
        consumer_id:      Token without an account that submitted the scan.
        user_id:          Account that submitted it.  Give one of the two: without an
                          owner nobody can read the scan.

    Returns:
        The newly created and session-added ScanRecord instance.
        The ``id`` field is None until the session is flushed/committed.

    Raises:
        sqlalchemy.exc.SQLAlchemyError: Propagated if the insert fails.
    """
    if consumer_id is not None and user_id is not None:
        raise ValueError("A scan belongs to an account or to a token, not to both.")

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
        medium_because   = medium_because,
        consumer_id      = consumer_id,
        user_id          = user_id,
    )

    session.add(record)
    # Flush so the DB-generated id/timestamp are populated before returning
    session.flush()

    log.info(
        "ScanRecord #%d saved — verdict=%r score=%.3f type=%r host=%s",
        record.id,
        verdict,
        combined_score,
        scan_type,
        loggable_host(url_scanned),
    )
    return record


# ---------------------------------------------------------------------------
# save_phishing_report
# ---------------------------------------------------------------------------
# Keeps these lock keys apart from other uses of advisory locks
_LINK_LOCK_SPACE: int = 5_081
# Somebody with thousands of reported links must not use up the locks of the database
_LINK_LOCKS: int = 1024


def lock_links(session: Session, *links: str) -> None:
    """
    One change at a time for these reported links, until the transaction ends.

    Two links may share a lock.  All are taken here at once and in one order, so that nobody
    waits for somebody who waits for them: call this once in a transaction.
    """
    for number in sorted({int.from_bytes(hashlib.sha256(link.encode("utf-8", "replace")).digest()[:4], "big")
                          % _LINK_LOCKS for link in links}):
        session.execute(select(func.pg_advisory_xact_lock(_LINK_LOCK_SPACE, number)))


def save_phishing_report(
    session: Session,
    *,
    url:               str,
    message_text:      Optional[str]         = None,
    message_embedding: Optional[list[float]] = None,
    attack_types:      Optional[list[str]]   = None,
    url_score:         Optional[float]       = None,
    nlp_score:         Optional[float]       = None,
    combined_score:    Optional[float]       = None,
    confidence:        float                 = 0.0,
    source:            str                   = "seed",
) -> PhishingReport:
    """
    Insert an example, for scripts/seed_database.py.  It counts as one report that nobody can
    take back.  What people report is saved by feedback.py.
    """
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
    log.info("PhishingReport #%d inserted — confidence=%.3f source=%r", report.id, confidence, source)
    return report


# ---------------------------------------------------------------------------
# get_all_embeddings
# ---------------------------------------------------------------------------

def get_all_embeddings(session: Session) -> list[dict[str, Any]]:
    """
    Retrieve all stored message embeddings from PhishingReport for use in
    the sentence encoder's similarity matching store.

    Only seeded rows with an embedding are returned.  A message that somebody reported never
    raises the score of somebody else's, so nobody can teach the app what counts as phishing.
    Each row is converted into the ``EmbeddingStoreEntry`` format expected
    by ``SentenceEncoder.find_similar()``.

    Args:
        session: Active SQLAlchemy session.

    Returns:
        List of dicts:
        [
          {
            "embedding": np.ndarray,  shape (384,), dtype float32
            "text":      "",          report text is never loaded: it has no owner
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
        .filter(PhishingReport.message_embedding.isnot(None), PhishingReport.source != "community")
        .order_by(desc(PhishingReport.confidence))
        .all()
    )

    store: list[dict[str, Any]] = []
    skipped = 0

    for row in rows:
        if row.message_embedding is None:   # JSON null written by older versions
            continue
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
                "text":      "",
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
                row.id, describe_exception(exc),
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
    *,
    consumer_id: Optional[int] = None,
    user_id: Optional[int] = None,
) -> list[dict]:
    """
    Return the most recent ScanRecord rows of one account, or of one token without an account.

    Args:
        session:        Active SQLAlchemy session.
        limit:          Maximum number of records to return (default 20, max 100).
        verdict_filter: If "phishing" or "legitimate", filters by verdict.
                        None returns both.
        consumer_id:    Token without an account whose scans are returned.
        user_id:        Account whose scans are returned, from the website and its tokens.

    Returns:
        List of ScanRecord.to_dict() dicts, ordered newest first.
        Returns an empty list if no records exist yet.
    """
    limit = min(limit, 100)  # safety cap

    query = (
        session.query(ScanRecord)
        .filter(owned_by(consumer_id, user_id))
        .order_by(desc(ScanRecord.scanned_at), desc(ScanRecord.id))
    )

    if verdict_filter in ("phishing", "legitimate"):
        query = query.filter(ScanRecord.verdict == verdict_filter)

    rows = query.limit(limit).all()

    log.debug(
        "get_recent_scans: returned %d records (limit=%d filter=%r)",
        len(rows), limit, verdict_filter,
    )
    return [row.to_dict() for row in rows]


# ---------------------------------------------------------------------------
# get_owned_scan
# ---------------------------------------------------------------------------

def get_owned_scan(
    session: Session, scan_id: int, consumer_id: Optional[int] = None,
    *, user_id: Optional[int] = None,
) -> Optional[ScanRecord]:
    """Return the scan if it belongs to this account or token, otherwise None."""
    return (
        session.query(ScanRecord)
        .filter(ScanRecord.id == scan_id, owned_by(consumer_id, user_id))
        .first()
    )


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
        log.warning("get_stats: attack type tally failed: %s", describe_exception(exc))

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


# API tokens
# ---------------------------------------------------------------------------
# Tokens carry 256 bits of randomness, so a plain SHA-256 digest cannot be
# reversed by guessing; a slow password hash would add nothing but latency.
TOKEN_BYTES: int = 32


def hash_api_token(token: str) -> str:
    """Return the SHA-256 hex digest under which a token is stored."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_api_consumer(
    session: Session,
    org_name: str,
    email: Optional[str] = None,
    rate_limit_rpm: Optional[int] = None,
    *,
    user_id: Optional[int] = None,
    checks_per_day: Optional[int] = None,
) -> tuple[APIConsumer, str]:
    """
    Issue a new API token.

    Args:
        session:        Active SQLAlchemy session.
        org_name:       Owner of the token.
        email:          Optional contact address.
        rate_limit_rpm: Optional requests-per-minute limit (1 or more).
        user_id:        Account that the token belongs to.  Its limits and history are
                        those of the account.
        checks_per_day: Optional number of checks a day, for a key without an account.

    Returns:
        (consumer, raw_token).  The raw token is not stored and must never be
        logged; show it to its owner once.
    """
    if not org_name or not org_name.strip():
        raise ValueError("org_name must not be empty.")
    if rate_limit_rpm is not None and rate_limit_rpm < 1:
        raise ValueError("rate_limit_rpm must be 1 or more.")

    raw_token = secrets.token_urlsafe(TOKEN_BYTES)
    consumer = APIConsumer(
        token_hash     = hash_api_token(raw_token),
        org_name       = org_name.strip(),
        email          = email,
        is_active      = True,
        rate_limit_rpm = rate_limit_rpm,
        total_requests = 0,
        user_id        = user_id,
        checks_per_day = checks_per_day,
    )
    session.add(consumer)
    session.flush()
    log.info("API consumer #%d created.", consumer.id)
    return consumer, raw_token


def validate_api_token(session: Session, token: str) -> dict[str, Any]:
    """
    Validate an API bearer token and update usage metadata.

    A match on an active consumer increments ``total_requests`` and sets
    ``last_seen_at``; the caller commits via get_db().  Unknown and inactive
    tokens, and those of a paused account, give the same answer so callers cannot
    tell them apart.

    Returns:
        {
          "valid":          bool,
          "org_name":       str | None,
          "rate_limit_rpm": int | None,   # None = use global defaults
          "consumer_id":    int | None,
          "user_id":        int | None,   # the account that made the token
          "user_limit_key": str | None,   # see User.counted_as()
          "user_checks_per_minute": int | None,   # set by an admin
          "checks_per_day": int | None,           # set by an admin, for the account or the key
          "reason":         str,
        }
    """
    consumer: Optional[APIConsumer] = None
    if token and token.strip():
        consumer = (
            session.query(APIConsumer)
            .outerjoin(User, User.id == APIConsumer.user_id)
            .filter(
                APIConsumer.token_hash == hash_api_token(token),
                APIConsumer.is_active.is_(True),
                User.paused_at.is_(None),
            )
            .first()
        )

    if consumer is None:
        log.warning("API token rejected: unknown or inactive.")
        return {
            "valid": False, "org_name": None,
            "rate_limit_rpm": None, "consumer_id": None, "user_id": None, "user_limit_key": None,
            "user_checks_per_minute": None, "checks_per_day": None, "reason": "Invalid or inactive API token.",
        }

    limit_key, checks_per_minute, checks_per_day = None, None, consumer.checks_per_day
    if consumer.user_id is not None:
        limit_key, checks_per_minute, checks_per_day = session.execute(
            select(User.counted_as(), User.checks_per_minute, User.checks_per_day)
            .where(User.id == consumer.user_id)).first() or (None, None, None)

    # Increment in SQL so parallel requests do not overwrite each other
    session.execute(
        update(APIConsumer)
        .where(APIConsumer.id == consumer.id)
        .values(
            total_requests=APIConsumer.total_requests + 1,
            last_seen_at=datetime.now(tz=timezone.utc),
        )
        .execution_options(synchronize_session=False)
    )

    return {
        "valid":          True,
        "org_name":       consumer.org_name,
        "rate_limit_rpm": consumer.rate_limit_rpm,
        "consumer_id":    consumer.id,
        "user_id":        consumer.user_id,
        "user_limit_key": limit_key,
        "user_checks_per_minute": checks_per_minute,
        "checks_per_day": checks_per_day,
        "reason":         "OK",
    }
