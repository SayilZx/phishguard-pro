"""
backend/community_db/models.py
================================
SQLAlchemy ORM model definitions for the Tabbas PostgreSQL schema.

Tables
------
  PhishingReport  — links that people reported as phishing, and the seeded examples.
                    A seeded row has the embedding of its message as a JSON array.

  GenuineReport   — links that people reported as genuine: a mistake of ours.

  SiteCorrection  — what a person at Tabbas decided about a site.  See backend/corrections.py.

  ScanRecord      — every scan submitted through the API, whether or not it
                    was flagged as phishing.  Used for history, stats, and
                    audit trail.

  APIConsumer     — organisations / users that have been issued an API token
                    for programmatic access to the scan endpoints.

  User            — an account of the website: email address and password hash.
  UserSession     — a signed-in browser.
  EmailLink       — a link sent by email to confirm an address, reset a password or change
                    the address.
  KnownBrowser    — a browser that has signed in to an account before.
  GivenUpAddress  — for 2 days: whose limits a given-up address counts for.
  Invitation      — lets one person sign up while that needs an invitation.
  LimitHits       — how often a limit refused a request, by day and kind.

  KnownListUsage, KnownListAccountUsage, KnownListCounts, KnownListState, KnownListMatch
                  — the check against a list of somebody else, see docs/known_lists.md.

The tables of the admin site are in admin/models.py.

Session ids, link codes, invitations and browser ids are random; only their SHA-256 is stored.

Design conventions
------------------
- All primary keys are auto-incrementing integers (simple, no UUID overhead
  for a single-node deployment).
- Timestamps use ``server_default=func.now()`` so PostgreSQL sets them,
  not Python — avoids drift between app server clock and DB clock.
- The message_embedding column on PhishingReport stores the float list as
  JSON.  For large-scale deployments consider pgvector instead.
- All string columns have explicit max lengths to enforce data integrity
  at the DB level, not only in application code.
- ``__repr__`` methods produce readable output in logs and the Flask shell.

Import side effect
------------------
Importing this module registers all classes on ``Base.metadata`` from
``db_connector.py``, which is required before ``Base.metadata.create_all()``
can discover and create the tables.
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    func,
    Index,
    UniqueConstraint,
    and_,
    case,
    or_,
    text,
)

from backend.community_db.db_connector import Base


# ---------------------------------------------------------------------------
# PhishingReport
# ---------------------------------------------------------------------------

class PhishingReport(Base):
    """
    Stores confirmed phishing threats contributed by the community or by
    the automated pipeline when a scan exceeds the phishing confidence threshold.

    Columns
    -------
    id                  Auto-incrementing primary key.
    url                 Site and path of the phishing URL, see shared_link.py (nullable —
                        report may be text-only).  Seeded and older rows hold a full URL.
    message_text        The raw phishing message / email body (nullable).
    message_embedding   384-dim Sentence Transformer embedding stored as a JSON float array.
                        Only seeded rows get one.  Those of older reports are not used.
    attack_types        JSON list of detected cue labels, e.g.
                        ["URGENCY", "IMPERSONATION"].
    url_score           Converted risk score of the URL (0–1).
    nlp_score           DistilBERT phishing probability for the text (0–1).
    combined_score      Combined score of the scan (0–1), see api/combine.py.
    confidence          Overall system confidence in the phishing verdict (0–1).
    report_count        How many people say so: accounts, and keys without one.  Plus 1 if
                        the row was seeded.  See feedback.py.
    improve_count       How many of them let us use the link to improve the checks.
    reviewed_at         When an admin last looked at it.  NULL = never.
    source              Where the report originated: "scan", "community", "seed".
    created_at          UTC timestamp when the record was first inserted.
    updated_at          UTC timestamp of the most recent update (e.g. report_count++).
    """

    __tablename__ = "phishing_reports"

    __table_args__ = (
        # Fast lookups by URL (most common query pattern)
        Index("ix_phishing_reports_url", "url"),
        # Fast lookups by confidence for stats queries
        Index("ix_phishing_reports_confidence", "confidence"),
    )

    id              = Column(Integer, primary_key=True, autoincrement=True)
    url             = Column(String(2048), nullable=True, index=False)
    message_text    = Column(Text, nullable=True)
    message_embedding = Column(
        JSON(none_as_null=True),
        nullable=True,
        comment="384-dim float list; loaded into sentence encoder store",
    )
    attack_types    = Column(
        JSON,
        nullable=False,
        default=list,
        comment='e.g. ["URGENCY", "IMPERSONATION"]',
    )
    url_score       = Column(Float, nullable=True,  comment="Converted URL risk score 0-1")
    nlp_score       = Column(Float, nullable=True,  comment="DistilBERT P(phishing) 0-1")
    combined_score  = Column(Float, nullable=True,  comment="Weighted fusion 0-1")
    confidence      = Column(Float, nullable=False, default=0.0)
    report_count    = Column(Integer, nullable=False, default=1,
                             comment="Incremented on duplicate URL reports")
    improve_count   = Column(Integer, nullable=False, default=0, server_default=text("0"))
    reviewed_at     = Column(DateTime(timezone=True), nullable=True)
    source          = Column(
        String(32),
        nullable=False,
        default="scan",
        comment='"scan" | "community" | "seed"',
    )
    created_at      = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        comment="Set by PostgreSQL — not the app server clock",
    )
    updated_at      = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    def to_dict(self) -> dict:
        """Serialise to a plain dict for JSON API responses."""
        return {
            "id":               self.id,
            "url":              self.url,
            "message_text":     self.message_text,
            "attack_types":     self.attack_types or [],
            "url_score":        self.url_score,
            "nlp_score":        self.nlp_score,
            "combined_score":   self.combined_score,
            "confidence":       self.confidence,
            "report_count":     self.report_count,
            "source":           self.source,
            "created_at":       self.created_at.isoformat() if self.created_at else None,
            "updated_at":       self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<PhishingReport id={self.id} "
            f"confidence={self.confidence:.2f} "
            f"reports={self.report_count} "
            f"url={str(self.url)[:60]!r}>"
        )


# ---------------------------------------------------------------------------
# GenuineReport and SiteCorrection
# ---------------------------------------------------------------------------

class GenuineReport(Base):
    """
    A link that people reported as genuine.  Its site and path and how many said so, never who.

    The columns mean the same as those of PhishingReport.
    """

    __tablename__ = "genuine_reports"
    __table_args__ = (UniqueConstraint("url", name="uq_genuine_reports_url"),)

    id            = Column(Integer, primary_key=True, autoincrement=True)
    url           = Column(String(2048), nullable=False)
    report_count  = Column(Integer, nullable=False)
    improve_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    reviewed_at   = Column(DateTime(timezone=True), nullable=True)
    created_at    = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at    = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    def __repr__(self) -> str:
        return f"<GenuineReport id={self.id}>"


class SiteCorrection(Base):
    """
    A decision of an admin about a site, or about a part of it.

    kind        "phishing" | "reviewed"
    host        As extract_hostname() gives it.
    path        Without the slash at the start and the end.  NULL = the whole site.  Only for "phishing".
    expires_at  NULL = it stays until somebody ends it.
    ended_at    Ended ones stay in the table.
    """

    __tablename__ = "site_corrections"

    id         = Column(Integer, primary_key=True, autoincrement=True)
    kind       = Column(String(16), nullable=False, comment='"phishing" | "reviewed"')
    host       = Column(String(255), nullable=False)
    path       = Column(String(2048), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=True)
    ended_at   = Column(DateTime(timezone=True), nullable=True)

    # Only one that has not ended for each address
    __table_args__ = (Index("uq_site_corrections_open", host, func.coalesce(path, ""), unique=True,
                            postgresql_where=ended_at.is_(None)),)

    def __repr__(self) -> str:
        return f"<SiteCorrection id={self.id} kind={self.kind!r}>"


# ---------------------------------------------------------------------------
# ScanRecord
# ---------------------------------------------------------------------------

class ScanRecord(Base):
    """
    Stores a record for every scan request processed by the API — both
    URL scans and NLP text scans.  Provides the data for the history
    endpoint and the analytics dashboard.

    Columns
    -------
    id              Auto-incrementing primary key.
    url_scanned     The URL that was submitted (nullable if text-only scan).
    message_scanned Truncated message text (first 1000 chars, nullable).
    url_score       Converted risk score of the URL (nullable).
    nlp_score       DistilBERT phishing probability for the text (nullable).
    similarity_score
                    Cosine similarity to the closest known threat in the
                    embedding store (nullable — 0.0 if store is empty).
    combined_score  Combined score (0–1), see api/combine.py.
    verdict         Final human-readable verdict: "phishing" | "legitimate".
    cues_detected   JSON list of cue labels found by predict_with_cues().
    scan_type       "url" | "text" | "combined" — which pipeline ran.
    ip_address      Client IP for rate limiting and audit (nullable).
    scanned_at      UTC timestamp of the scan, set by PostgreSQL.
    consumer_id     Token without an account that submitted the scan.
    user_id         Account that submitted the scan, on the website or with one of
                    its tokens.  With neither, the scan is from before ownership
                    existed and is visible to nobody.
    reported_at     When the owner last said what the scan really was (NULL = not yet).
    report_confirmed
                    The owner's answer: True = phishing, False = genuine, NULL = not sure.
    feedback_link   What the answer counts for, as in the url column of the reports.
                    NULL = it counts for nothing.
    feedback_may_improve
                    The owner lets us use it to improve the checks.
    medium_because  Why our own result is MEDIUM_RISK, a word from api/guidance.py.
                    NULL = it is not, or the scan is from before this was noted.
    """

    __tablename__ = "scan_records"

    __table_args__ = (
        Index("ix_scan_records_scanned_at", "scanned_at"),
        Index("ix_scan_records_verdict",    "verdict"),
        Index("ix_scan_records_url",        "url_scanned"),
        Index("ix_scan_records_consumer_scanned", "consumer_id", "scanned_at"),
        Index("ix_scan_records_user_scanned", "user_id", "scanned_at"),
        Index("ix_scan_records_feedback_link", "feedback_link"),
    )

    id               = Column(Integer, primary_key=True, autoincrement=True)
    url_scanned      = Column(String(2048), nullable=True)
    message_scanned  = Column(String(1000), nullable=True,
                              comment="First 1000 chars of submitted text")
    url_score        = Column(Float, nullable=True)
    nlp_score        = Column(Float, nullable=True)
    similarity_score = Column(Float, nullable=True,
                              comment="Cosine similarity to nearest known threat")
    combined_score   = Column(Float, nullable=False, default=0.0)
    verdict          = Column(
        String(16),
        nullable=False,
        default="legitimate",
        comment='"phishing" | "legitimate"',
    )
    cues_detected    = Column(
        JSON,
        nullable=False,
        default=list,
        comment='e.g. ["URGENCY", "FEAR"]',
    )
    scan_type        = Column(
        String(16),
        nullable=False,
        default="url",
        comment='"url" | "text" | "combined"',
    )
    ip_address       = Column(String(45), nullable=True,
                              comment="IPv4 or IPv6, max 45 chars")
    scanned_at       = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    consumer_id      = Column(
        Integer,
        ForeignKey("api_consumers.id", ondelete="SET NULL",
                   name="fk_scan_records_consumer_id"),
        nullable=True,
    )
    user_id          = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE", name="fk_scan_records_user_id"),
        nullable=True,
    )
    reported_at      = Column(DateTime(timezone=True), nullable=True)
    report_confirmed = Column(Boolean, nullable=True)
    feedback_link    = Column(String(2048), nullable=True)
    feedback_may_improve = Column(Boolean, nullable=True)
    medium_because   = Column(String(16), nullable=True)

    @property
    def feedback(self) -> Optional[str]:
        """What the owner said it really was, None if nothing yet."""
        if self.reported_at is None:
            return None
        return {True: "phishing", False: "genuine", None: "unsure"}[self.report_confirmed]

    @property
    def checks_failed(self) -> list[str]:
        """Checks the input asked for that no trained model completed."""
        failed = []
        if self.url_scanned and self.url_score is None:
            failed.append("url")
        if self.message_scanned and self.nlp_score is None:
            failed.append("message")
        return failed

    def to_dict(self) -> dict:
        """Serialise to a plain dict for JSON API responses."""
        return {
            "id":               self.id,
            "url_scanned":      self.url_scanned,
            "message_scanned":  self.message_scanned,
            "url_score":        self.url_score,
            "nlp_score":        self.nlp_score,
            "similarity_score": self.similarity_score,
            "combined_score":   self.combined_score,
            "verdict":          self.verdict,
            "cues_detected":    self.cues_detected or [],
            "scan_type":        self.scan_type,
            "scanned_at":       self.scanned_at.isoformat() if self.scanned_at else None,
            "checks_failed":    self.checks_failed,
            "partial":          bool(self.checks_failed),
            "feedback":         self.feedback,
            "may_improve":      bool(self.feedback_may_improve),
            "medium_because":   self.medium_because,
        }

    def __repr__(self) -> str:
        return (
            f"<ScanRecord id={self.id} "
            f"verdict={self.verdict!r} "
            f"score={self.combined_score:.3f} "
            f"type={self.scan_type!r} "
            f"at={self.scanned_at}>"
        )


# ---------------------------------------------------------------------------
# APIConsumer
# ---------------------------------------------------------------------------

class APIConsumer(Base):
    """
    Organisations or users that have been issued an API key for programmatic
    access to Tabbas's REST endpoints.

    Tokens are validated on every request by the ``validate_api_token()``
    query function before the route handler runs.

    Columns
    -------
    id              Auto-incrementing primary key.
    token_hash      SHA-256 hex digest of the bearer token.  The token itself is
                    shown once when issued and is never stored.
    org_name        Human-readable name of the organisation or user.
    email           Contact email address (optional but recommended).
    is_active       False to revoke access without deleting the record.
    rate_limit_rpm  Per-minute request limit override for this consumer.
                    NULL means use the global defaults.
    total_requests  Running count of API requests made by this consumer.
    created_at      UTC timestamp when the token was first issued.
    last_seen_at    UTC timestamp of the most recent valid request.
    user_id         Account that made the token.  NULL for keys of organisations, from the admin
                    site or scripts/create_token.py; those have their own limits and history.
    contact_note    How to reach the organisation, as an admin wrote it (optional).
    checks_per_day  Set by an admin for a key without an account.  NULL = the standard.
    """

    __tablename__ = "api_consumers"

    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_api_consumers_token_hash"),
        Index("ix_api_consumers_is_active", "is_active"),
        Index("ix_api_consumers_user_id", "user_id"),
    )

    id              = Column(Integer, primary_key=True, autoincrement=True)
    token_hash      = Column(
        String(64),
        nullable=False,
        comment="SHA-256 hex digest of the bearer token",
    )
    org_name        = Column(String(256), nullable=False)
    email           = Column(String(256), nullable=True)
    is_active       = Column(Boolean, nullable=False, default=True)
    rate_limit_rpm  = Column(
        Integer,
        nullable=True,
        comment="NULL = use global setting",
    )
    total_requests  = Column(
        BigInteger,
        nullable=False,
        default=0,
        comment="Incremented by validate_api_token()",
    )
    created_at      = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    last_seen_at    = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="Updated on each valid API request",
    )
    user_id         = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE", name="fk_api_consumers_user_id"),
        nullable=True,
    )
    contact_note    = Column(String(200), nullable=True)
    checks_per_day  = Column(Integer, nullable=True)

    def to_dict(self) -> dict:
        """Serialise to a plain dict — token_hash is intentionally excluded."""
        return {
            "id":             self.id,
            "org_name":       self.org_name,
            "email":          self.email,
            "is_active":      self.is_active,
            "rate_limit_rpm": self.rate_limit_rpm,
            "total_requests": self.total_requests,
            "created_at":     self.created_at.isoformat() if self.created_at else None,
            "last_seen_at":   self.last_seen_at.isoformat() if self.last_seen_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<APIConsumer id={self.id} "
            f"org={self.org_name!r} "
            f"active={self.is_active} "
            f"requests={self.total_requests}>"
        )


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------

def _now_column(**options) -> Column:
    return Column(DateTime(timezone=True), nullable=False, server_default=func.now(), **options)


def _owner_column(table: str) -> Column:
    return Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE", name=f"fk_{table}_user_id"),
        nullable=False,
    )


class User(Base):
    """
    An account of the website.

    email           Lower case.  See backend/accounts/addresses.py.
    password_hash   Salted scrypt hash, see backend/accounts/passwords.py.
    confirmed_at    When the owner of the address confirmed it.  Until then the account
                    can do nothing, and it is deleted after a week.
    created_at      Time of the last sign-up for an address that is not confirmed.
    limit_key       What the limits of the account are counted under, if it is not the
                    account's own number.  See backend/accounts/store.py, "Given-up addresses".
    limit_key_until When limit_key ends.  NULL = it stays.
    paused_at       When an admin paused the account.  NULL = it is not paused.
    checks_per_minute, checks_per_day
                    Set by an admin.  NULL = the standard.
    google_check    Whether Google may be asked about the links of this account.  NULL = the person
                    was not asked yet, and then nothing goes to Google.
    """

    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("email", name="uq_users_email"),)

    id            = Column(Integer, primary_key=True, autoincrement=True)
    email         = Column(String(254), nullable=False)
    password_hash = Column(String(255), nullable=False)
    confirmed_at  = Column(DateTime(timezone=True), nullable=True)
    created_at    = _now_column()
    limit_key       = Column(String(64), nullable=True)
    limit_key_until = Column(DateTime(timezone=True), nullable=True)
    paused_at         = Column(DateTime(timezone=True), nullable=True)
    checks_per_minute = Column(Integer, nullable=True)
    checks_per_day    = Column(Integer, nullable=True)
    google_check      = Column(Boolean, nullable=True)

    @classmethod
    def counted_as(cls):
        """SQL: what the limits of this account are counted under now."""
        is_live = and_(cls.limit_key.is_not(None),
                       or_(cls.limit_key_until.is_(None), cls.limit_key_until > func.now()))
        return case((is_live, cls.limit_key), else_=func.concat("user:", cls.id))

    def __repr__(self) -> str:
        return f"<User id={self.id}>"      # no address: this can end up in a log


class UserSession(Base):
    """A signed-in browser."""

    __tablename__ = "user_sessions"
    __table_args__ = (
        UniqueConstraint("id_hash", name="uq_user_sessions_id_hash"),
        Index("ix_user_sessions_user_id", "user_id"),
    )

    id           = Column(Integer, primary_key=True, autoincrement=True)
    id_hash      = Column(String(64), nullable=False)
    user_id      = _owner_column("user_sessions")
    created_at   = _now_column()
    last_used_at = _now_column()
    expires_at   = Column(DateTime(timezone=True), nullable=False)


class EmailLink(Base):
    """A link sent by email.  It works once and only until it expires."""

    __tablename__ = "email_links"
    __table_args__ = (
        UniqueConstraint("code_hash", name="uq_email_links_code_hash"),
        Index("ix_email_links_user_id", "user_id"),
    )

    id         = Column(Integer, primary_key=True, autoincrement=True)
    code_hash  = Column(String(64), nullable=False)
    user_id    = _owner_column("email_links")
    purpose    = Column(String(16), nullable=False, comment='"confirm" | "reset" | "change"')
    new_email  = Column(String(254), nullable=True, comment="Only for a change of the address")
    created_at = _now_column()
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at    = Column(DateTime(timezone=True), nullable=True)


class KnownBrowser(Base):
    """
    A browser that has signed in to this account before.

    Its sign-in attempts are counted apart from everybody else's, so that a stranger who
    keeps guessing cannot lock the owner out.  It gives no access by itself.
    """

    __tablename__ = "known_browsers"
    __table_args__ = (
        UniqueConstraint("user_id", "id_hash", name="uq_known_browsers_user_id_hash"),
    )

    id         = Column(Integer, primary_key=True, autoincrement=True)
    user_id    = _owner_column("known_browsers")
    id_hash    = Column(String(64), nullable=False)
    created_at = _now_column()
    expires_at = Column(DateTime(timezone=True), nullable=False)


class GivenUpAddress(Base):
    """
    An address that an account had until its owner changed it or deleted the account.

    It keeps somebody from getting new limits by signing up again.  It names neither the
    address nor the account, and it is removed after 2 days.
    """

    __tablename__ = "given_up_addresses"
    __table_args__ = (UniqueConstraint("address_hash", name="uq_given_up_addresses_address_hash"),)

    id           = Column(Integer, primary_key=True, autoincrement=True)
    address_hash = Column(String(64), nullable=False)
    limit_key    = Column(String(64), nullable=False)
    expires_at   = Column(DateTime(timezone=True), nullable=False)


class Invitation(Base):
    """
    Lets one person sign up while SIGN_UP is "invite".  See backend/accounts/invitations.py.

    reserved_hash   Keyed hash of the address that somebody signed up with, until it is confirmed
                    or reserved_until has passed.  Which account used an invitation is not stored.
    """

    __tablename__ = "invitations"
    __table_args__ = (UniqueConstraint("code_hash", name="uq_invitations_code_hash"),)

    id             = Column(Integer, primary_key=True, autoincrement=True)
    code_hash      = Column(String(64), nullable=False)
    created_at     = _now_column()
    expires_at     = Column(DateTime(timezone=True), nullable=False)
    reserved_hash  = Column(String(64), nullable=True)
    reserved_until = Column(DateTime(timezone=True), nullable=True)
    used_at        = Column(DateTime(timezone=True), nullable=True)
    cancelled_at   = Column(DateTime(timezone=True), nullable=True)


class LimitHits(Base):
    """
    How often the public app refused a request because of a limit.  Nothing about who.

    kind   "checks" | "api" | "tokens" | "sign-in" | "forms" | "pages", see backend/limit_hits.py
    day    In UTC.
    """

    __tablename__ = "limit_hits"

    day   = Column(Date, primary_key=True)
    kind  = Column(String(16), primary_key=True)
    count = Column(BigInteger, nullable=False)


# ---------------------------------------------------------------------------
# Lists of somebody else.  ``list`` is "google", or "google-test" for the stand-in, so that an
# invented answer can never pass for a real one.  None of these tables holds a link, an email
# address or the number of an account.
# ---------------------------------------------------------------------------

class KnownListUsage(Base):
    """How many calls the whole site made in a month.  Counted before each call and never taken back."""

    __tablename__ = "known_list_usage"

    list  = Column(String(16), primary_key=True)
    month = Column(Date, primary_key=True)          # its first day, in UTC
    used  = Column(Integer, nullable=False)


class KnownListAccountUsage(Base):
    """
    The same for one account, until the month ends.

    owner_hash   A keyed hash: of what the limits of the account are counted under, or of an
                 address that was given up this month.  See backend/known_lists/upkeep.py.
    """

    __tablename__ = "known_list_account_usage"

    list       = Column(String(16), primary_key=True)
    month      = Column(Date, primary_key=True)
    owner_hash = Column(String(64), primary_key=True)
    used       = Column(Integer, nullable=False)


class KnownListCounts(Base):
    """
    What went wrong or was not sent, by day (UTC) and kind.  For the CERT list also matches, and kinds
    that begin with "now-" for numbers of that day's list.  Nothing about who or which link.
    """

    __tablename__ = "known_list_counts"

    list  = Column(String(16), primary_key=True)
    day   = Column(Date, primary_key=True)
    kind  = Column(String(24), primary_key=True)
    count = Column(BigInteger, nullable=False)


class KnownListState(Base):
    """
    How the check stands, for the admin site.

    state     "off" | "stand-in" | "on"
    problem   One of PROBLEMS in backend/known_lists/switch.py or cert/switch.py, never a value of a setting.
    """

    __tablename__ = "known_list_state"

    list          = Column(String(16), primary_key=True)
    state         = Column(String(16), nullable=False)
    problem       = Column(String(32), nullable=True)
    monthly_limit = Column(Integer, nullable=False)
    changed_at    = _now_column()
    last_ok_at    = Column(DateTime(timezone=True), nullable=True)


class KnownListMatch(Base):
    """
    An address that is on the list, until the answer ends.  Only matches are kept.

    fingerprint   A keyed hash of the address that was sent.
    kinds         Such as "SOCIAL_ENGINEERING", with commas between them.
    """

    __tablename__ = "known_list_matches"
    __table_args__ = (Index("ix_known_list_matches_expires_at", "expires_at"),)

    list        = Column(String(16), primary_key=True)
    fingerprint = Column(String(64), primary_key=True)
    kinds       = Column(String(64), nullable=False)
    expires_at  = Column(DateTime(timezone=True), nullable=False)
