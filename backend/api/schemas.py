"""
backend/api/schemas.py
=======================
Pydantic v2 request and response schemas for the PhishGuard Pro REST API.

Every schema is a Pydantic ``BaseModel`` subclass.  Flask route handlers
use them for:
  - Input validation   (request body → schema.model_validate(data))
  - Output serialisation (model instance → schema.model_dump())

Pydantic v2 conventions used throughout:
  - ``model_config = ConfigDict(...)`` replaces v1's inner ``class Config``
  - ``model_validator(mode="before")`` for cross-field validation
  - ``Field(...)`` with ``description`` drives future OpenAPI generation
  - All ``Optional`` fields default to ``None`` unless stated otherwise
  - JSON serialisation uses ``model.model_dump(mode="json")`` so datetime
    objects are automatically ISO-8601 encoded

Schema index
------------
  Requests
    ScanRequest      POST /api/v1/scan
    ReportRequest    POST /api/v1/report

  Responses
    URLResult        URL sub-result nested inside ScanResponse
    NLPResult        NLP sub-result nested inside ScanResponse
    SimilarityResult Embedding similarity sub-result nested inside ScanResponse
    ScanResponse     Full response for POST /api/v1/scan
    ReportResponse   Response for POST /api/v1/report
    StatsResponse    Response for GET /api/v1/stats
    HistoryResponse  Response for GET /api/v1/history
    HealthResponse   Response for GET /api/v1/health

  Parts of ScanResponse added later (older clients can ignore them)
    CheckResult      Status, score and reasons of one check
    MessageLinks     The links found in the message, and how many were checked
    MessageWarning   One warning about the message
    Guidance         What people can do about the result
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

from backend.link_rules.before_at import readable
from backend.utils.helpers import extract_hostname, sanitise_url


# ============================================================================
# Request Schemas
# ============================================================================

class ScanRequest(BaseModel):
    """
    Request body for ``POST /api/v1/scan``.

    At least one of ``url`` or ``message`` must be provided.  Both can be
    provided simultaneously — the scan pipeline will run the URL extractor
    on the URL and the message checks on the message.  The highest score counts.

    Fields
    ------
    url
        The URL to analyse.  Accepts bare domains (``example.com``), URLs
        with or without a scheme (``http://`` is prepended if missing).
        Max 2048 characters to mirror the ``PhishingReport.url`` DB column.

    message
        Free-form text to classify — email body, SMS content, web page
        excerpt.  Max 10,000 characters; truncated to 512 tokens before
        DistilBERT inference.

    include_features
        If True, the response includes the raw URL feature vector extracted
        by ``feature_extractor.py``.  Useful for debugging and model auditing.
        Defaults to False to keep responses compact.
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,   # auto-strip leading/trailing spaces
        str_min_length=0,
        extra="forbid",              # reject unknown fields — no silent data loss
    )

    url: Optional[str] = Field(
        default=None,
        max_length=2048,
        description="URL to scan for phishing indicators.",
        examples=["https://secure-paypal-login.tk/verify"],
    )
    message: Optional[str] = Field(
        default=None,
        max_length=10_000,
        description="Email body or message text to classify.",
        examples=["Dear customer, your account has been suspended. Click here to verify."],
    )
    include_features: bool = Field(
        default=False,
        description="Include raw URL feature vector in response.",
    )

    @field_validator("url", "message")
    @classmethod
    def storable_text(cls, value: Optional[str]) -> Optional[str]:
        """Reject characters PostgreSQL cannot store (NUL, lone surrogates)."""
        if value is not None:
            if "\x00" in value:
                raise ValueError("Text must not contain NUL characters.")
            if any("\ud800" <= ch <= "\udfff" for ch in value):
                raise ValueError("Text must be valid Unicode.")
        return value

    @field_validator("url")
    @classmethod
    def usable_url(cls, value: Optional[str]) -> Optional[str]:
        """Reject URLs that name no host or are too long to index."""
        if value:
            if len(value.encode("utf-8")) > 2048:
                raise ValueError("URL is too long.")
            try:
                # A disguised @, as in paypal.com%40example.net, gets an answer too
                extract_hostname(readable(value))
                sanitise_url(readable(value))
            except ValueError:
                raise ValueError("URL has no valid host.") from None
        return value

    @model_validator(mode="after")
    def at_least_one_input(self) -> "ScanRequest":
        """Reject requests that supply neither a URL nor a message."""
        if not self.url and not self.message:
            raise ValueError(
                "At least one of 'url' or 'message' must be provided."
            )
        return self


class ReportRequest(BaseModel):
    """
    Request body for ``POST /api/v1/report``.

    What the caller says one of their own scans really was.  Send ``answer``, or the older
    ``confirmed``, not both.

    Fields
    ------
    scan_id
        The ``scan_id`` returned in a previous ``ScanResponse``.
        Must reference one of the caller's own scans.

    answer
        "phishing" | "genuine" | "unsure".  Sending another one later changes it.

    may_improve
        True if the caller lets us use the link and the answer to improve the checks.
        Only a real true counts as consent.

    confirmed
        Older form, accepted once for each scan.
        True  → the same as "phishing".
        False → the scan was a false positive; nothing is shared.
    """

    model_config = ConfigDict(extra="forbid")

    scan_id: int = Field(
        ...,
        gt=0,
        description="ID of the ScanRecord to report.",
        examples=[42],
    )
    answer: Optional[Literal["phishing", "genuine", "unsure"]] = Field(
        default=None,
        description="What the scan really was.",
    )
    may_improve: StrictBool = Field(
        default=False,
        description="Consent to use the link and the answer to improve the checks.",
    )
    confirmed: Optional[bool] = Field(
        default=None,
        description="Older form: true if the scan was phishing.",
    )

    @model_validator(mode="after")
    def one_form(self) -> "ReportRequest":
        if (self.answer is None) == (self.confirmed is None):
            raise ValueError("Send either 'answer' or 'confirmed'.")
        if self.confirmed is not None and self.may_improve:
            raise ValueError("'may_improve' needs 'answer'.")
        return self


# ============================================================================
# Response Sub-schemas (nested inside ScanResponse)
# ============================================================================

class URLResult(BaseModel):
    """Sub-result block for URL analysis by XGBoost."""

    model_config = ConfigDict(extra="ignore")

    url_score: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="Risk score of the URL (0–1), converted from the output of the link model. "
                    "Not a probability.",
    )
    features: Optional[dict[str, Any]] = Field(
        default=None,
        description="Raw feature vector (only present when include_features=True).",
    )
    whois: Optional[dict[str, Any]] = Field(
        default=None,
        description='WHOIS domain registration metadata. "status" is "completed", "failed" (could '
                    'not be checked) or "not_run" (private name). Not used for the score.',
    )
    dns: Optional[dict[str, Any]] = Field(
        default=None,
        description='DNS records. "status" is "completed", "partial", "failed" or "not_run"; a '
                    "record that could not be checked is null, not 0. Not used for the score.",
    )


class NLPResult(BaseModel):
    """Sub-result block for NLP analysis by DistilBERT."""

    model_config = ConfigDict(extra="ignore")

    nlp_score: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="Risk score of the text (0–1), converted from the DistilBERT output. Not a probability.",
    )
    nlp_label: str = Field(
        ...,
        description='"phishing" when nlp_score is 0.40 or more, otherwise "legitimate".',
    )
    mode: str = Field(
        ...,
        description='"neural" or "keyword_baseline".',
    )
    cues: Optional[dict[str, bool]] = Field(
        default=None,
        description="Detected persuasion cues (URGENCY, IMPERSONATION, FEAR, REWARD_BAITING).",
    )
    cue_keywords_found: Optional[dict[str, list[str]]] = Field(
        default=None,
        description="Specific keywords that triggered each cue.",
    )
    embedded_urls: Optional[list[str]] = Field(
        default=None,
        description="http, https, ftp and www. addresses in the message text. "
                    "message_links has every link and its result.",
    )


class SimilarityResult(BaseModel):
    """Sub-result block for semantic similarity matching."""

    model_config = ConfigDict(extra="ignore")

    similarity_score: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="Cosine similarity to the closest known threat in the store.",
    )
    is_known_threat: bool = Field(
        ...,
        description="True if similarity_score >= the configured threshold (0.80).",
    )
    best_match_text: Optional[str] = Field(
        default=None,
        description="Always null: matched text may belong to another user.",
    )


class CheckResult(BaseModel):
    """
    Result of one check.

    Only a completed check says anything.  "failed" and "not_run" mean that this
    part was not checked, and ``reasons`` says why.  Rules have a verdict only
    when they found something: they never say LOW_RISK.
    """

    status: str = Field(..., description='"completed" | "failed" | "not_run".')
    score: Optional[float] = Field(
        default=None, ge=0.0, le=1.0,
        description="Risk score (0–1). Null for rules and for checks without a result.",
    )
    verdict: Optional[str] = Field(
        default=None, description='"LOW_RISK" | "MEDIUM_RISK" | "HIGH_RISK" | null.',
    )
    reasons: list[str] = Field(default_factory=list, description="The result in plain words.")


class LinkService(BaseModel):
    """A service where anyone can make a page, share a file or similar."""

    name: str = Field(..., description="Name of the service, or its address if we do not know the name.")
    run_by: Optional[str] = Field(default=None, description="Who runs the service. Null if not known.")
    what: Optional[str] = Field(
        default=None, description='What people put there, such as "site", "file", "form" or "group invite".')


class LinkCompany(BaseModel):
    """A listed company and the proven address of it that a link is on."""

    name: str
    site: str


class MessageLink(CheckResult):
    """One link of the message.  Only its text was looked at; it was not opened."""

    url: str = Field(..., description="Where the link goes.")
    site: str = Field(..., description="Registered domain or IP address. Empty if unreadable.")
    text: Optional[str] = Field(
        default=None, description="The words shown instead of the address, if there are any.",
    )
    destination_hidden: Optional[bool] = Field(
        default=None, description="As in ScanResponse, for this link.")
    service: Optional[LinkService] = Field(
        default=None, description="As link_service in ScanResponse, for this link.")


class MessageLinks(BaseModel):
    """Links found in the message."""

    found: int = Field(..., description="Number of different links.")
    checked: int = Field(..., description="Links that got a score.")
    not_checked: int = Field(..., description="Links without a score. Nothing is known about them.")
    limit: int = Field(..., description="Most links checked in one message.")
    links: list[MessageLink] = Field(
        default_factory=list, description="The links that were chosen for checking.",
    )


class MessageWarning(BaseModel):
    """A rule that found something in the message."""

    code: str = Field(
        ..., description='"LINK_TEXT_MISMATCH" | "COMPANY_MISMATCH" | "RUN_REQUEST".')
    text: str


# ============================================================================
# Primary Response Schemas
# ============================================================================

class Correction(BaseModel):
    """What a person at Tabbas decided about a site.  See backend/corrections.py."""

    kind: str = Field(..., description='"phishing" | "reviewed".')
    reviewed_on: str = Field(..., description="Day of the decision in UTC, such as 2026-12-29.")
    text: str = Field(..., description="The same in words. It never says that a site is safe.")


class Guidance(BaseModel):
    """What people can do about the result.  See backend/api/guidance.py."""

    code: str = Field(..., description='"NOT_SURE" (nothing in particular was found, but it is not LOW_RISK) | '
                                       '"PARTLY_CHECKED" | "BEFORE_YOU_TRUST_IT" | "ON_A_LIST" (a list of somebody '
                                       'else has the link, see known_lists).')
    title: Optional[str] = Field(
        default=None, description='A title for the result, only with "NOT_SURE" and "ON_A_LIST".')
    text: str = Field(..., description="What to know and do, or a sentence that leads to the steps.")
    steps: list[str] = Field(..., description="Short steps, in this order. What link_note or text already says is left out. "
                                         'Empty with "ON_A_LIST".')


class ScanResponse(BaseModel):
    """
    Full response returned by ``POST /api/v1/scan``.

    The ``verdict`` field uses a three-tier risk labelling:
      LOW_RISK    combined_score < 0.40
      MEDIUM_RISK combined_score 0.40 – 0.70
      HIGH_RISK   combined_score > 0.70

    If a person at Tabbas corrected the site, ``verdict`` is LOW_RISK or HIGH_RISK whatever the
    score, and ``correction`` says so.  ``own_verdict`` and every score stay our own result.

    Sub-result blocks (``url_result``, ``nlp_result``, ``similarity_result``)
    are ``None`` when the corresponding pipeline did not run or failed; see
    ``checks_failed`` and ``partial``.
    """

    model_config = ConfigDict(extra="ignore", protected_namespaces=())

    scan_id: int = Field(..., description="Primary key of the saved ScanRecord.")
    verdict: str = Field(
        ...,
        description='"LOW_RISK" | "MEDIUM_RISK" | "HIGH_RISK".',
    )
    own_verdict: str = Field(
        ...,
        description="The verdict from our own checks, before a correction.",
    )
    correction: Optional[Correction] = Field(
        default=None,
        description="Set if a person at Tabbas decided about the submitted link. verdict follows it.",
    )
    shares: dict[str, Optional[str]] = Field(
        default_factory=dict,
        description='What POST /report would count for the answers "phishing" and "genuine": site and '
                    "path of the submitted link, or null for nothing.",
    )
    combined_score: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="Highest score of the completed checks. Warnings and likeness to known "
                    "attacks can lift it to 0.40, and nothing lowers it.",
    )
    url_result: Optional[URLResult] = Field(
        default=None,
        description="URL analysis details (None if no URL was submitted).",
    )
    nlp_result: Optional[NLPResult] = Field(
        default=None,
        description="NLP analysis details (None if no message was submitted).",
    )
    similarity_result: Optional[SimilarityResult] = Field(
        default=None,
        description="Semantic similarity result (None if store is empty).",
    )
    cues_detected: list[str] = Field(
        default_factory=list,
        description='Active cue labels, e.g. ["URGENCY", "FEAR"].',
    )
    scan_type: str = Field(
        ...,
        description='"url" | "text" | "combined".',
    )
    timestamp: str = Field(
        ...,
        description="ISO-8601 UTC timestamp of the scan.",
    )
    checks_requested: list[str] = Field(
        ...,
        description='Checks the input asked for: "url" and/or "message".',
    )
    checks_completed: list[str] = Field(
        ...,
        description="Checks a trained model completed.",
    )
    checks_failed: list[str] = Field(
        default_factory=list,
        description="Requested checks that no trained model could complete.",
    )
    partial: bool = Field(
        default=False,
        description="True when a requested check or a link in the message has no result.",
    )
    checks: dict[str, CheckResult] = Field(
        default_factory=dict,
        description="Result of each check by name: url, message, message_links, link_text, "
                    "claimed_company, run_request, community_reports, attack_stories. "
                    "Checks that do not apply to the input are left out.",
    )
    guidance: Optional[Guidance] = Field(
        default=None,
        description="What people can do about the result, in the words of the pages. It changes no score. With a match in "
                    "known_lists it has the code ON_A_LIST, also for HIGH_RISK and for a correction. Otherwise null for "
                    "HIGH_RISK, for a correction, for a complete LOW_RISK whose destination can be seen, and in "
                    "/history for a MEDIUM_RISK scan from before this was saved.",
    )
    reasons: list[str] = Field(
        default_factory=list,
        description="Everything the pages tell about the result: first why the verdict is MEDIUM_RISK "
                    "or HIGH_RISK, then what we noticed in the address, the message and the "
                    "registration of the site. What we noticed is no proof, and is there for "
                    "LOW_RISK too. Empty if nothing stood out.",
    )
    warnings: list[MessageWarning] = Field(
        default_factory=list, description="Rules that found something in the message.",
    )
    message_links: Optional[MessageLinks] = Field(
        default=None, description="Links in the message (None if no message was submitted).",
    )
    notices: list[str] = Field(
        default_factory=list, description="What was not checked, and what the result does not mean.",
    )
    model_versions: dict[str, Optional[str]] = Field(
        default_factory=dict,
        description='Version of each model: "url", "message", "attack_stories", and of the '
                    '"link_rules". Null when off. "url" is the model that scored every link of '
                    'this scan. Rules that are only tried out have "preview" in their version.',
    )
    link_signs: Optional[list[str]] = Field(
        default=None,
        description="Facts that can be seen in the submitted address, in plain words. They are not "
                    "proof, and not the reasons for the score. Null if they could not be listed.",
    )
    link_note: Optional[str] = Field(
        default=None,
        description="How to read the level of the submitted link, for kinds of links that the model "
                    "often gets wrong, or what to do with it. It changes no score. Null if there is "
                    "nothing to add.",
    )
    destination_hidden: Optional[bool] = Field(
        default=None,
        description="True for a short link such as bit.ly/x: we can't tell where it goes. "
                    "Null if no link was submitted or it was not checked.",
    )
    link_service: Optional[LinkService] = Field(
        default=None,
        description="Set if the submitted link is in a place where anyone can make a page. "
                    "Such a page is never vouched for, whatever its level.",
    )
    link_company: Optional[LinkCompany] = Field(
        default=None,
        description="Set if the submitted link is on a proven site of a listed company and has no trick in "
                    "it, such as the address of another site.",
    )
    link_site_of: Optional[LinkCompany] = Field(
        default=None,
        description="Set instead of link_company if the submitted link is on a proven site of a listed company, "
                    "but may lead elsewhere, or the page may have been made by a user.",
    )
    link_model_score: Optional[float] = Field(
        default=None, ge=0.0, le=1.0,
        description="Score of the link model alone. url_result.url_score is the score after the link rules.",
    )
    link_rules: list[str] = Field(
        default_factory=list,
        description='The link rules that changed the score: "short_link", "shared_place", "company_site", '
                    '"lookalike", "words_before_at". Empty while the rules are off.',
    )


class ReportResponse(BaseModel):
    """Response returned by ``POST /api/v1/report``."""

    model_config = ConfigDict(extra="ignore")

    success: bool
    message: str
    report_id: Optional[int] = Field(
        default=None,
        description="Number of the report that the answer counts for, None if it counts for none. "
                    "Reports of phishing and of genuine links are numbered apart.",
    )
    answer: str = Field(..., description='"phishing" | "genuine" | "unsure".')
    may_improve: bool = False
    shared_link: Optional[str] = Field(
        default=None,
        description="Site and path that the answer counts for, None if it counts for nothing.",
    )


class StatsResponse(BaseModel):
    """Response returned by ``GET /api/v1/stats``."""

    model_config = ConfigDict(extra="ignore")

    total_scans: int
    total_phishing_scans: int
    total_legitimate_scans: int
    phishing_rate: float = Field(..., ge=0.0, le=1.0)
    total_confirmed_threats: int
    most_common_attack_type: str
    total_reports: int


class HistoryResponse(BaseModel):
    """Response returned by ``GET /api/v1/history``."""

    model_config = ConfigDict(extra="ignore")

    count: int
    scans: list[dict[str, Any]]


class HealthResponse(BaseModel):
    """Response returned by ``GET /api/v1/health``."""

    model_config = ConfigDict(extra="ignore")

    status: str = Field(..., description='"ok" | "degraded" (links are checked, but the approved model or rules '
                                         'had to be left out) | "error" (links cannot be checked, 503).')
    database: bool = Field(..., description="True if PostgreSQL is reachable.")
    distilbert_loaded: bool = Field(..., description="True if DistilBERT model is loaded.")
    sentence_encoder_loaded: bool = Field(..., description="True if SentenceEncoder is loaded.")
    xgboost_loaded: bool = Field(..., description="True if a link model is loaded.")
    link_model_version: Optional[str] = Field(
        default=None, description="Version of the link model in use. Null if none is loaded.")
    link_model_fallback: bool = Field(
        default=False,
        description="True if link model 3 is approved but could not be loaded, so the older one is used.")
    link_rules_version: Optional[str] = Field(
        default=None, description='Version of the link rules in use, with "preview" if they are not approved. '
                                  "Null while they are off.")
    link_rules_failed: bool = Field(
        default=False,
        description="True if the link rules should be in use but had to be left out, because a file was changed or "
                    "is damaged. The link model then decides alone.")
    version: str = Field(default="1.0.0")
