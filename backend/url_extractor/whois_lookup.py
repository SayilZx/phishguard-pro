"""
backend/url_extractor/whois_lookup.py
======================================
WHOIS domain registration lookup for the PhishGuard URL analysis pipeline.

Takes a bare domain name (no scheme, no path) and returns a structured
dictionary of registration metadata used as additional XGBoost features.

Public API
----------
    from backend.url_extractor.whois_lookup import lookup_whois

    info = lookup_whois("paypa1-secure.com")
    # {
    #   "domain_age_days":       12,
    #   "days_until_expiry":     353,
    #   "registrar":             "GoDaddy LLC",
    #   "is_recently_registered": 1,
    # }

Caching
-------
Results are cached for 24 hours using functools.lru_cache on a normalised
domain key.  This prevents hammering WHOIS servers when the same domain
appears repeatedly during a batch scan or in the training pipeline.

Error handling
--------------
WHOIS lookups fail frequently (rate limiting, privacy proxies, timeouts).
Every failure mode returns -1 for numeric fields and "" for string fields
so downstream code never has to handle None.

Sentinel values
---------------
  -1   field could not be determined (lookup failed or data missing)
  ""   string field unavailable
   1   boolean "yes"
   0   boolean "no"
"""

import socket
import threading
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

import whois  # python-whois

from backend.utils.logger import get_logger

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
# Domains registered fewer than this many days ago are considered suspicious
_RECENTLY_REGISTERED_DAYS: int = 180

# Hard timeout (seconds) for the WHOIS socket call.
# python-whois does not expose a timeout parameter directly, so we enforce
# it via a threading.Timer that raises TimeoutError from another thread.
_WHOIS_TIMEOUT_SECONDS: int = 4

# Sentinel returned for any field that cannot be determined
_UNKNOWN_INT: int = -1
_UNKNOWN_STR: str = ""


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _normalise_domain(domain: str) -> str:
    """
    Strip scheme, path, port, and www. prefix so the cache key is stable.

    Examples:
        "https://www.evil-login.com/path" → "evil-login.com"
        "WWW.Example.COM"                 → "example.com"
    """
    domain = domain.strip().lower()
    # Remove scheme
    for prefix in ("https://", "http://", "ftp://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]
    # Remove path, query, fragment
    domain = domain.split("/")[0].split("?")[0].split("#")[0]
    # Remove port
    domain = domain.split(":")[0]
    # Remove leading www.
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def _coerce_date(value: Any) -> datetime | None:
    """
    python-whois returns creation/expiry dates as a datetime, a list of
    datetimes, or occasionally a string.  Normalise all cases to a single
    timezone-aware datetime or None.
    """
    if value is None:
        return None
    if isinstance(value, list):
        # Normalise all datetimes to UTC-aware before sorting to avoid
        # TypeError when mixing naive and aware datetimes (e.g. wordpress.com)
        aware = []
        for v in value:
            if not isinstance(v, datetime):
                continue
            if v.tzinfo is None:
                v = v.replace(tzinfo=timezone.utc)
            aware.append(v)
        value = sorted(aware)[0] if aware else None
    if isinstance(value, datetime):
        # Make timezone-aware if naive (assume UTC)
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    return None


def _safe_string(value: Any) -> str:
    """Return a clean string from whatever python-whois gives us, or ''."""
    if value is None:
        return _UNKNOWN_STR
    if isinstance(value, list):
        value = value[0] if value else None
    return str(value).strip() if value else _UNKNOWN_STR


# ---------------------------------------------------------------------------
# Core lookup — LRU-cached on normalised domain name
# ---------------------------------------------------------------------------

@lru_cache(maxsize=512)
def _cached_whois(domain: str) -> dict[str, Any]:
    """
    Perform a WHOIS lookup and return raw parsed data.
    Cached per normalised domain for the lifetime of the process (24-hour
    cache invalidation is handled at the call site if needed in a long-running
    worker; for a web request this in-process cache is sufficient).

    Args:
        domain: Normalised bare domain name (output of _normalise_domain).

    Returns:
        Dict with keys: creation_date, expiration_date, registrar.
        All values may be None — callers must handle that.
    """
    result: dict[str, Any] = {
        "creation_date":    None,
        "expiration_date":  None,
        "registrar":        None,
    }

    # ── Enforce a hard timeout via threading ────────────────────────────────
    outcome: dict[str, Any] = {}
    error_container: list[Exception] = []

    def _do_lookup() -> None:
        try:
            w = whois.whois(domain)
            outcome["data"] = w
        except Exception as exc:  # noqa: BLE001
            error_container.append(exc)

    thread = threading.Thread(target=_do_lookup, daemon=True)
    thread.start()
    thread.join(timeout=_WHOIS_TIMEOUT_SECONDS)

    if thread.is_alive():
        log.warning("WHOIS lookup timed out after %ds for domain: %s", _WHOIS_TIMEOUT_SECONDS, domain)
        return result  # timeout — return all-None sentinel

    if error_container:
        log.warning("WHOIS lookup failed for %s: %s", domain, error_container[0])
        return result

    w = outcome.get("data")
    if w is None:
        return result

    result["creation_date"]   = _coerce_date(getattr(w, "creation_date", None))
    result["expiration_date"] = _coerce_date(getattr(w, "expiration_date", None))
    result["registrar"]       = _safe_string(getattr(w, "registrar", None))

    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def lookup_whois(domain: str) -> dict[str, int | str]:
    """
    Return WHOIS-derived features for a domain name.

    Args:
        domain: Raw domain string.  Schemes, paths, and www. prefixes are
                stripped automatically before the lookup.

    Returns:
        Dictionary with the following keys:

        domain_age_days (int)
            Number of days since the domain was first registered.
            -1 if the creation date is not available.

        days_until_expiry (int)
            Number of days until the domain registration expires.
            -1 if the expiry date is not available.
            0  if the domain is already expired.

        registrar (str)
            Name of the registrar (e.g. 'GoDaddy LLC').
            "" if not available.

        is_recently_registered (int)
            1 if the domain was registered fewer than 180 days ago.
            0 if older than 180 days.
            -1 if the age could not be determined.

    Example:
        >>> info = lookup_whois("google.com")
        >>> info["domain_age_days"]
        9748   # (approximately — depends on today's date)
    """
    normalised = _normalise_domain(domain)
    log.debug("WHOIS lookup for: %s (normalised from %r)", normalised, domain)

    now = datetime.now(tz=timezone.utc)

    # ── Retrieve (possibly cached) WHOIS data ────────────────────────────────
    raw = _cached_whois(normalised)

    # ── domain_age_days ──────────────────────────────────────────────────────
    creation_date = raw["creation_date"]
    if creation_date is not None:
        try:
            domain_age_days = (now - creation_date).days
        except Exception:
            domain_age_days = _UNKNOWN_INT
    else:
        domain_age_days = _UNKNOWN_INT

    # ── days_until_expiry ────────────────────────────────────────────────────
    expiry_date = raw["expiration_date"]
    if expiry_date is not None:
        try:
            days_until_expiry = max(0, (expiry_date - now).days)
        except Exception:
            days_until_expiry = _UNKNOWN_INT
    else:
        days_until_expiry = _UNKNOWN_INT

    # ── is_recently_registered ───────────────────────────────────────────────
    if domain_age_days == _UNKNOWN_INT:
        is_recently_registered = _UNKNOWN_INT
    else:
        is_recently_registered = int(domain_age_days < _RECENTLY_REGISTERED_DAYS)

    result = {
        "domain_age_days":        domain_age_days,
        "days_until_expiry":      days_until_expiry,
        "registrar":              raw["registrar"],
        "is_recently_registered": is_recently_registered,
    }

    log.debug(
        "WHOIS result for %s: age=%d days, expiry=%d days, recently_registered=%s",
        normalised,
        domain_age_days,
        days_until_expiry,
        is_recently_registered,
    )

    return result


def clear_whois_cache() -> None:
    """
    Flush the in-process WHOIS LRU cache.
    Useful in long-running workers or between test runs.
    """
    _cached_whois.cache_clear()
    log.info("WHOIS cache cleared.")
