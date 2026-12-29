"""
backend/url_extractor/whois_lookup.py
======================================
WHOIS registration records, shown to the user.  No model and no score uses them.

Public API
----------
    from backend.url_extractor.whois_lookup import lookup_whois

    info = lookup_whois("example.com")
    # {
    #   "status":                "completed",
    #   "domain_age_days":       12,
    #   "days_until_expiry":     353,
    #   "registrar":             "Example Registrar",
    #   "is_recently_registered": 1,
    # }

Status
------
  completed   There is a record.  A field it lacks is -1, or "" for the registrar.
  failed      It could not be checked: no answer, a refusal, too slow, or no record.
              Every field is unknown.  This says nothing good or bad about the site.
  not_run     A private name or address, which is never looked up.

read_whois() does the work and may block; a scan runs it under its own time limit
(see time_limit.py).  lookup_whois() is the same with a limit.

Caching
-------
Records are kept in memory while the app runs, up to 512 names.  A failed lookup is
not kept, so the next scan tries again.
"""

import logging
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

import whois  # python-whois

from backend.url_extractor.time_limit import LOOKUP_SECONDS, LookupFailed, run_in_time
from backend.utils.helpers import is_internal_host, normalise_lookup_host
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

# python-whois prints its own lines to stderr.  A failed lookup is in our log already, and in
# our words.
_library = logging.getLogger("whois")
_library.handlers[:] = [logging.NullHandler()]
_library.propagate = False

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
# Domains registered fewer than this many days ago are considered suspicious
_RECENTLY_REGISTERED_DAYS: int = 180

# Sentinel returned for any field that cannot be determined
_UNKNOWN_INT: int = -1
_UNKNOWN_STR: str = ""


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _normalise_domain(domain: str) -> str:
    """
    Strip scheme, userinfo, path, port, and www. so the cache key is stable.

    Examples:
        "https://www.evil-login.com/path" → "evil-login.com"
        "WWW.Example.COM"                 → "example.com"
        "http://google.com:80@evil.com"   → "evil.com"
    """
    return normalise_lookup_host(domain)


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
    The dates and the registrar of a normalised domain.  Blocks while it waits.

    lru_cache does not keep exceptions, so only real answers are cached.

    Raises:
        Exception: Whatever python-whois raises, or LookupFailed.
    """
    answer = whois.whois(domain)
    record = {
        "creation_date":   _coerce_date(getattr(answer, "creation_date", None)),
        "expiration_date": _coerce_date(getattr(answer, "expiration_date", None)),
        "registrar":       _safe_string(getattr(answer, "registrar", None)),
    }
    # python-whois hides connection errors and then returns an empty record
    if not any(record.values()):
        raise LookupFailed("The record is empty.")
    return record


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def no_whois(status: str) -> dict[str, int | str]:
    """The answer without a record; ``status`` is "failed" or "not_run"."""
    return {
        "status":                 status,
        "domain_age_days":        _UNKNOWN_INT,
        "days_until_expiry":      _UNKNOWN_INT,
        "registrar":              _UNKNOWN_STR,
        "is_recently_registered": _UNKNOWN_INT,
    }


def read_whois(domain: str) -> dict[str, int | str]:
    """
    Registration details of a domain name, without a time limit.

    Args:
        domain: Raw domain string.  Schemes, paths, and www. prefixes are
                stripped automatically before the lookup.

    Returns:
        status (str)
            "completed", "failed" or "not_run", see the top of this file.

        domain_age_days (int)
            Days since the domain was first registered, -1 if unknown.

        days_until_expiry (int)
            Days until the registration expires, 0 if it has, -1 if unknown.

        registrar (str)
            Name of the registrar, "" if unknown.

        is_recently_registered (int)
            1 if registered fewer than 180 days ago, 0 if earlier, -1 if unknown.
    """
    normalised = _normalise_domain(domain)
    if not normalised or is_internal_host(normalised):
        return no_whois("not_run")
    try:
        record = _cached_whois(normalised)
    except Exception as exc:  # noqa: BLE001
        log.warning("WHOIS lookup failed for %s: %s", normalised, describe_exception(exc))
        return no_whois("failed")

    now = datetime.now(tz=timezone.utc)
    result = {**no_whois("completed"), "registrar": record["registrar"]}
    if record["creation_date"] is not None:
        result["domain_age_days"] = max(0, (now - record["creation_date"]).days)
        result["is_recently_registered"] = int(result["domain_age_days"] < _RECENTLY_REGISTERED_DAYS)
    if record["expiration_date"] is not None:
        result["days_until_expiry"] = max(0, (record["expiration_date"] - now).days)
    return result


def lookup_whois(domain: str) -> dict[str, int | str]:
    """read_whois() that gives up after LOOKUP_SECONDS.  Never raises."""
    [answer] = run_in_time(LOOKUP_SECONDS, lambda: read_whois(domain))
    return no_whois("failed") if isinstance(answer, BaseException) else answer


def clear_whois_cache() -> None:
    """
    Flush the in-process WHOIS LRU cache.
    Useful in long-running workers or between test runs.
    """
    _cached_whois.cache_clear()
    log.info("WHOIS cache cleared.")
