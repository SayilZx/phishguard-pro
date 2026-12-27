"""
backend/url_extractor/dns_checker.py
=====================================
DNS records of a site, shown to the user.  No model and no score uses them.

Public API
----------
    from backend.url_extractor.dns_checker import check_dns

    info = check_dns("example.com")
    # {
    #   "status":          "completed",
    #   "has_a_record":    1,
    #   "has_mx_record":   0,
    #   "has_ns_record":   1,
    #   "ns_count":        2,
    #   "a_record_ttl":    300,
    #   "ip_address":      "203.0.113.7",
    #   "ip_country_code": "NL",
    #   "is_fast_flux":    0,
    # }

"No such record" and "no answer" are different things
------------------------------------------------------
  * 1 or 0 in a has_ field is an answer of the DNS: there is a record, or none.
  * None means that this record could not be checked: too slow, refused or broken.
    That says nothing good or bad about the site.

  status  completed   every question was answered
          partial     some were
          failed      none was
          not_run     a private name or address, which is never looked up

read_dns() does the work; a scan runs it under its own time limit (see
time_limit.py).  check_dns() is the same with a limit.

ip_country_code is read from a local GeoLite2 file, and blank unless
GEOLITE2_DB_PATH is set.

Caching
-------
Complete answers are kept in memory while the app runs, up to 512 names.
"""

import time
from functools import lru_cache
from typing import Any

import dns.resolver

from backend.url_extractor.time_limit import LOOKUP_SECONDS, LookupFailed, run_in_time
from backend.utils.helpers import is_internal_host, normalise_lookup_host
from backend.utils.logger import describe_exception, get_logger
from config.settings import settings

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
# Less than the whole limit, so that the answers so far are not lost
_DNS_SECONDS: float = LOOKUP_SECONDS - 0.5
_UNKNOWN_INT: int   = -1
_UNKNOWN_STR: str   = ""

# TTL threshold below which a domain is considered fast-flux suspicious
_FAST_FLUX_TTL_THRESHOLD: int = 300  # seconds

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _normalise_domain(domain: str) -> str:
    """Real hostname without userinfo, port or www. — a stable cache key."""
    return normalise_lookup_host(domain)


def _resolve(domain: str, record_type: str, end: float) -> dns.resolver.Answer | None:
    """
    The records of one type, or None if the DNS says that there are none.

    Args:
        end: time.monotonic() at which the answer must be there.

    Raises:
        Exception: If there was no usable answer.
    """
    left = end - time.monotonic()
    if left <= 0:
        raise LookupFailed("The time limit was reached.")
    resolver = dns.resolver.Resolver()
    resolver.lifetime = left
    try:
        return resolver.resolve(domain, record_type)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None


@lru_cache(maxsize=1)
def _open_country_reader(path: str) -> Any | None:
    """
    Open a GeoLite2 file, or return None if that is not possible.

    Failures are cached as well, so a bad path is logged once, not on every
    scan.  Restart the application after replacing the file.
    """
    try:
        import geoip2.database
        return geoip2.database.Reader(path)
    except Exception as exc:  # noqa: BLE001
        log.warning("GeoLite2 file unavailable, countries stay blank: %s", type(exc).__name__)
        return None


def _get_ip_country(ip_address: str) -> str:
    """
    Country code of an IP address from the local GeoLite2-Country file.

    No network request is made.  Returns "" when there is no file or the
    address is not in it (private addresses, for example).
    """
    if not settings.GEOLITE2_DB_PATH:
        return _UNKNOWN_STR
    reader = _open_country_reader(settings.GEOLITE2_DB_PATH)
    if reader is None:
        return _UNKNOWN_STR
    try:
        return reader.country(ip_address).country.iso_code or _UNKNOWN_STR
    except Exception as exc:  # noqa: BLE001
        log.debug("No country for %s: %s", ip_address, type(exc).__name__)
        return _UNKNOWN_STR


# Core DNS check
# ---------------------------------------------------------------------------

class _Incomplete(Exception):
    """Carries an answer that must not be cached."""

    def __init__(self, result: dict[str, Any]) -> None:
        super().__init__("Not every DNS record could be checked.")
        self.result = result


def no_dns(status: str) -> dict[str, Any]:
    """The answer when nothing is known; ``status`` is "failed" or "not_run"."""
    return {
        "status":             status,
        "has_a_record":       None,
        "has_mx_record":      None,
        "has_ns_record":      None,
        "ns_count":           _UNKNOWN_INT,
        "a_record_ttl":       _UNKNOWN_INT,
        "ip_address":         _UNKNOWN_STR,
        "ip_country_code":    _UNKNOWN_STR,
        "is_fast_flux":       None,
    }


@lru_cache(maxsize=512)
def _cached_dns_check(domain: str) -> dict[str, Any]:
    """
    Ask for the A, MX and NS records of a normalised domain.

    Raises:
        _Incomplete: If a question had no answer.  lru_cache keeps no exceptions.
    """
    end = time.monotonic() + _DNS_SECONDS
    result, answers = no_dns("completed"), {}
    for record_type in ("A", "MX", "NS"):
        try:
            answers[record_type] = _resolve(domain, record_type, end)
        except Exception as exc:  # noqa: BLE001
            log.warning("DNS %s query failed for %s: %s", record_type, domain, describe_exception(exc))
        else:
            result[f"has_{record_type.lower()}_record"] = int(bool(answers[record_type]))

    if answers.get("NS"):
        result["ns_count"] = len(answers["NS"])
    if "A" in answers:
        result["is_fast_flux"] = 0
    if answers.get("A"):
        ttl, first_ip = int(answers["A"].ttl), str(answers["A"][0])
        result["a_record_ttl"], result["is_fast_flux"] = ttl, int(ttl < _FAST_FLUX_TTL_THRESHOLD)
        # A public name pointing inside a private network must not reveal it
        if not is_internal_host(first_ip):
            result["ip_address"], result["ip_country_code"] = first_ip, _get_ip_country(first_ip)

    if len(answers) < 3:
        raise _Incomplete({**result, "status": "partial" if answers else "failed"})
    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def read_dns(domain: str) -> dict[str, Any]:
    """
    DNS details of a domain name.  A slow resolver can take longer than the limit.

    Args:
        domain: Raw domain string.  Schemes, paths, and www. prefixes are
                stripped automatically before queries are made.

    Returns:
        status (str)
            "completed", "partial", "failed" or "not_run".

        has_a_record, has_mx_record, has_ns_record (int | None)
            1 if there is at least one such record, 0 if there is none, None if
            that could not be checked.

        ns_count, a_record_ttl (int)
            Number of name servers and seconds the A record may be kept.  -1 if
            there is none or it could not be checked.

        ip_address, ip_country_code (str)
            First address and its two-letter country code.  "" if unknown or internal.

        is_fast_flux (int | None)
            1 if the A record may be kept for less than 300 seconds.
    """
    normalised = _normalise_domain(domain)
    if not normalised or is_internal_host(normalised):
        return no_dns("not_run")
    try:
        return dict(_cached_dns_check(normalised))
    except _Incomplete as exc:
        return exc.result


def check_dns(domain: str) -> dict[str, Any]:
    """read_dns() that gives up after LOOKUP_SECONDS.  Never raises."""
    [answer] = run_in_time(LOOKUP_SECONDS, lambda: read_dns(domain))
    return no_dns("failed") if isinstance(answer, BaseException) else answer


def clear_dns_cache() -> None:
    """
    Flush the in-process DNS LRU cache.
    Useful in long-running workers or between test runs.
    """
    _cached_dns_check.cache_clear()
    log.info("DNS cache cleared.")
