"""
backend/url_extractor/dns_checker.py
=====================================
DNS record analysis for the PhishGuard URL analysis pipeline.

Uses the dnspython library (dns.resolver) to perform authoritative DNS
lookups and derive features that complement the lexical URL features.

Public API
----------
    from backend.url_extractor.dns_checker import check_dns

    info = check_dns("paypa1-secure.com")
    # {
    #   "has_a_record":    1,
    #   "has_mx_record":   0,
    #   "has_ns_record":   1,
    #   "ns_count":        2,
    #   "a_record_ttl":    300,
    #   "ip_address":      "185.220.101.47",
    #   "ip_country_code": "NL",
    # }

Why these features?
-------------------
  has_mx_record   Legitimate businesses nearly always configure email.
                  Phishing domains often skip MX records entirely.

  a_record_ttl    Fast-flux phishing infrastructure rotates A records every
                  60–300 seconds.  TTL < 300 is a strong indicator.

  ip_country_code Shown for information only; no model uses it.  Read from a
                  local GeoLite2 file, blank unless GEOLITE2_DB_PATH is set.

  has_ns_record / ns_count
                  Newly registered phishing domains sometimes use only a
                  single nameserver or a low-reputation DNS provider.

Error handling
--------------
Every DNS failure (NXDOMAIN, NoAnswer, Timeout, NoNameservers) is caught
per record type.  Missing records return 0 for binary flags and -1 for
numeric/string fields so downstream code always receives a complete dict.

Caching
-------
Results are cached per normalised domain using functools.lru_cache
(same lifetime as the process, suitable for request-scoped lookups).
"""

import socket
from functools import lru_cache
from typing import Any

import dns.resolver
import dns.exception

from backend.utils.helpers import is_internal_host, normalise_lookup_host
from backend.utils.logger import get_logger
from config.settings import settings

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
_DNS_TIMEOUT: float = 5.0       # seconds per record-type query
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


def _resolve(domain: str, record_type: str) -> dns.resolver.Answer | None:
    """
    Attempt a DNS query and return the Answer object, or None on any failure.
    All dnspython exceptions are caught here so callers never have to handle them.
    """
    resolver = dns.resolver.Resolver()
    resolver.lifetime = _DNS_TIMEOUT
    try:
        return resolver.resolve(domain, record_type)
    except dns.resolver.NXDOMAIN:
        log.debug("DNS %s query: NXDOMAIN for %s", record_type, domain)
    except dns.resolver.NoAnswer:
        log.debug("DNS %s query: NoAnswer for %s", record_type, domain)
    except dns.resolver.NoNameservers:
        log.warning("DNS %s query: NoNameservers for %s", record_type, domain)
    except dns.exception.Timeout:
        log.warning("DNS %s query timed out for %s", record_type, domain)
    except Exception as exc:  # noqa: BLE001
        log.warning("DNS %s query unexpected error for %s: %s", record_type, domain, exc)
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


# ---------------------------------------------------------------------------
# Core DNS check — LRU-cached on normalised domain
# ---------------------------------------------------------------------------

@lru_cache(maxsize=512)
def _cached_dns_check(domain: str) -> dict[str, Any]:
    """
    Perform all DNS lookups for a normalised domain and return raw results.
    Cached for the process lifetime to avoid redundant network calls.
    """
    result: dict[str, Any] = {
        "has_a_record":       0,
        "has_mx_record":      0,
        "has_ns_record":      0,
        "ns_count":           _UNKNOWN_INT,
        "a_record_ttl":       _UNKNOWN_INT,
        "ip_address":         _UNKNOWN_STR,
        "ip_country_code":    _UNKNOWN_STR,
        "is_fast_flux":       0,
    }

    if not domain or is_internal_host(domain):
        return result

    # ── A record (domain → IPv4) ─────────────────────────────────────────────
    a_answer = _resolve(domain, "A")
    if a_answer is not None and len(a_answer) > 0:
        result["has_a_record"] = 1
        # Use the TTL of the first A record
        result["a_record_ttl"] = int(a_answer.ttl)
        result["is_fast_flux"] = int(a_answer.ttl < _FAST_FLUX_TTL_THRESHOLD)
        # Pick the first IP address returned
        try:
            first_ip = str(a_answer[0])
            # A public name pointing inside a private network must not reveal it
            if not is_internal_host(first_ip):
                result["ip_address"] = first_ip
                result["ip_country_code"] = _get_ip_country(first_ip)
        except Exception as exc:
            log.debug("Could not extract IP from A record for %s: %s", domain, exc)

    # ── MX record (mail exchanger) ────────────────────────────────────────────
    mx_answer = _resolve(domain, "MX")
    if mx_answer is not None and len(mx_answer) > 0:
        result["has_mx_record"] = 1

    # ── NS record (nameservers) ───────────────────────────────────────────────
    ns_answer = _resolve(domain, "NS")
    if ns_answer is not None and len(ns_answer) > 0:
        result["has_ns_record"] = 1
        result["ns_count"] = len(ns_answer)

    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_dns(domain: str) -> dict[str, int | str]:
    """
    Return DNS-derived features for a domain name.

    Args:
        domain: Raw domain string.  Schemes, paths, and www. prefixes are
                stripped automatically before queries are made.

    Returns:
        Dictionary with the following keys:

        has_a_record (int)
            1 if the domain has at least one A record, 0 otherwise.
            Domains with no A record cannot serve web pages.

        has_mx_record (int)
            1 if at least one MX record exists, 0 otherwise.
            Legitimate businesses nearly always configure MX records.

        has_ns_record (int)
            1 if nameserver records exist, 0 otherwise.

        ns_count (int)
            Number of NS records returned. -1 if none found.

        a_record_ttl (int)
            TTL (seconds) of the first A record.  -1 if no A record.
            Values below 300 suggest fast-flux hosting.

        ip_address (str)
            First IP address returned by A record lookup. "" if unavailable
            or internal.

        ip_country_code (str)
            Two-letter ISO country code of the resolved IP. "" if unknown or
            no GeoLite2 file is configured.

        is_fast_flux (int)
            1 if the A record TTL is below the fast-flux threshold (300s).
            0 otherwise.

    Example:
        >>> info = check_dns("google.com")
        >>> info["has_mx_record"]
        1
        >>> info["is_fast_flux"]
        0
    """
    normalised = _normalise_domain(domain)
    log.debug("DNS check for: %s", normalised)

    result = _cached_dns_check(normalised)

    log.debug(
        "DNS result for %s: A=%d MX=%d NS=%d TTL=%d country=%s fast_flux=%d",
        normalised,
        result["has_a_record"],
        result["has_mx_record"],
        result["has_ns_record"],
        result["a_record_ttl"],
        result["ip_country_code"],
        result["is_fast_flux"],
    )

    return result


def clear_dns_cache() -> None:
    """
    Flush the in-process DNS LRU cache.
    Useful in long-running workers or between test runs.
    """
    _cached_dns_check.cache_clear()
    log.info("DNS cache cleared.")
