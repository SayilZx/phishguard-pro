"""
backend/url_extractor/feature_extractor.py
==========================================
Core URL feature extraction pipeline for the XGBoost phishing classifier.

Takes a raw URL string and returns a flat dictionary of 22 numeric features.
Every feature is an integer or float so it can be fed directly into XGBoost
without further encoding.

The single public entry point is:

    from backend.url_extractor.feature_extractor import extract_features

    features: dict = extract_features("http://paypa1-secure.login.com/verify")

Design principles
-----------------
- Each feature has its own private helper (_feature_name) so failures are
  isolated.  If one helper raises, extract_features() catches it, logs a
  warning, and records 0 for that feature — the rest still run.
- All regex patterns are compiled once at module level for speed.
- No network I/O happens here.  WHOIS / DNS checks live in their own modules.

Feature index (order matters — matches the column order used during training)
---------------------------------------------------------------------------
 0  url_length
 1  domain_length
 2  has_ip_address
 3  has_https
 4  has_http
 5  num_dots
 6  num_hyphens
 7  num_underscores
 8  num_slashes
 9  num_special_chars
10  num_digits
11  num_subdomains
12  has_suspicious_keywords
13  suspicious_keyword_count
14  has_url_shortener
15  url_entropy
16  has_at_symbol
17  has_double_slash
18  domain_has_digits
19  path_length
20  query_length
21  has_port
22  has_free_hosting
"""

import math
import re
from collections import Counter
from urllib.parse import urlparse, ParseResult

from backend.utils.logger import get_logger
from backend.utils.helpers import sanitise_url

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Compiled regex patterns
# ---------------------------------------------------------------------------

# IPv4 address as the host (e.g. http://192.168.1.1/path)
_IPV4_RE = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$"
)

# Characters counted as "special" in the URL
_SPECIAL_CHARS_RE = re.compile(r"[@%=?&]")

# Digits anywhere in a string
_DIGITS_RE = re.compile(r"\d")

# Free hosting platforms where users control the subdomain — phishing hotspot
_FREE_HOSTING_PLATFORMS: frozenset[str] = frozenset({
    "wordpress.com", "blogspot.com", "blogger.com", "weebly.com",
    "wixsite.com", "wix.com", "squarespace.com", "webflow.io",
    "github.io", "gitlab.io", "netlify.app", "vercel.app",
    "pages.dev", "firebaseapp.com", "web.app", "glitch.me",
    "replit.dev", "000webhostapp.com", "byethost.com", "freehosting.com",
    "freehostia.com", "000webhost.com", "infinityfree.net", "epizy.com",
    "atspace.com", "biz.nf", "co.nf", "esy.es", "hol.es",
})

# Known URL shortening service domains
_URL_SHORTENERS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "short.link", "buff.ly", "rebrand.ly", "is.gd", "clck.ru",
    "shorte.st", "adf.ly", "bc.vc", "cutt.ly", "shorturl.at",
})

# Keywords strongly associated with phishing pages
_SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login", "verify", "secure", "bank", "update", "confirm",
    "account", "password", "signin", "webscr", "ebayisapi",
    "click", "free", "lucky", "service", "access",
)

# Double-slash after the protocol (// appearing beyond the scheme's "://")
# e.g. http://example.com//redirect?url=evil.com
_DOUBLE_SLASH_RE = re.compile(r"(?<!:)//")


# ---------------------------------------------------------------------------
# Individual feature helpers
# All accept a url string AND/OR a ParseResult for the parts already parsed.
# Return an int or float.  Never raise — callers catch and default to 0.
# ---------------------------------------------------------------------------

def _url_length(url: str, _parsed: ParseResult) -> int:
    return len(url)


def _domain_length(_url: str, parsed: ParseResult) -> int:
    return len(parsed.netloc.split(":")[0])  # strip port if present


def _has_ip_address(_url: str, parsed: ParseResult) -> int:
    host = parsed.netloc.split(":")[0]
    return int(bool(_IPV4_RE.match(host)))


def _has_https(_url: str, parsed: ParseResult) -> int:
    return int(parsed.scheme.lower() == "https")


def _has_http(_url: str, parsed: ParseResult) -> int:
    return int(parsed.scheme.lower() == "http")


def _num_dots(url: str, _parsed: ParseResult) -> int:
    return url.count(".")


def _num_hyphens(url: str, _parsed: ParseResult) -> int:
    return url.count("-")


def _num_underscores(url: str, _parsed: ParseResult) -> int:
    return url.count("_")


def _num_slashes(url: str, _parsed: ParseResult) -> int:
    # Count slashes in path only (exclude the two after the scheme)
    return url.count("/")


def _num_special_chars(url: str, _parsed: ParseResult) -> int:
    return len(_SPECIAL_CHARS_RE.findall(url))


def _num_digits(url: str, _parsed: ParseResult) -> int:
    return len(_DIGITS_RE.findall(url))


def _num_subdomains(_url: str, parsed: ParseResult) -> int:
    """
    Count subdomain labels beyond the registrable domain (domain + TLD).
    e.g. 'login.secure.paypal.com' → 2 subdomains ('login', 'secure')
    A bare 'paypal.com' → 0 subdomains.
    """
    host = parsed.netloc.split(":")[0]  # strip port
    parts = host.split(".")
    # Everything except the last two labels (domain + TLD) is a subdomain
    subdomain_count = max(0, len(parts) - 2)
    return subdomain_count


def _has_suspicious_keywords(url: str, _parsed: ParseResult) -> int:
    url_lower = url.lower()
    return int(any(kw in url_lower for kw in _SUSPICIOUS_KEYWORDS))


def _suspicious_keyword_count(url: str, _parsed: ParseResult) -> int:
    url_lower = url.lower()
    return sum(1 for kw in _SUSPICIOUS_KEYWORDS if kw in url_lower)


def _has_url_shortener(_url: str, parsed: ParseResult) -> int:
    # Strip www. prefix before checking against the shortener list
    host = parsed.netloc.split(":")[0].lower().removeprefix("www.")
    return int(host in _URL_SHORTENERS)


def _url_entropy(url: str, _parsed: ParseResult) -> float:
    """
    Shannon entropy of the URL string.
    Higher entropy → more random-looking characters → more suspicious.
    Legitimate URLs like 'https://www.google.com' score ~3.5 bits.
    Obfuscated phishing URLs often score above 4.5 bits.
    """
    if not url:
        return 0.0
    counts = Counter(url)
    length = len(url)
    return -sum(
        (freq / length) * math.log2(freq / length)
        for freq in counts.values()
        if freq > 0
    )


def _has_at_symbol(url: str, _parsed: ParseResult) -> int:
    """
    '@' in a URL causes browsers to treat everything before it as credentials.
    e.g. http://user@evil.com  — 'user' looks like a username but 'evil.com' is the host.
    This trick is heavily used in phishing to make the URL look like a legit domain.
    """
    return int("@" in url)


def _has_double_slash(url: str, _parsed: ParseResult) -> int:
    """
    Double slashes in the path (not the scheme's '://') are used to confuse
    parsers or hide redirection.  e.g. http://legit.com//evil.com/login
    """
    # Remove the scheme prefix before checking so 'http://' isn't a false positive
    path_part = url.split("://", 1)[-1]
    return int("//" in path_part)


def _domain_has_digits(_url: str, parsed: ParseResult) -> int:
    host = parsed.netloc.split(":")[0].lower()
    # Remove TLD and check remaining domain label for digits
    domain_label = host.split(".")[-2] if "." in host else host
    return int(bool(_DIGITS_RE.search(domain_label)))


def _path_length(_url: str, parsed: ParseResult) -> int:
    return len(parsed.path)


def _query_length(_url: str, parsed: ParseResult) -> int:
    return len(parsed.query)


def _has_port(_url: str, parsed: ParseResult) -> int:
    """
    Non-standard ports (anything other than 80/443) are unusual for
    legitimate websites and are a known phishing indicator.
    """
    if parsed.port is None:
        return 0
    return int(parsed.port not in (80, 443))


def _has_free_hosting(_url: str, parsed: ParseResult) -> int:
    """
    Returns 1 if the URL is hosted on a free hosting platform where any user
    can create a subdomain (e.g. wordpress.com, blogspot.com, github.io).
    These platforms are heavily abused for phishing because the subdomain
    is attacker-controlled while the registered domain looks trusted.
    e.g. estacaoxxx.wordpress.com → 1  |  google.com → 0
    """
    host = parsed.netloc.split(":")[0].lower()
    parts = host.split(".")
    # Check if the last two labels (registered domain + TLD) are a free host
    if len(parts) >= 2:
        registered = ".".join(parts[-2:])
        if registered in _FREE_HOSTING_PLATFORMS:
            return 1
    # Also check three-label TLDs like github.io → already caught above
    return 0


# ---------------------------------------------------------------------------
# Feature registry
# Maps feature name → helper function.
# The order here determines the column order in the XGBoost feature matrix.
# DO NOT reorder without retraining the model.
# ---------------------------------------------------------------------------
_FEATURE_EXTRACTORS: list[tuple[str, callable]] = [
    ("url_length",               _url_length),
    ("domain_length",            _domain_length),
    ("has_ip_address",           _has_ip_address),
    ("has_https",                _has_https),
    ("has_http",                 _has_http),
    ("num_dots",                 _num_dots),
    ("num_hyphens",              _num_hyphens),
    ("num_underscores",          _num_underscores),
    ("num_slashes",              _num_slashes),
    ("num_special_chars",        _num_special_chars),
    ("num_digits",               _num_digits),
    ("num_subdomains",           _num_subdomains),
    ("has_suspicious_keywords",  _has_suspicious_keywords),
    ("suspicious_keyword_count", _suspicious_keyword_count),
    ("has_url_shortener",        _has_url_shortener),
    ("url_entropy",              _url_entropy),
    ("has_at_symbol",            _has_at_symbol),
    ("has_double_slash",         _has_double_slash),
    ("domain_has_digits",        _domain_has_digits),
    ("path_length",              _path_length),
    ("query_length",             _query_length),
    ("has_port",                 _has_port),
    ("has_free_hosting",         _has_free_hosting),
]

# Public list of feature names in column order — used by the training script
# to set XGBoost feature_names and by the API to label the response breakdown.
FEATURE_NAMES: list[str] = [name for name, _ in _FEATURE_EXTRACTORS]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_features(url: str) -> dict[str, int | float]:
    """
    Extract all 22 numeric features from a raw URL string.

    The URL is sanitised before feature extraction.  Each individual feature
    helper is called inside its own try/except block so that a failure in one
    extractor does not abort the others — 0 is recorded for any failed feature.

    Args:
        url: Raw URL string.  May or may not include a scheme.

    Returns:
        Ordered dictionary mapping feature name → numeric value (int or float).
        The key order matches FEATURE_NAMES and the XGBoost training column order.

    Raises:
        ValueError: If the URL cannot be sanitised or parsed at all
                    (completely unparseable input — not a valid URL in any form).

    Example:
        >>> feats = extract_features("http://paypa1-secure.login.com/verify")
        >>> feats["has_suspicious_keywords"]
        1
        >>> feats["num_subdomains"]
        2
    """
    # Sanitise first — raises ValueError if the URL is fundamentally broken
    try:
        clean_url = sanitise_url(url)
    except ValueError as exc:
        log.error("extract_features: could not sanitise URL %r — %s", url, exc)
        raise

    # Parse once — all helpers receive the same ParseResult
    parsed: ParseResult = urlparse(clean_url)

    features: dict[str, int | float] = {}

    for name, extractor in _FEATURE_EXTRACTORS:
        try:
            features[name] = extractor(clean_url, parsed)
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "Feature '%s' extraction failed for %r: %s — defaulting to 0",
                name, clean_url, exc,
            )
            features[name] = 0

    log.debug(
        "extract_features: %r → %d features extracted (entropy=%.3f, subdomains=%d)",
        clean_url,
        len(features),
        features.get("url_entropy", 0.0),
        features.get("num_subdomains", 0),
    )

    return features
