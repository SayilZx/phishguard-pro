"""
backend/url_extractor/feature_extractor.py
==========================================
Core URL feature extraction pipeline for the XGBoost phishing classifier.

Takes a raw URL string and returns a flat dictionary of 23 numeric features.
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
- Host features describe the host a browser would connect to, so credentials
  such as "http://google.com:80@evil.com" cannot hide it.
- No network I/O happens here.  WHOIS / DNS checks live in their own modules.
- Log messages name only the host: a URL can contain passwords.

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

import ipaddress
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import urlparse, ParseResult

import tldextract

from backend.utils.helpers import extract_hostname, sanitise_url
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Compiled regex patterns
# ---------------------------------------------------------------------------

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
# Registered domain
# ---------------------------------------------------------------------------

def new_suffix_list() -> tldextract.TLDExtract:
    """The Public Suffix List packaged with tldextract: no download, no cache."""
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


# ICANN part only: github.io is a registered domain here, not a suffix
_SUFFIXES = new_suffix_list()


@lru_cache(maxsize=4096)
def _split_host(host: str) -> tuple[str, str, str]:
    """
    Return (subdomain, name, suffix): ``a.b.com.ng`` -> ``("a", "b", "com.ng")``.

    An IP address is only a name.  When the list does not know the ending, its
    last part is the suffix, which is the default rule of the list.
    """
    if _is_ip_address(host):
        return "", host, ""
    found = _SUFFIXES.extract_str(host)
    if found.suffix:
        return found.subdomain, found.domain, found.suffix
    *subdomains, name, suffix = ["", *host.split(".")]
    return ".".join(filter(None, subdomains)), name or suffix, suffix if name else ""


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------
# Individual feature helpers
# All accept the URL, its ParseResult and the real host (lowercase, without
# credentials, port or brackets).
# Return an int or float.  Never raise — callers catch and default to 0.
# ---------------------------------------------------------------------------

def _url_length(url: str, _parsed: ParseResult, _host: str) -> int:
    return len(url)


def _domain_length(_url: str, _parsed: ParseResult, host: str) -> int:
    return len(host)


def _has_ip_address(_url: str, _parsed: ParseResult, host: str) -> int:
    """1 when the host is an IPv4 or IPv6 address instead of a name."""
    return int(_is_ip_address(host))


def _has_https(_url: str, parsed: ParseResult, _host: str) -> int:
    return int(parsed.scheme.lower() == "https")


def _has_http(_url: str, parsed: ParseResult, _host: str) -> int:
    return int(parsed.scheme.lower() == "http")


def _num_dots(url: str, _parsed: ParseResult, _host: str) -> int:
    return url.count(".")


def _num_hyphens(url: str, _parsed: ParseResult, _host: str) -> int:
    return url.count("-")


def _num_underscores(url: str, _parsed: ParseResult, _host: str) -> int:
    return url.count("_")


def _num_slashes(url: str, _parsed: ParseResult, _host: str) -> int:
    # Count slashes in path only (exclude the two after the scheme)
    return url.count("/")


def _num_special_chars(url: str, _parsed: ParseResult, _host: str) -> int:
    return len(_SPECIAL_CHARS_RE.findall(url))


def _num_digits(url: str, _parsed: ParseResult, _host: str) -> int:
    return len(_DIGITS_RE.findall(url))


def _num_subdomains(_url: str, _parsed: ParseResult, host: str) -> int:
    """
    Count subdomain labels before the registered domain.
    e.g. 'login.secure.paypal.com' → 2 subdomains ('login', 'secure')
    'paypal.com', 'bbc.co.uk' and IP addresses → 0 subdomains.
    """
    subdomain = _split_host(host)[0]
    return len(subdomain.split(".")) if subdomain else 0


def _has_suspicious_keywords(url: str, _parsed: ParseResult, _host: str) -> int:
    url_lower = url.lower()
    return int(any(kw in url_lower for kw in _SUSPICIOUS_KEYWORDS))


def _suspicious_keyword_count(url: str, _parsed: ParseResult, _host: str) -> int:
    url_lower = url.lower()
    return sum(1 for kw in _SUSPICIOUS_KEYWORDS if kw in url_lower)


def _has_url_shortener(_url: str, _parsed: ParseResult, host: str) -> int:
    # Strip www. prefix before checking against the shortener list
    return int(host.removeprefix("www.") in _URL_SHORTENERS)


def _url_entropy(url: str, _parsed: ParseResult, _host: str) -> float:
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


def _has_at_symbol(url: str, _parsed: ParseResult, _host: str) -> int:
    """
    '@' in a URL causes browsers to treat everything before it as credentials.
    e.g. http://user@evil.com  — 'user' looks like a username but 'evil.com' is the host.
    This trick is heavily used in phishing to make the URL look like a legit domain.
    """
    return int("@" in url)


def _has_double_slash(url: str, _parsed: ParseResult, _host: str) -> int:
    """
    Double slashes in the path (not the scheme's '://') are used to confuse
    parsers or hide redirection.  e.g. http://legit.com//evil.com/login
    """
    # Remove the scheme prefix before checking so 'http://' isn't a false positive
    path_part = url.split("://", 1)[-1]
    return int("//" in path_part)


def _domain_has_digits(_url: str, _parsed: ParseResult, host: str) -> int:
    # Only the name in front of the public suffix: "9mobile" in 9mobile.com.ng
    return int(bool(_DIGITS_RE.search(_split_host(host)[1])))


def _path_length(_url: str, parsed: ParseResult, _host: str) -> int:
    return len(parsed.path)


def _query_length(_url: str, parsed: ParseResult, _host: str) -> int:
    return len(parsed.query)


def _has_port(_url: str, parsed: ParseResult, _host: str) -> int:
    """
    Non-standard ports (anything other than 80/443) are unusual for
    legitimate websites and are a known phishing indicator.
    """
    if parsed.port is None:
        return 0
    return int(parsed.port not in (80, 443))


def _has_free_hosting(_url: str, _parsed: ParseResult, host: str) -> int:
    """
    Returns 1 if the URL is hosted on a free hosting platform where any user
    can create a subdomain (e.g. wordpress.com, blogspot.com, github.io).
    These platforms are heavily abused for phishing because the subdomain
    is attacker-controlled while the registered domain looks trusted.
    e.g. estacaoxxx.wordpress.com → 1  |  google.com → 0
    """
    _, name, suffix = _split_host(host)
    return int(f"{name}.{suffix}" in _FREE_HOSTING_PLATFORMS)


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
    Extract all 23 numeric features from a raw URL string.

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
                    or has no valid host.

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
        host = extract_hostname(clean_url)
    except ValueError as exc:
        log.error("extract_features: unusable URL — %s", describe_exception(exc))
        raise

    # Parse once — all helpers receive the same ParseResult and host
    parsed: ParseResult = urlparse(clean_url)

    features: dict[str, int | float] = {}

    for name, extractor in _FEATURE_EXTRACTORS:
        try:
            features[name] = extractor(clean_url, parsed, host)
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "Feature '%s' extraction failed for host %s: %s — defaulting to 0",
                name, host, describe_exception(exc),
            )
            features[name] = 0

    log.debug(
        "extract_features: host %s → %d features extracted (entropy=%.3f, subdomains=%d)",
        host,
        len(features),
        features.get("url_entropy", 0.0),
        features.get("num_subdomains", 0),
    )

    return features


# The user typed a scheme ("http:", "https:", in any case)
_TYPED_SCHEME_RE = re.compile(r"https?:", re.IGNORECASE)

# "www." before a host that still has a dot without it, so www.com stays
_WWW_RE = re.compile(r"^(https?://(?:[^/@]*@)?)www\.(?=[^/:]+\.)")


def extract_model_features(url: str) -> dict[str, int | float]:
    """
    The features the URL model is trained on and scored with.

    Three things are changed first, because in the training data they show how
    the URLs were collected, or because anyone can change them:

      * The query (everything after "?") is left out.  Almost no legitimate URL
        in the training data has one (16 of 276,729).
      * A leading "www." is left out.  Most legitimate training URLs have it and
        few phishing ones do, but a phishing site can add it for free.
      * "https://" is assumed when no scheme was typed.  sanitise_url() adds
        "http://", which the model would count as a sign of phishing.

    Training, evaluation and the API must all use this function, or the scores
    mean nothing.

    Raises:
        ValueError: If the URL has no valid host.
    """
    clean = sanitise_url(url).split("?", 1)[0]
    if not _TYPED_SCHEME_RE.match(url.strip()):
        clean = "https://" + clean.split("://", 1)[1]
    return extract_features(_WWW_RE.sub(r"\1", clean))
