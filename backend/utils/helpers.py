"""
backend/utils/helpers.py
========================
Shared utility functions used across the PhishGuard Pro backend.

All helpers are pure functions (no side effects, no I/O) except for the
@timer decorator which writes to the logger.  Import only what you need:

    from backend.utils.helpers import sanitise_url, timer, is_url

Functions
---------
  sanitise_url(url)          Clean and normalise a raw URL string.
  is_valid_url(url)          Quick regex check — is this string a URL?
  extract_hostname(url)      The host a browser would really connect to.
  normalise_lookup_host(v)   Host for WHOIS/DNS (no www.), "" if unusable.
  is_internal_host(host)     Private names/addresses that must not be looked up.
  loggable_host(url)         Hostname only, safe for log messages.
  sanitise_text(text, max_chars)
                             Strip HTML, normalise unicode, truncate.
  is_url(text)               Heuristic: is this a URL or free-form text?
  timer(func)                Decorator — log how long a function takes.
  truncate(s, n, suffix)     Safe string truncation used in log messages.
"""

import ipaddress
import re
import time
import unicodedata
import functools
import html
from typing import Callable, Optional, TypeVar, Any
from urllib.parse import urlparse, urlunparse, quote, unquote

import idna

from backend.utils.logger import get_logger

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Type variable for the @timer decorator so static analysers preserve
# the wrapped function's signature.
# ---------------------------------------------------------------------------
F = TypeVar("F", bound=Callable[..., Any])

# ---------------------------------------------------------------------------
# Pre-compiled regex patterns (compiled once at import time for speed)
# ---------------------------------------------------------------------------

# Matches http / https / ftp schemes at the start of a string
_SCHEME_RE = re.compile(r"^(https?|ftp)://", re.IGNORECASE)

# Browsers accept http/https/ftp followed by any number of slashes
_LENIENT_SCHEME_RE = re.compile(r"^(https?|ftp):[/\\]*", re.IGNORECASE)

# Tab and newline are removed from URLs before parsing
_URL_IGNORED_CHARS_RE = re.compile(r"[\t\r\n]")

# Characters that can never appear in a hostname
_INVALID_HOST_CHARS_RE = re.compile(r"[\x00-\x20\x7f\"#%/<>?@\[\\\]^`{|}]")

# Number formats browsers accept in an IPv4 address
_IPV4_NUMBER_RE = re.compile(r"0x[0-9a-f]*|[0-9]+")

# Names and addresses that only mean something inside a private network
_INTERNAL_SUFFIXES: tuple[str, ...] = (
    ".localhost", ".local", ".internal", ".intranet", ".lan",
    ".home", ".corp", ".private", ".home.arpa",
)
_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "fec0::/10",
))

# Loose URL detector: looks for a scheme OR a bare domain-like pattern
_URL_PATTERN_RE = re.compile(
    r"^(https?://|ftp://)"                     # explicit scheme
    r"|"
    r"^(www\.[\w\-]{2,}\.[a-zA-Z]{2,})"        # www.something.tld
    r"|"
    r"^[\w\-]{2,}\.(com|org|net|io|gov|edu|co|uk|de|fr|au|phish)",
    re.IGNORECASE,
)

# HTML tag stripper: matches any <tag> or </tag> or self-closing <tag />
_HTML_TAG_RE = re.compile(r"<[^>]+>")

# Collapse runs of whitespace (spaces, newlines, tabs) into a single space
_WHITESPACE_RE = re.compile(r"\s+")

# Characters that are unsafe / ambiguous in URLs and should be quoted
_UNSAFE_URL_CHARS_RE = re.compile(r"[^\w\-._~:/?#\[\]@!$&'()*+,;=%]")


# ===========================================================================
# URL helpers
# ===========================================================================

def sanitise_url(url: str) -> str:
    """
    Clean and normalise a raw URL string before feature extraction.

    Steps:
      1. Strip leading/trailing whitespace.
      2. Prepend 'http://' if no scheme is present (bare domains / paths).
      3. Lowercase the scheme and host components only.
      4. Remove trailing slashes from the path (unless path is just '/').
      5. Percent-encode any unsafe characters in the path/query.
      6. Rebuild the URL from components to guarantee canonical form.

    Args:
        url: Raw URL string as submitted by the user or fetched from DB.

    Returns:
        Normalised URL string.

    Raises:
        ValueError: If the string is empty or cannot be parsed as a URL
                    even after prepending a scheme.

    Example:
        >>> sanitise_url("  HTTPS://Example.COM/path//  ")
        'https://example.com/path'
    """
    if not url or not url.strip():
        raise ValueError("URL must not be empty.")

    url = _URL_IGNORED_CHARS_RE.sub("", url).strip()

    # Step 1 — add the scheme if missing.  Like browsers, accept any number of
    # slashes after it: "http:evil.com" and "http:///evil.com" are evil.com.
    scheme_match = _LENIENT_SCHEME_RE.match(url)
    if scheme_match:
        url = f"{scheme_match.group(1)}://{url[scheme_match.end():]}"
    else:
        url = "http://" + url.lstrip("/\\")

    # Step 2 — parse into components
    try:
        parsed = urlparse(url)
    except Exception as exc:
        raise ValueError(f"Could not parse URL: {url!r}") from exc

    if not parsed.netloc:
        raise ValueError(f"URL has no host component: {url!r}")

    # Step 3 — normalise scheme and host to lowercase
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()

    # Step 4 — strip trailing slashes from path (keep bare '/')
    path = parsed.path.rstrip("/") or ""

    # Step 5 — percent-encode unsafe characters in path and query
    path = quote(path, safe="/:@!$&'()*+,;=")
    query = parsed.query   # leave query as-is; encoding would break key=value

    # Step 6 — reconstruct
    cleaned = urlunparse((scheme, netloc, path, parsed.params, query, ""))
    return cleaned


def _to_ascii_host(host: str) -> str:
    """ASCII (punycode) form of an international hostname, as browsers do it."""
    try:
        return idna.encode(host, uts46=True, transitional=False).decode("ascii")
    except idna.IDNAError:
        # Browsers also accept names such as emoji domains that strict
        # IDNA 2008 rejects.  Characters no browser accepts still raise here.
        mapped = idna.uts46_remap(host, std3_rules=False, transitional=False)
        labels = [
            label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")
            for label in mapped.split(".")
        ]
        if any(len(label) > 63 for label in labels):
            raise
        return ".".join(labels)


def _normalise_ipv4(host: str) -> str:
    """
    Turn the IPv4 spellings browsers accept into dotted form.

    ``3221226219``, ``0xC0.0.2.235`` and ``192.0.747`` are all addresses.  A
    host whose last label is not a number is returned unchanged.

    Raises:
        ValueError: If the host ends in a number but is not a valid address.
    """
    parts = host.split(".")
    if not _IPV4_NUMBER_RE.fullmatch(parts[-1]):
        return host
    if len(parts) > 4 or not all(_IPV4_NUMBER_RE.fullmatch(part) for part in parts):
        raise ValueError("Invalid IPv4 address.")

    numbers = []
    for part in parts:
        if part.startswith("0x"):
            numbers.append(int(part[2:] or "0", 16))
        elif len(part) > 1 and part.startswith("0"):
            numbers.append(int(part, 8))
        else:
            numbers.append(int(part))

    # The last number fills all the bytes the others leave over
    *leading, last = numbers
    if any(number > 255 for number in leading) or last >= 256 ** (4 - len(leading)):
        raise ValueError("Invalid IPv4 address.")
    value = last
    for position, number in enumerate(leading):
        value += number * 256 ** (3 - position)
    return str(ipaddress.IPv4Address(value))


def extract_hostname(url: str) -> str:
    """
    Return the host a browser would actually connect to for this URL.

    Credentials and port are not part of the host, so
    ``http://google.com:80@evil.com`` gives ``evil.com``.  Browsers also treat
    a backslash as a slash, so ``http://evil.com\\@google.com`` is ``evil.com``.

    Args:
        url: Raw URL, with or without a scheme, or a bare host.

    Returns:
        Lowercase hostname without port, brackets or trailing dot.
        International names are returned in ASCII (IDNA 2008) form and every
        spelling of an IPv4 address in dotted form.

    Raises:
        ValueError: If there is no usable host.
    """
    # Browsers drop these characters wherever they appear in a URL
    candidate = _URL_IGNORED_CHARS_RE.sub("", url or "").strip()

    # An unbracketed IPv6 address would otherwise look like host:port
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass

    # "http:evil.com" and "http:///evil.com" both reach evil.com
    scheme = _LENIENT_SCHEME_RE.match(candidate)
    rest = candidate[scheme.end():] if scheme else candidate.lstrip("/\\")
    authority = re.split(r"[/\\?#]", rest, maxsplit=1)[0]

    try:
        host = urlparse("//" + authority).hostname or ""
        host = unquote(host).rstrip(".")
        if not host.isascii():
            host = _to_ascii_host(host)
        host = host.lower().rstrip(".")
        if ":" in host:
            host = str(ipaddress.IPv6Address(host))
        else:
            host = _normalise_ipv4(host)
    except ValueError as exc:   # includes idna.IDNAError
        raise ValueError("URL has no valid host.") from exc

    # Invisible characters can vanish in conversion and leave an empty label
    if "" in host.split(".") or _INVALID_HOST_CHARS_RE.search(host):
        raise ValueError("URL has no valid host.")
    return host


def normalise_lookup_host(value: str) -> str:
    """
    Host to use for WHOIS and DNS queries: the real hostname without ``www.``.

    Returns:
        Normalised host, or "" when the value contains no usable host.
    """
    try:
        host = extract_hostname(value)
    except ValueError:
        return ""
    without_www = host.removeprefix("www.")
    return without_www if "." in without_www else host


def is_internal_host(host: str) -> bool:
    """
    True for names and addresses that belong to a private network.

    These must not be sent to WHOIS or DNS servers: the answer is meaningless
    and the query would expose or probe the network the server runs in.

    Args:
        host: Hostname as returned by extract_hostname().
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or host.endswith(_INTERNAL_SUFFIXES)
    address = getattr(address, "ipv4_mapped", None) or address
    return any(address in network for network in _INTERNAL_NETWORKS)


def loggable_host(url: Optional[str]) -> str:
    """Hostname only, for logs: URLs can carry credentials and personal data."""
    if not url:
        return "-"
    try:
        return extract_hostname(url)
    except ValueError:
        return "<invalid>"


def is_valid_url(url: str) -> bool:
    """
    Lightweight URL validation using regex and urllib.parse.
    Intended as a fast pre-check before triggering expensive WHOIS/DNS calls.

    Returns True when:
      - The string has a recognised scheme (http/https/ftp).
      - urlparse finds a non-empty netloc (host).
      - The netloc contains at least one dot (filters out bare hostnames).

    Args:
        url: The URL string to validate (need not be sanitised first).

    Returns:
        True if the string looks like a valid URL, False otherwise.

    Example:
        >>> is_valid_url("https://example.com")
        True
        >>> is_valid_url("not a url at all")
        False
    """
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url if _SCHEME_RE.match(url) else "http://" + url)
        has_scheme = parsed.scheme in ("http", "https", "ftp")
        has_netloc = bool(parsed.netloc) and "." in parsed.netloc
        return has_scheme and has_netloc
    except Exception:
        return False


# ===========================================================================
# Text helpers
# ===========================================================================

def sanitise_text(text: str, max_chars: int = 512) -> str:
    """
    Prepare raw email body or web-page content for NLP inference.

    Pipeline:
      1. Decode HTML entities (&amp; → &, &nbsp; → space, etc.).
      2. Strip all HTML tags (<b>, </p>, <!-- comments -->, etc.).
      3. Normalise unicode to NFC form (compose canonical equivalents).
      4. Collapse multiple whitespace characters into a single space.
      5. Strip leading/trailing whitespace.
      6. Truncate to max_chars (default 512 — DistilBERT token budget).

    Args:
        text:      Raw input string, possibly containing HTML markup.
        max_chars: Maximum character length of the returned string.
                   Set to 0 or None to skip truncation.

    Returns:
        Clean plain-text string ready for tokenisation.

    Example:
        >>> sanitise_text("<b>Click &amp; verify</b>\\n\\nyour account now!")
        'Click & verify your account now!'
    """
    if not text:
        return ""

    # 1 — HTML entity decoding
    text = html.unescape(text)

    # 2 — strip HTML tags
    text = _HTML_TAG_RE.sub(" ", text)

    # 3 — unicode normalisation (NFC)
    text = unicodedata.normalize("NFC", text)

    # 4 — collapse whitespace
    text = _WHITESPACE_RE.sub(" ", text)

    # 5 — strip ends
    text = text.strip()

    # 6 — truncate
    if max_chars and len(text) > max_chars:
        text = text[:max_chars]

    return text


def is_url(text: str) -> bool:
    """
    Heuristic classifier: does this string look like a URL or like plain text?

    Used by the API layer to decide whether to route a POST /scan/text payload
    through the URL pipeline or the NLP pipeline when the caller does not
    explicitly distinguish between them.

    Logic:
      - Strings that start with http/https/ftp and have a netloc → URL.
      - Strings starting with 'www.' → URL.
      - Strings shorter than 7 chars → not a URL (too short for any domain).
      - Otherwise → plain text / email body.

    Args:
        text: Raw input string from the user.

    Returns:
        True if the string is most likely a URL, False if it is plain text.

    Example:
        >>> is_url("https://secure-login.paypa1.com/verify")
        True
        >>> is_url("Dear customer, your account has been suspended.")
        False
    """
    if not text or len(text) < 7:
        return False
    stripped = text.strip()
    return bool(_URL_PATTERN_RE.match(stripped))


# ===========================================================================
# String utilities
# ===========================================================================

def truncate(s: str, n: int = 80, suffix: str = "…") -> str:
    """
    Safely truncate a string to at most n characters for use in log messages.

    Args:
        s:      Input string.
        n:      Maximum length (default 80).
        suffix: Appended when truncation occurs (default '…').

    Returns:
        Original string if len ≤ n, otherwise s[:n] + suffix.

    Example:
        >>> truncate("hello world", n=5)
        'hello…'
    """
    if not s:
        return ""
    return s if len(s) <= n else s[:n] + suffix


# ===========================================================================
# Decorators
# ===========================================================================

def timer(func: F) -> F:
    """
    Decorator that measures and logs the wall-clock execution time of any function.

    Logs at INFO level on success:
        [timer] my_function completed in 0.342s

    Logs at ERROR level if the function raises, then re-raises the exception:
        [timer] my_function raised ValueError after 0.012s

    Usage:
        from backend.utils.helpers import timer

        @timer
        def expensive_operation(url: str) -> dict:
            ...

    Works with both regular functions and async functions are NOT supported
    (use an async-aware timer if needed in future).

    Args:
        func: The function to wrap.

    Returns:
        The wrapped function with identical signature.
    """
    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        start = time.perf_counter()
        try:
            result = func(*args, **kwargs)
            elapsed = time.perf_counter() - start
            log.info("[timer] %s completed in %.3fs", func.__qualname__, elapsed)
            return result
        except Exception as exc:
            elapsed = time.perf_counter() - start
            log.error(
                "[timer] %s raised %s after %.3fs",
                func.__qualname__,
                type(exc).__name__,
                elapsed,
            )
            raise

    return wrapper  # type: ignore[return-value]