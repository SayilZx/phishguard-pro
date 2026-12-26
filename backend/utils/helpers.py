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

    url = url.strip()

    # Step 1 — add scheme if missing so urlparse works correctly
    if not _SCHEME_RE.match(url):
        url = "http://" + url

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
        International names are returned in their ASCII (IDNA) form.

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
            host = host.encode("idna").decode("ascii")
    except ValueError as exc:   # includes UnicodeError from the IDNA codec
        raise ValueError("URL has no valid host.") from exc

    host = host.lower().rstrip(".")
    if not host or _INVALID_HOST_CHARS_RE.search(host):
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