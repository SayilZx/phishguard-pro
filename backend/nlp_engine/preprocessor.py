"""
backend/nlp_engine/preprocessor.py
====================================
Text cleaning pipeline shared by the DistilBERT classifier and the
Sentence Transformer encoder.

All functions are stateless and importable individually:

    from backend.nlp_engine.preprocessor import (
        clean_text,
        truncate_to_token_limit,
        is_english,
        extract_urls_from_text,
    )

Pipeline overview
-----------------
  clean_text(raw)
      │
      ├─ 1. html.unescape()          decode &amp; &nbsp; &#x27; etc.
      ├─ 2. strip_html_tags()        remove all <tag> markup
      ├─ 3. unicodedata.normalize()  NFC composition
      ├─ 4. _remove_control_chars()  strip non-printable / zero-width chars
      ├─ 5. collapse whitespace      \t \n multiple spaces → single space
      └─ 6. strip()

  truncate_to_token_limit(text, tokenizer, max_tokens=512)
      Tokenise → truncate → decode back to string.
      Guarantees DistilBERT's hard 512-token limit is never exceeded.

  is_english(text)
      Fast heuristic English detector (no heavy library dependency).
      Returns True/False + confidence float.

  extract_urls_from_text(text)
      Regex scan of raw or cleaned text.
      Returns a list of URL strings found embedded in the message.
      Each URL is then passed to the URL extractor pipeline separately.
"""

import html
import re
import unicodedata
from typing import Optional

from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Compiled regex patterns
# ---------------------------------------------------------------------------

# Match any HTML or XML tag including comments, CDATA, script/style blocks
_HTML_TAG_RE = re.compile(
    r"<(script|style)[^>]*>.*?</(script|style)>"   # script/style with content
    r"|<!--.*?-->"                                   # HTML comments
    r"|<[^>]+>",                                     # all other tags
    re.DOTALL | re.IGNORECASE,
)

# Match control characters and zero-width / invisible unicode code points
# (used in homoglyph and invisible-text phishing attacks)
_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f"            # ASCII control chars
    r"​-‏"                                 # zero-width spaces
    r"‪-‮"                                 # bidirectional overrides
    r"﻿"                                        # BOM / zero-width no-break
    r"]"
)

# Collapse any run of whitespace (space, tab, newline, carriage return) to one space
_WHITESPACE_RE = re.compile(r"\s+")

# URL pattern used for embedded URL extraction from message text.
# Intentionally broad — false positives are filtered by is_valid_url() downstream.
_EMBEDDED_URL_RE = re.compile(
    r"(?:https?://|ftp://|www\.)"         # must start with scheme or www
    r"(?:[^\s<>\"'(){}\[\]|\\^`])+",      # followed by non-whitespace/bracket chars
    re.IGNORECASE,
)

# Common high-frequency English function words used for language detection
_ENGLISH_FUNCTION_WORDS: frozenset[str] = frozenset({
    "the", "and", "is", "in", "it", "of", "to", "a", "an", "that", "this",
    "was", "for", "on", "are", "with", "as", "at", "be", "by", "from",
    "or", "but", "not", "have", "had", "has", "he", "she", "they", "we",
    "you", "your", "our", "my", "his", "her", "its", "their", "will",
    "can", "do", "did", "does", "been", "been", "would", "could", "should",
    "click", "here", "please", "account", "verify", "update", "login",
})

# Minimum ratio of English function words to total words to call it English
_ENGLISH_WORD_RATIO_THRESHOLD: float = 0.08

# Minimum word count before running the language heuristic
_MIN_WORDS_FOR_LANG_DETECT: int = 6


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _strip_html(text: str) -> str:
    """
    Remove all HTML/XML tags and script/style blocks from text.

    Handles:
      - <script>...</script> and <style>...</style> with their content
      - HTML comments <!-- ... -->
      - All other tags: <a href=...>, </p>, <br/>, etc.

    Args:
        text: String possibly containing HTML markup.

    Returns:
        Text with all tags replaced by a single space (preserves word boundaries).
    """
    return _HTML_TAG_RE.sub(" ", text)


def _remove_control_chars(text: str) -> str:
    """
    Strip ASCII control characters and invisible unicode code points.

    Phishing emails frequently embed zero-width spaces (U+200B) and
    bidirectional override characters (U+202E) to break keyword filters
    while remaining invisible to the human reader.

    Args:
        text: Input string.

    Returns:
        String with all control / invisible characters removed.
    """
    return _CONTROL_CHAR_RE.sub("", text)


# ---------------------------------------------------------------------------
# Public API — cleaning pipeline
# ---------------------------------------------------------------------------

def clean_text(raw: str, lowercase: bool = False) -> str:
    """
    Full text cleaning pipeline: decode entities → strip HTML → normalise
    unicode → remove invisible chars → collapse whitespace.

    Args:
        raw:       Raw input string (email body, web page text, user paste).
        lowercase: If True, convert the result to lowercase.
                   Leave False for DistilBERT (case-sensitive tokeniser).
                   Set True for Sentence Transformers (case-insensitive model).

    Returns:
        Clean plain-text string.  Never raises — returns "" on empty input.

    Example:
        >>> clean_text("<b>Click &amp; verify</b>\\u200b your account!")
        'Click & verify your account!'
    """
    if not raw:
        return ""

    try:
        # Step 1 — decode HTML entities: &amp; → & , &nbsp; → space, &#x27; → '
        text = html.unescape(raw)

        # Step 2 — strip script/style blocks then all remaining HTML tags
        text = _strip_html(text)

        # Step 3 — NFC unicode normalisation (compose canonical equivalents)
        #           Prevents accented-char variants from tokenising differently
        text = unicodedata.normalize("NFC", text)

        # Step 4 — remove control characters and invisible unicode
        text = _remove_control_chars(text)

        # Step 5 — collapse whitespace runs to a single space
        text = _WHITESPACE_RE.sub(" ", text)

        # Step 6 — strip leading/trailing whitespace
        text = text.strip()

        if lowercase:
            text = text.lower()

        return text

    except Exception as exc:  # noqa: BLE001
        log.error("clean_text failed: %s — returning empty string", describe_exception(exc))
        return ""


def truncate_to_token_limit(
    text: str,
    tokenizer,                   # transformers.PreTrainedTokenizer
    max_tokens: int = 512,
    add_special_tokens: bool = True,
) -> str:
    """
    Tokenise text, truncate to max_tokens, then decode back to a string.

    DistilBERT has a hard maximum of 512 tokens (including [CLS] and [SEP]).
    Naively slicing characters can cut in the middle of a token and produce
    garbled input.  This function truncates at the token boundary instead.

    Args:
        text:               Clean input text (run clean_text() first).
        tokenizer:          A HuggingFace PreTrainedTokenizer instance.
        max_tokens:         Maximum number of tokens allowed (default 512).
        add_special_tokens: Whether [CLS]/[SEP] are included in the count.

    Returns:
        String reconstructed from the first max_tokens tokens.
        Returns the original string unchanged if it is already within limit.

    Example:
        >>> truncated = truncate_to_token_limit(long_email, tokenizer)
        >>> len(tokenizer(truncated)["input_ids"]) <= 512
        True
    """
    if not text:
        return ""

    try:
        encoded = tokenizer(
            text,
            add_special_tokens=add_special_tokens,
            truncation=True,
            max_length=max_tokens,
            return_tensors=None,     # plain Python lists
        )
        # Decode back to a human-readable string
        decoded = tokenizer.decode(
            encoded["input_ids"],
            skip_special_tokens=True,
            clean_up_tokenization_spaces=True,
        )
        return decoded.strip()

    except Exception as exc:  # noqa: BLE001
        log.error("truncate_to_token_limit failed: %s — truncating by char", describe_exception(exc))
        # Hard character fallback: 512 tokens ≈ 2048 characters on average
        return text[: max_tokens * 4]


# ---------------------------------------------------------------------------
# Public API — language detection
# ---------------------------------------------------------------------------

def is_english(text: str) -> tuple[bool, float]:
    """
    Fast heuristic English language detector — no external dependencies.

    Counts how many tokens in the cleaned text are high-frequency English
    function words or phishing-specific English vocabulary.  Returns a
    confidence score proportional to that ratio.

    This is intentionally lightweight.  It catches clearly non-English
    messages (Chinese, Russian, Arabic spam) without the overhead of
    a full language detection library.  For a production system with
    multi-language phishing detection requirements, replace this with
    langdetect or fasttext.

    Args:
        text: Any text string (raw or cleaned).

    Returns:
        Tuple of (is_english: bool, confidence: float).
        confidence is in [0.0, 1.0].

    Example:
        >>> is_english("Please verify your account immediately")
        (True, 0.57)
        >>> is_english("Пожалуйста подтвердите ваш аккаунт")
        (False, 0.0)
    """
    if not text or not text.strip():
        return False, 0.0

    # Tokenise to lowercase words (letters only — strip punctuation)
    words = re.findall(r"[a-zA-Z]+", text.lower())

    if len(words) < _MIN_WORDS_FOR_LANG_DETECT:
        # Too short to make a reliable judgement — assume English
        log.debug("is_english: text too short (%d words) — assuming English", len(words))
        return True, 0.5

    # Count words that appear in the English reference set
    english_hits = sum(1 for w in words if w in _ENGLISH_FUNCTION_WORDS)
    ratio = english_hits / len(words)

    is_eng = ratio >= _ENGLISH_WORD_RATIO_THRESHOLD
    confidence = min(1.0, ratio / 0.25)  # normalise: 25% hit rate → 1.0 confidence

    log.debug(
        "is_english: %d/%d words matched (ratio=%.2f) → %s (conf=%.2f)",
        english_hits, len(words), ratio, is_eng, confidence,
    )
    return is_eng, round(confidence, 3)


# ---------------------------------------------------------------------------
# Public API — embedded URL extraction
# ---------------------------------------------------------------------------

def extract_urls_from_text(text: str) -> list[str]:
    """
    Extract all URLs embedded in a message body or web page text.

    Scans the raw text (before or after cleaning) for URL-like strings and
    returns them as a list.  Each extracted URL is intended to be passed
    individually through the URL extractor pipeline for feature analysis.

    The regex is intentionally broad and may include some false positives
    (e.g. partial markdown links).  Downstream validation via is_valid_url()
    filters those out.

    Args:
        text: Raw or cleaned message text.

    Returns:
        List of URL strings found in the text (may be empty).
        Duplicates are removed, original order is preserved.

    Example:
        >>> extract_urls_from_text(
        ...     "Click here: http://evil-login.com/verify and also www.safe.org"
        ... )
        ['http://evil-login.com/verify', 'www.safe.org']
    """
    if not text:
        return []

    try:
        matches = _EMBEDDED_URL_RE.findall(text)

        # De-duplicate while preserving order
        seen: set[str] = set()
        unique_urls: list[str] = []
        for url in matches:
            # Strip trailing punctuation that might have been captured
            url = url.rstrip(".,;:!?)\"'")
            if url and url not in seen:
                seen.add(url)
                unique_urls.append(url)

        log.debug("extract_urls_from_text: found %d URL(s) in text", len(unique_urls))
        return unique_urls

    except Exception as exc:  # noqa: BLE001
        log.error("extract_urls_from_text failed: %s", describe_exception(exc))
        return []


# ---------------------------------------------------------------------------
# Convenience wrapper — full preprocessing pipeline in one call
# ---------------------------------------------------------------------------

def preprocess(
    raw: str,
    tokenizer=None,
    max_tokens: int = 512,
    lowercase: bool = False,
) -> dict[str, object]:
    """
    Run the complete preprocessing pipeline and return all artefacts.

    This is a convenience wrapper used by the DistilBERT classifier and
    the sentence encoder — both get everything they need in a single call.

    Args:
        raw:        Raw input text (email body or web page content).
        tokenizer:  Optional HuggingFace tokenizer.  If provided, the
                    cleaned text is also token-truncated.
        max_tokens: Token limit (default 512).
        lowercase:  Lowercase the cleaned text (for sentence encoder).

    Returns:
        {
          "cleaned_text":     str,          # HTML-stripped, normalised
          "truncated_text":   str,          # token-truncated (if tokenizer given)
          "embedded_urls":    list[str],    # URLs found in the raw text
          "is_english":       bool,
          "lang_confidence":  float,
        }
    """
    # Extract URLs from raw text before cleaning (HTML href= values etc.)
    embedded_urls = extract_urls_from_text(raw)

    # Clean
    cleaned = clean_text(raw, lowercase=lowercase)

    # Truncate
    if tokenizer is not None:
        truncated = truncate_to_token_limit(cleaned, tokenizer, max_tokens)
    else:
        truncated = cleaned

    # Language check on cleaned text
    eng, lang_conf = is_english(cleaned)

    return {
        "cleaned_text":    cleaned,
        "truncated_text":  truncated,
        "embedded_urls":   embedded_urls,
        "is_english":      eng,
        "lang_confidence": lang_conf,
    }
