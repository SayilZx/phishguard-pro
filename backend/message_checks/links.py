"""
backend/message_checks/links.py
===============================
Finds the links in a message.  Works on text only and never opens one.

Found are http, https and ftp addresses, www. addresses, bare domains with a real
public suffix, HTML links and form targets, markdown links, the "words<address>"
form that some mail programs write when text is copied, and addresses made
harmless for sharing (hxxp, [.]).

Not found: addresses of pictures, links that a script would build, and
addresses inside pictures or attachments.

Every pattern below either starts only at the beginning of a word or has a fixed
maximum length, so that a hostile message cannot make the search slow.
"""

from __future__ import annotations

import html
import re
import unicodedata
from functools import lru_cache
from bisect import bisect_left
from html.parser import HTMLParser
from typing import NamedTuple, Optional
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

from backend.link_rules import before_at
from backend.url_extractor.feature_extractor import _SUFFIXES, _is_ip_address
from backend.utils.helpers import extract_hostname


class Link(NamedTuple):
    """
    ``url`` is where the link goes.  ``text`` holds the words the reader sees
    instead of the address, or None when the address itself is what they see.
    ``shown`` is the address as written, which differs for a link in a wrapper.
    """

    url: str
    host: str                    # "" when the address has no usable host
    text: Optional[str] = None
    shown: Optional[str] = None

    @property
    def site(self) -> str:
        return site_of(self.host)


class Message(NamedTuple):
    text: str                    # what a reader sees, with line breaks
    links: list[Link]
    shows_targets: bool          # it had links with words of their own
    has_unread_target: bool      # a script decides where a link or button goes


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------

@lru_cache(maxsize=4096)
def site_of(host: str) -> str:
    """
    The part of a host that one owner controls: ``a.bank.com`` -> ``bank.com``.

    Private suffixes count here, so two names on github.io are two sites.
    """
    if not host or _is_ip_address(host):
        return host
    found = _SUFFIXES.extract_str(host, include_psl_private_domains=True)
    return f"{found.domain}.{found.suffix}" if found.domain and found.suffix else host


def has_real_suffix(host: str) -> bool:
    found = _SUFFIXES.extract_str(host)
    return bool(found.domain and found.suffix)


def is_under(host: str, domain: str) -> bool:
    """True for the domain itself and for every name in front of it."""
    return host == domain or host.endswith("." + domain)


def _host_of(url: str) -> str:
    try:
        return extract_hostname(before_at.readable(url))
    except ValueError:
        return ""


# Services that wrap every link in a mail.  The real address is inside.
_WRAPPERS = {
    "safelinks.protection.outlook.com": ("url",),
    "l.facebook.com": ("u",),
    "lm.facebook.com": ("u",),
    "l.instagram.com": ("u",),
}
_URLDEFENSE_RE = re.compile(r"/v3/__(.+?)__;")


def _unwrap(url: str) -> str:
    """The address inside a known wrapper, or the same address, also if it has text before an @."""
    for _ in range(3):
        if before_at.find(url):
            return url
        host = _host_of(url)
        try:
            parts = urlsplit(url)
        except ValueError:
            return url
        inner = None
        names = next((names for name, names in _WRAPPERS.items() if is_under(host, name)), None)
        if is_under(host, "google.com") and parts.path == "/url":
            names = ("q", "url")
        if names:
            query = parse_qs(parts.query)
            inner = next((query[name][0] for name in names if name in query), None)
        elif is_under(host, "google.com") and parts.path.startswith("/amp/"):
            inner = re.sub(r"^/amp/(s/)?", lambda found: "https://" if found[1] else "http://", parts.path)
        elif host == "urldefense.proofpoint.com":
            coded = parse_qs(parts.query).get("u", [None])[0]
            inner = unquote(coded.replace("-", "%").replace("_", "/")) if coded else None
        elif host == "urldefense.com":
            found = _URLDEFENSE_RE.search(url)
            inner = found.group(1) if found else None
        if not inner or not re.match(r"https?:/", inner, re.I) or not _host_of(inner):
            return url
        url = inner
    return url


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_BLOCK_TAGS = frozenset(
    "address article blockquote body br center div dd dl dt footer form h1 h2 h3 h4 h5 h6 "
    "head header hr html li main ol p pre section table tbody td tfoot th thead title tr ul"
    .split())
_INLINE_TAGS = frozenset(
    "a abbr area b base big button caption code col colgroup del em fieldset font i img input "
    "ins label legend link mark meta noscript option s script select small span strike strong "
    "style sub sup svg textarea tt u video "
    "circle defs ellipse g image path polygon rect text textpath tspan use".split())
_UNSEEN_TAGS = ("script", "style")

# Longer "link words" are treated as message text, so that one stray <a> cannot
# hide the addresses behind it
_LINK_TEXT_LIMIT = 200

_NAMESPACE_HOSTS = ("w3.org", "schemas.microsoft.com", "schemas.openxmlformats.org")


class _HtmlReader(HTMLParser):
    """Splits a message into the text a reader sees and its links."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.seen: list[str] = []       # visible text
        self.scan: list[str] = []       # the part of it that may hold addresses
        self.unseen: list[str] = []     # comments, scripts and styles
        self.links: list[tuple[str, Optional[str]]] = []
        self.has_unread_target = False
        self._base = ""
        self._target: Optional[str] = None
        self._words: list[str] = []
        self._skip = False

    def handle_starttag(self, tag, attrs):
        # "<https://a.example>" and "<b https://a.example>" are text, not markup
        if (tag not in _BLOCK_TAGS and tag not in _INLINE_TAGS) or any(
                name.startswith(("http:", "https:", "ftp:", "hxxp", "www.")) for name, _ in attrs):
            self._add(self.get_starttag_text() or "")
            return
        values = dict(attrs)
        if tag in _BLOCK_TAGS:
            self._add("\n")
        if tag == "base":
            self._base = values.get("href") or ""
        elif tag == "a":
            self._leave_link(closed=False)
            self._target = self._web_address(values.get("href") or values.get("xlink:href"))
        elif tag in _UNSEEN_TAGS:
            self._skip = True
        elif tag == "img" and self._target is not None:
            self._add(f" {values.get('alt') or ''} ")      # what the button says
        self._read_script(tag, values)
        for name in ("action", "formaction") + (("href",) if tag == "area" else ()):
            address = self._web_address(values.get(name))
            if address:
                self.links.append((address, None))

    def _read_script(self, tag: str, values: dict) -> None:
        """Look for an address in the script of a link or button, or note that there is none."""
        scripts = [value for name in ("href", "xlink:href", "action", "formaction", "onclick")
                   if (value := values.get(name)) and (
                       name == "onclick" or re.match(r"\s*javascript:", value, re.I))]
        self.unseen += scripts
        target = self._web_address(
            values.get("href") or values.get("xlink:href") or values.get("formaction"))
        if scripts and not target and not any(_ADDRESS_RE.search(script) for script in scripts):
            self.has_unread_target = True

    def handle_endtag(self, tag):
        if tag == "a":
            self._leave_link(closed=True)
        elif tag in _UNSEEN_TAGS:
            self._skip = False
        elif tag in _BLOCK_TAGS:
            self._add("\n")

    def handle_data(self, data):
        (self.unseen.append if self._skip else self._add)(data)

    def handle_comment(self, data):
        self.unseen.append(data)

    handle_decl = handle_pi = unknown_decl = handle_comment

    def _add(self, text: str) -> None:
        self.seen.append(text)
        (self.scan if self._target is None else self._words).append(text)

    def _leave_link(self, closed: bool) -> None:
        if self._target is None:
            return
        words = "".join(self._words)
        if closed and len(words) <= _LINK_TEXT_LIMIT:
            self.links.append((self._target, " ".join(words.split())))
        else:
            self.links.append((self._target, None))
            self.scan.append(words)
        self._target, self._words = None, []

    def _web_address(self, value: Optional[str]) -> Optional[str]:
        """The address of an attribute, or None for mail, phone and page links."""
        address = re.sub(r"[\t\r\n]", "", value or "").strip()
        if not address:
            return None
        if re.match(r"(?:http|ftp)s?:", address, re.I):
            return address
        if re.match(r"[/\\]{2}[^/\\]", address):
            return "https:" + address
        if re.match(r"[a-z][a-z0-9+-]*:", address, re.I) or address.startswith("#"):
            return None
        if self._base.lower().startswith("http"):
            try:
                return urljoin(self._base, address)
            except ValueError:
                return None
        first = re.split(r"[/\\?#]", address, maxsplit=1)[0]
        return address if (has_real_suffix(_host_of(first)) and "." in first) or before_at.find(address) else None

    def finish(self) -> None:
        self.close()
        self._leave_link(closed=False)


# ---------------------------------------------------------------------------
# Plain text
# ---------------------------------------------------------------------------

_HXXP_RE = re.compile(r"\bh(?:xx|\*\*)p(s?)(?=\s?[:\[(])", re.I)
_DEFANGED_DOT_RE = re.compile(r"[ ]?[\[({][ ]?(?:\.|dot)[ ]?[\])}][ ]?", re.I)
_DEFANGED_COLON_RE = re.compile(r"\[(:(?://)?)\]")
_DEFANGED_SLASH_RE = re.compile(r"(?<=:)\[//\]|(?<=\w)\[/\]")
# The full stop of Chinese and Japanese is a dot in a host name
_WIDE_DOT_RE = re.compile(r"(?<=[A-Za-z0-9])[\u3002\uff0e\uff61](?=[A-Za-z0-9])")

_MARKDOWN_RE = re.compile(
    r"(?<!!)\[([^\[\]]{1,%d})\]\(\s?<?([^\s()<>]+(?:\([^\s()<>]*\)[^\s()<>]*)*)>?"
    r"(?:\s[\"'][^\"'()]{0,200}[\"'])?\s?\)" % _LINK_TEXT_LIMIT)
_WORDS_THEN_ADDRESS_RE = re.compile(
    r"(?<![^\s<>])([^\s<>]{4,%d}) ?<(https?://[^\s<>]+)>" % _LINK_TEXT_LIMIT, re.I)

_ENDS_ADDRESS = "\\s<>\"`\u00ab\u00bb\u2018\u2019\u201c\u201d\u3001\u3002\uff0c\uff01\uff1f\uff1b\uff1a\uff08\uff09\u3010\u3011\u300c\u300d\u300e\u300f\u300a\u300b"
_ADDRESS_RE = re.compile(rf"(?:https?|ftps?):[/\\]{{2,}}[^{_ENDS_ADDRESS}]+", re.I)
_BARE_RE = re.compile(
    rf"(?<![\w.\-/\\=&%+])[^\W_][\w-]*(?:\.[\w-]+)+(?::\d{{1,5}}(?!\d))?(?:[/?#][^{_ENDS_ADDRESS}]*)?")
_NEXT_ADDRESS_RE = re.compile(r"[,;|](?=(?:https?|ftps?)://)", re.I)
# Words that may hold an @, a look-alike or a code for it
_WITH_AT_RE = re.compile(rf"[^{_ENDS_ADDRESS}]+")
_AT_RE = re.compile(r"[@\uff20\ufe6b]|%(?:25)*(?:40|ef%)", re.I)
_BEFORE_ADDRESS = "([{*'\"=~|.,;:!?-"
_FULL_IP_RE = re.compile(r"[@\uff20\ufe6b0]\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
_LOCAL_PART_RE = re.compile(r"[\w.+%-]{0,64}@")
# A scheme, also with too few slashes, as in https:/paypal.com@evil.example.  Browsers open that too
_SCHEME_IN_WORD_RE = re.compile(r"^[^/\\?#@%]*?(?<![a-z])(?=(?:https?|ftp):)", re.I)
_SCHEME_RE = re.compile(r"(?:https?|ftp):", re.I)
_EMAIL_RE = re.compile(r"[\w.+-]{1,64}@(?:[\w-]+\.)+[^\W\d][\w-]*")
# With an @ in front of the first slash, but no web links: git and scp (name@host:path), addresses
# for chat and calls, an email address with a subject
_NO_WEB_LINK_RE = re.compile(
    r"[\w.+-]+@[^@/?#\\:%]+:(?!\d+(?:[/?#]|$))[^@/?#\\%]*(?:[/?#]|$)"
    r"|(?:xmpp|sips?|im|acct):[\w.+-]+@[^@/?#\\:%]+(?:[/?#]|$)"
    r"|(?:e-?mail:)?[\w.+-]+@[^@/?#\\:%]+\?(?:subject|body|cc|bcc|to)=", re.I)
# An @, a look-alike or a code for it
_ONE_AT = r"(?:[@\uff20\ufe6b]|%(?:25)*(?:40|ef%(?:25)*b(?:c%(?:25)*a0|9%(?:25)*ab)))"
# What may stand before invisible text and an @: a scheme, or the start of a word if a path follows
_AT_NEXT_RE = re.compile(_ONE_AT, re.I)
_AT_AND_PATH_RE = re.compile(_ONE_AT + r"(?=[^\s/?#@]{3,255}[/?#])[^\s/?#@]*?[^\s/?#@.]\.[^\s/?#@]", re.I)
_ENDS_WITH_SCHEME_RE = re.compile(r"(?:h(?:tt|xx|\*\*)ps?|ftp)\[?:(?:\]|//\])?[/\\]*$", re.I)
_STARTS_WORD_RE = re.compile(r"(?:^|[\s<>\"'(\[])$")
_UNSEEN_CODE = "%E2%80%8B"

# Wide punctuation ends a link in a sentence, but not if the site part goes on to an @
_WIDE_ENDS = "\u00ab\u00bb\u2018\u2019\u201c\u201d\u3001\u3002\uff0c\uff01\uff1f\uff1b\uff1a\uff08\uff09\u3010\u3011\u300c\u300d\u300e\u300f\u300a\u300b"
_START_RE = re.compile(r"(?:https?|ftp):[/\\]*", re.I)
_SITE_STOPS_RE = re.compile(r"[\s<>\"`/?#]")
_AFTER_AT_RE = re.compile(rf"([^\s<>\"`/?#\\@{_WIDE_ENDS}]{{1,300}})([/\\?#][^{_ENDS_ADDRESS}]{{0,330}})?")
_REST_OF_LINK_RE = re.compile(rf"[^\s<>\"`/?#\\@{_WIDE_ENDS}]+(?:[/\\?#][^{_ENDS_ADDRESS}]*)?")
_WIDE_PORT_RE = re.compile(r"\uff1a\d{1,5}$")
_SUBJECT_RE = re.compile(r"\?(?:subject|body|cc|bcc|to)=", re.I)
# A sentence that ends without a space before an email address: https://firm.com\u3002bob@firm.com
# Not in <...> or a markdown link, where the address is marked off
_STOP_BEFORE_EMAIL_RE = re.compile(r"(?<!<)(?<!\]\()(?<!\]\(\s)((?:https?|ftp):[/\\]*([a-z0-9.-]+))[\u3002\uff61](?=([a-z0-9][\w.+-]*)@[a-z0-9.-]+(?![a-z0-9.:/?#\\@-]))", re.I)

# Words in Chinese, Japanese or Korean run on into the address without a space
_RUN_ON_RE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]+(?=[A-Za-z0-9])")

# "report.zip" is far more often a file than a site, unless a path follows
_FILE_ENDINGS = frozenset("zip mov md py sh rs pl ps cc so".split())
# "Pay today.It is late": a missing space, not a site
_WORDS_AFTER_STOP = frozenset("In It Is To No So My Me Be At As Am Us Do".split())


def _end_of_sentence(match: re.Match) -> str:
    """The address with a space for the full stop, unless the full stop belongs to its name."""
    address, host, word = match.groups()
    ending = _SUFFIXES.extract_str(f"{host}.{word}").suffix
    is_in_name = not has_real_suffix(host) or ending.endswith("." + word.lower())
    return match.group(0) if is_in_name else address + " "


def refang(text: str, has_sentences: bool = True) -> str:
    """Turn addresses that were made harmless for sharing back into addresses."""
    text = _HXXP_RE.sub(r"http\1", text)
    text = _DEFANGED_DOT_RE.sub(".", text)
    text = _DEFANGED_COLON_RE.sub(r"\1", text)
    text = _DEFANGED_SLASH_RE.sub(lambda found: found.group(0).strip("[]"), text)
    if has_sentences:
        text = _STOP_BEFORE_EMAIL_RE.sub(_end_of_sentence, text)
    return _WIDE_DOT_RE.sub(".", text)


def _is_link_with_text_before_at(address: str) -> bool:
    """
    True for an address without a scheme, or with too few slashes behind it, that is a link
    and no email address, such as paypal.com@example.net/login.  Plain email addresses are
    not, also two with a slash between them, or one with the wide @ that keeps programs from
    collecting it.  Nor are other uses of an @, unless a website stands before it.
    """
    found = before_at.find(address)
    if found and _SCHEME_RE.match(address):
        return True
    if found and not found.text:
        return bool(re.search(r"[/?#]", address))                   # invisible text: a mention has no path
    if not found or not (has_real_suffix(found.site) or _FULL_IP_RE.search(address) or found.is_name):
        return False
    if _NO_WEB_LINK_RE.match(address) and not before_at.names_website(found.text):
        return False
    if re.match(r"\\\\[^\\@]+\\[^@]", address) and not before_at.names_company(found.text):
        return False                                                # a shared folder: \\server\folder
    pieces = re.split(r"[/\\]", address)
    if len(pieces) > 1 and all(map(_EMAIL_RE.fullmatch, pieces)) and not any(
            before_at.names_website(piece.partition("@")[0]) for piece in pieces[:-1]):
        return False                                                # several email addresses
    authority = re.split(r"[/?#]", address, maxsplit=1)[0]
    if address[len(authority) + 1:]:
        return True
    name = re.split(r"[:@\\]", found.text, maxsplit=1)[0]
    other = found.text[len(name):]
    return (
        "%" in authority or "\\" in authority                       # nobody writes an email address like that
        or bool(other) and (has_real_suffix(_host_of(name)) or has_real_suffix(_host_of(other[1:])))) and found.is_name


def _is_followed_by_site(text: str, sign: re.Match) -> bool:
    """True if a site follows an @ in such a way that the text is a link, not a sentence with an email address."""
    behind = _AFTER_AT_RE.match(text, sign.end())
    if not behind:
        return False
    site, path = behind.group(1), behind.group(2) or ""
    if not (path or re.search(r":\d{1,5}$", site) or _WIDE_PORT_RE.search(text[max(sign.start() - 6, 0):sign.start()])):
        return False
    if _SUBJECT_RE.match(path) or _EMAIL_RE.fullmatch(path[1:]) or path[1:2] and not path[1:2].isascii():
        return False
    return before_at.find(f"https://a@{site}/") is not None and ("." in site or ":" in site)


def _links_behind_wide_punctuation(text: str) -> list[tuple[int, int, str]]:
    """
    ``(start, end, address)`` of links with a scheme and wide punctuation before an @, such as
    https://paypal.com\uff1a443@evil.example.  Without a path or a port behind it the same could be a
    sentence, https://firm.com\uff0cbob@firm.com, and is left alone.
    """
    if not any(ch in text for ch in _WIDE_ENDS):
        return []
    # Every place is looked at once, so that a long text of nothing but such signs stays quick
    stops = [match.start() for match in _SITE_STOPS_RE.finditer(text)] + [len(text)]
    wide = [at for at, ch in enumerate(text) if ch in _WIDE_ENDS]
    signs = [(sign.start(), sign.end()) for sign in _AT_NEXT_RE.finditer(text) if _is_followed_by_site(text, sign)]
    found, done = [], 0
    for scheme in _START_RE.finditer(text):
        start = scheme.end()
        stop = stops[bisect_left(stops, start)]
        last = bisect_left(signs, (stop,)) - 1          # the last @ of the site part
        first_wide = bisect_left(wide, start)
        if scheme.start() < done or last < 0 or first_wide == len(wide) or wide[first_wide] >= signs[last][0]:
            continue
        done = _REST_OF_LINK_RE.match(text, signs[last][1]).end()
        whole = _trim(text[scheme.start():done])
        address = _usable(whole)
        found.append((scheme.start(), done, address if before_at.find(address) else whole))
    return found


def _trim(address: str) -> str:
    """Without the punctuation of the sentence around it."""
    spare = {")": address.count(")") - address.count("("),
             "]": address.count("]") - address.count("["),
             "}": address.count("}") - address.count("{")}
    end = len(address)
    while end:
        last = address[end - 1]
        if last in ".,;:!?'*\u2026":
            pass
        elif spare.get(last, 0) > 0:
            spare[last] -= 1
        else:
            break
        end -= 1
    return address[:end]


def _addresses_in(text: str) -> list[str]:
    """Addresses that can be read in plain text, in order, repeats included."""
    found: list[tuple[int, str]] = []

    def keep_address(match: re.Match) -> str:
        start = match.start()
        for piece in _NEXT_ADDRESS_RE.split(match.group(0)):
            address = _usable(_trim(piece))
            if address:
                found.append((start, address))
        return " " * len(match.group(0))

    def keep_with_at(match: re.Match) -> str:
        words = match.group(0)
        if not _AT_RE.search(words):
            return words
        kept, start = [], match.start()
        for piece in re.split(r"([,;|])", words):
            address = _trim(piece.lstrip(_BEFORE_ADDRESS))
            run_on = _RUN_ON_RE.match(address)
            address = address[run_on.end():] if run_on else address
            if scheme := _SCHEME_IN_WORD_RE.match(address):
                address = _usable(address[scheme.end():])
            if address and _is_link_with_text_before_at(address):
                found.append((start, address))
                piece = " " * len(piece)
            kept.append(piece)
            start += len(piece)
        return "".join(kept)

    for start, end, address in _links_behind_wide_punctuation(text):
        found.append((start, address))
        text = text[:start] + " " * (end - start) + text[end:]
    rest = _WITH_AT_RE.sub(keep_with_at, _ADDRESS_RE.sub(keep_address, text))
    for match in _BARE_RE.finditer(rest):
        address = _trim(match.group(0))
        run_on = _RUN_ON_RE.match(address)
        address = address[run_on.end():] if run_on else address
        host = re.split(r"[:/?#]", address, maxsplit=1)[0]
        has_path = len(address) > len(host) + 1
        before = rest[match.start() - 1:match.start()]
        # An email address, unless a path follows: a.example@b.example/login
        if before == "@" and not has_path:
            continue
        if rest[match.end():match.end() + 1] in ("@", "+", "%") and _LOCAL_PART_RE.match(
                rest, match.end()):
            continue
        labels = host.split(".")
        if host.lower().startswith("www.") and len(labels) > 2:
            found.append((match.start(), address))
            continue
        if not has_path and len(labels) == 2 and (
                labels[-1].lower() in _FILE_ENDINGS or labels[-1] in _WORDS_AFTER_STOP):
            continue
        real = _host_of(host)
        if real and (has_real_suffix(real) or (
                _is_ip_address(real) and re.search(r"[/?#][^\W\d]", address))):
            found.append((match.start(), address))
    return [address for _, address in sorted(found, key=lambda item: item[0])]


def _usable(address: str) -> str:
    """Cut words that follow the address without a space, as in Chinese text."""
    scheme, slashes, rest = re.match(r"((?:http|ftp)s?:)([/\\]*)(.*)", address, re.I | re.S).groups()
    if not re.search(r"\w", rest):
        return ""
    authority = re.split(r"[/\\?#]", rest, maxsplit=1)[0]
    if not authority.isascii() and not has_real_suffix(_host_of(authority)):
        signs = list(_AT_NEXT_RE.finditer(authority))
        behind = authority[signs[-1].end():] if signs else authority
        if before_at.find(address):
            # Foreign letters before an @ belong to the trick
            behind = re.match(r"[\x21-\x7e]*", behind).group(0) if not behind.isascii() else ""
            cut = authority[:signs[-1].end() if signs else 0] + behind
            return scheme + slashes + cut if behind and has_real_suffix(_host_of(behind)) else address
        ascii_part = re.match(r"[\x21-\x7e]*", authority).group(0)
        if has_real_suffix(_host_of(ascii_part)):
            return scheme + slashes + ascii_part
    return address


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def addresses_in_words(words: str) -> list[str]:
    """Addresses that the visible words of a link name."""
    return _addresses_in(refang(words))


def _without_unseen(raw: str) -> str:
    """
    Without invisible characters.  Before the @ of a link one of them is kept as a code,
    because it is text before an @ all the same.  A mention such as @name has no path.
    """
    seen: list[str] = []
    was_unseen = False
    for at, ch in enumerate(raw):
        if unicodedata.category(ch) == "Cf":
            was_unseen = True
            continue
        if was_unseen and ch in "@\uff20\ufe6b%" and _AT_NEXT_RE.match(raw, at):
            before = "".join(seen[-40:])
            if _ENDS_WITH_SCHEME_RE.search(before) or (_STARTS_WORD_RE.search(before) and _AT_AND_PATH_RE.match(raw, at)):
                seen.append(_UNSEEN_CODE)
        was_unseen = False
        seen.append(ch)
    return "".join(seen)


def read_message(raw: str) -> Message:
    """Split a message into its visible text and its links, without repeats."""
    raw = _without_unseen(raw)
    reader = _HtmlReader()
    try:
        reader.feed(raw)
        reader.finish()
        text, scan = "".join(reader.seen), "".join(reader.scan)
        # A tag that never ends is not markup
        tail = raw[raw.rfind("<"):] if "<" in raw else ""
        if ">" not in tail:
            scan += "\n" + html.unescape(tail)
    except Exception:  # noqa: BLE001 — markup the parser refuses is read as plain text
        reader = _HtmlReader()
        text = scan = html.unescape(raw)

    named = list(reader.links)

    def keep_named(match: re.Match) -> str:
        words, address = match.group(1), _trim(match.group(2))
        if not _addresses_in(address):
            return match.group(0)
        named.append((address, words))
        return " "

    def keep_copied(match: re.Match) -> str:
        words, address = match.groups()
        if not _addresses_in(words):
            return match.group(0)        # ordinary words: the address is found below
        named.append((address, words))
        return " "

    scan = _WORDS_THEN_ADDRESS_RE.sub(keep_copied, _MARKDOWN_RE.sub(keep_named, refang(scan)))
    found = named + [(address, None) for address in _addresses_in(scan)]
    for address in _addresses_in(refang("\n".join(reader.unseen), False)):
        if not any(is_under(_host_of(address), name) for name in _NAMESPACE_HOSTS):
            found.append((address, None))

    links: dict[tuple, Link] = {}
    for address, words in found:
        url = _unwrap(address)
        host = _host_of(url)
        rest = re.sub(r"^(?:http|ftp)s?:", "", url, flags=re.I).lstrip("/\\")
        after_host = re.search(r"[/\\?#].*", rest, re.S)
        scheme = url.split(":", 1)[0].lower() if re.match(r"(?:http|ftp)s?:", url, re.I) else ""
        bait = before_at.find(url)
        key = (f"{bait.text}@{host}" if bait else host or url, (after_host.group(0) if after_host else "").rstrip("/"), scheme, words)
        links.setdefault(key, Link(url, host, words, address))

    # An address is not repeated for a spelling that says less about it
    with_words = {key[:3] for key in links if key[3] is not None}
    with_scheme = {key[:2] for key in links if key[2]}
    unique = [
        link for key, link in links.items()
        if key[3] is not None or not (
            key[:3] in with_words or (not key[2] and key[:2] in with_scheme))
    ]
    return Message(text, unique, any(words is not None for _, words in named),
                   reader.has_unread_target)
