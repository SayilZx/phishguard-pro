"""
admin/forms.py
==============
Cookies, protection against forms from other websites, and what may be typed into a field.

The token of a form belongs to the session, or before the sign-in to a cookie of its own.
On top of it the browser must not say that the form came from somewhere else.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from typing import Optional

from flask import current_app, g, request

from admin.settings import admin_settings
from backend.accounts.keyed import is_same, new_secret
from config.settings import settings

SESSION, FORM = "tabbas_admin_session", "tabbas_admin_form"
FIELD = "csrf_token"
MAX_COOKIE = 128
MAX_REASON, MIN_REASON = 200, 5

# example.com, "example dot com", an IPv4 address.  28.12.2026 and 28.Dezember are none of them.
_ADDRESS_RE = re.compile(r"[^\W\d_][\w-]*\.[^\W\d_]{2,}|\bdot\s+(?:com|org|net|info|edu|gov|io|co|app|[a-z]{2})\b|\bat\s+\S+\s+dot\b|[(\[{]\s*(?:at|dot)\s*[)\]}]|\b\d{1,3}(?:\.\d{1,3}){3}\b")
_DOTS_RE = re.compile(r"\u3002|(?<=\w)[\u00b7\u2022\u2027\u2219\u22c5\u30fb](?=\w)")
# news[.]example, news (dot) example, news . example.  "is it. No" has a space on one side only.
_WRITTEN_DOT_RE = re.compile(r"\s*[(\[{<]\s*(?:\.|dot)\s*[)\]}>]\s*|\s+\.\s*(?=\w)")
# Sign-in takes them in small letters and without dashes too
_RECOVERY_CODE_RE = re.compile(r"\b(?:[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}|(?=[A-Z]*[2-7])[A-Z2-7]{16})\b", re.IGNORECASE)
# Half of a key is enough to be noticed.  An ordinary word or number is all letters or all digits.
_LONG_RE = re.compile(r"[A-Za-z0-9_-]{20,}")
_ORDINARY_RE = re.compile(r"[A-Za-z]?[a-z]*|[A-Z]+|[0-9]+")


# --- Cookies ----------------------------------------------------------------------

def _name(name: str) -> str:
    return f"__Host-{name}" if settings.is_production else name


def read_cookie(name: str) -> Optional[str]:
    value = request.cookies.get(_name(name))
    return value if value and len(value) <= MAX_COOKIE else None


def write_cookie(response, name: str, value: str, max_age: Optional[int] = None) -> None:
    """Without an age the browser forgets it when it is closed."""
    response.set_cookie(_name(name), value, max_age=max_age, path="/", httponly=True, samesite="Strict",
                        secure=settings.is_production)


def forget_cookie(response, name: str) -> None:
    write_cookie(response, name, "", 0)


# --- Whose form is it? --------------------------------------------------------------

def own_origin() -> str:
    """Exactly what a browser sends as Origin.  The host was checked before, see admin/app.py."""
    if settings.is_production:
        return admin_settings.ADMIN_SITE_URL.lower().removesuffix(":443")
    return f"http://{request.environ.get('HTTP_HOST', '').lower().removesuffix(':80')}"


def is_from_here() -> bool:
    """False if the browser says that another website sent this."""
    if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
        return False
    origin = request.headers.get("Origin")
    return origin is None or origin == own_origin()


def _token_for(kind: str, cookie: str) -> str:
    return hmac.new(admin_settings.form_key, f"csrf-{kind}\n{cookie}".encode("utf-8", "replace"),
                    hashlib.sha256).hexdigest()


def _expected() -> Optional[str]:
    if g.get("admin") is not None:
        return _token_for("session", g.admin.session_id)
    browser = read_cookie(FORM)
    return _token_for("form", browser) if browser else None


def has_token() -> bool:
    sent, expected = request.form.get(FIELD), _expected()
    return bool(sent and expected and is_same(sent, expected))


class FormToken:
    """The token for the page that is being made.  Only a page that uses it sets a cookie."""

    def __str__(self) -> str:
        if (expected := _expected()) is not None:
            return expected
        if g.get("new_form_id") is None:
            g.new_form_id = new_secret()
        return _token_for("form", g.new_form_id)


def set_form_cookie(response):
    """after_request hook."""
    if g.get("new_form_id") is not None:
        write_cookie(response, FORM, g.new_form_id)
    return response


# --- Fields -------------------------------------------------------------------------

def field(name: str) -> str:
    return request.form.get(name, "").strip()


def _squeezed(text: str) -> str:
    return re.sub(r"[\W_]+", "", text)


def _plain(text: str) -> str:
    """In small letters and with ordinary dots, however they were written."""
    return _WRITTEN_DOT_RE.sub(".", _DOTS_RE.sub(".", unicodedata.normalize("NFKC", text)).casefold())


def names_site(reason: str, address: str) -> bool:
    """
    True if the reason has this site in it, or a part of its path that only fits this page.
    site.example and www.site.example are the same site here.
    """
    if len(reason) > MAX_REASON:
        return False                # it is refused anyway, and a very long one would take long to read
    host, _, path = address.casefold().partition("/")
    host = host[1:].partition("]")[0] if host.startswith("[") else host.partition(":")[0]
    if "." in host.removeprefix("www."):
        host = host.removeprefix("www.")
    plain = _plain(reason)
    if host in plain or host in re.sub(r"\s+dot\s+", ".", plain):
        return True
    # Whole words only: thebank.com is not in "the bank complained"
    words, wanted = re.findall(r"[^\W_]+", plain), {
        _squeezed(front + host.replace(".", dot)) for front, dot in (("", ""), ("", "dot"), ("www", ""), ("wwwdot", "dot"))}
    longest = max(map(len, wanted))
    for start in range(len(words)):
        text = ""
        for word in words[start:]:
            text += word
            if text in wanted:
                return True
            if len(text) > longest:
                break
    return any(len(part) >= 8 and re.search(r"[\d_-]", part) and part in plain for part in path.split("/"))


def _names(reason: str, searched: str) -> bool:
    """True if the reason tells whose address was searched for, or a part of it that says so."""
    if searched in reason:
        return True
    before, _, site = searched.partition("@")
    if site and site in reason or len(before) >= 3 and re.search(rf"(?<!\w){re.escape(before)}(?!\w)", reason):
        return True
    return len(_squeezed(before)) >= 8 and _squeezed(before) in _squeezed(reason)


def _has_key(text: str) -> bool:
    """
    True for what looks like a key, a token or a recovery code, or like a longer piece of one.
    Long words are none, nor are words and numbers with dashes between them.
    """
    return bool(_RECOVERY_CODE_RE.search(text)) or any(
        not _ORDINARY_RE.fullmatch(part) for run in _LONG_RE.findall(text) for part in re.split("[_-]", run))


def reason_problem(reason: str, searched: str = "") -> Optional[str]:
    """
    The log keeps a reason for good, so nothing should be in it that tells who somebody is.
    This finds what is easily typed by mistake.  Free text can never be checked completely.
    ``searched`` is the address of the account that it is about.
    """
    if not MIN_REASON <= len(reason) <= MAX_REASON:
        return f"Write {MIN_REASON} to {MAX_REASON} characters."
    if not reason.isprintable():
        return "Use only letters, numbers and ordinary signs, in one line."
    plain = _plain(reason)
    if "@" in plain or "://" in plain or "www." in plain or _ADDRESS_RE.search(plain):
        return "Leave out email addresses, links and names of sites. The log keeps this for good."
    if _has_key(unicodedata.normalize("NFKC", reason)):
        return "Leave out keys, tokens and codes. The log keeps this for good."
    if searched and _names(plain, unicodedata.normalize("NFKC", searched.strip()).casefold()):
        return "Leave out the person's email address and any part of it. The log keeps this for good."
    return None


def number(text: str, maximum: int) -> tuple[Optional[int], Optional[str]]:
    """(number, None), (None, None) if the field is empty, or (None, what is wrong)."""
    if not text:
        return None, None
    if re.fullmatch(r"[0-9]{1,10}", text) and 1 <= int(text) <= maximum:
        return int(text), None
    return None, f"Enter a whole number from 1 to {maximum}, or leave it empty."


def page_number(maximum: int = 10_000) -> int:
    return max(1, min(request.args.get("page", 1, type=int), maximum))


def allowed_hosts() -> frozenset[str]:
    """What the Host header may say.  Everything else is refused before anything is read."""
    if settings.is_production:
        host = admin_settings.ADMIN_SITE_URL.lower().removeprefix("https://").removesuffix(":443")
        return frozenset({host} if ":" in host.rpartition("]")[2] else {host, f"{host}:443"})
    port = current_app.config["ADMIN_PORT"]
    return frozenset(f"{name}{end}" for name in ("127.0.0.1", "localhost")
                     for end in ([f":{port}", ""] if port == 80 else [f":{port}"]))
