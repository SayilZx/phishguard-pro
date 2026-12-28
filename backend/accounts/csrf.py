"""
backend/accounts/csrf.py
========================
Protection against other websites that send requests in somebody's name.

A form carries a token that belongs to a cookie of the same browser: the session, or a
random id for people who are not signed in.  Another website can make a browser send the
cookie, but it cannot read it or the page, so it does not know the token.
"""

from __future__ import annotations

from typing import Optional
from urllib.parse import urlsplit

from flask import g, request

from backend.accounts import cookies
from backend.accounts.keyed import is_same, keyed_hash, new_secret
from config.settings import settings

FIELD, HEADER = "csrf_token", "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def token_for(kind: str, cookie_value: str) -> str:
    """``kind`` is "session" or "form"."""
    return keyed_hash(f"csrf-{kind}", cookie_value)


def _origin(address: str) -> str:
    """scheme://host:port with the port always written out."""
    parts = urlsplit(address.lower())
    try:
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        port = None
    return f"{parts.scheme}://{parts.hostname}:{port}"


def _is_from_here() -> bool:
    """False if the browser says that another website sent this."""
    if request.headers.get("Sec-Fetch-Site", "same-origin").lower() not in ("same-origin", "none"):
        return False
    origin = request.headers.get("Origin")
    if origin is None:
        return True
    own = {_origin(settings.site_origin)}
    if not settings.is_production:
        own.add(_origin(request.host_url))      # any local name and port during development
    return _origin(origin) in own


def _expected() -> Optional[str]:
    if g.get("account") is not None:
        return token_for("session", g.account.session_id)
    browser = cookies.read(cookies.FORM)
    return token_for("form", browser) if browser else None


def is_valid() -> bool:
    sent = request.headers.get(HEADER) if request.path.startswith("/api/") else request.form.get(FIELD)
    expected = _expected()
    return bool(sent and expected and is_same(sent, expected) and _is_from_here())


class FormToken:
    """
    The token for the page that is being made.

    It is worked out when the page uses it.  Only then does somebody who is not signed in
    get a cookie for it, so pages without a form set none.
    """

    def __str__(self) -> str:
        if (expected := _expected()) is not None:
            return expected
        if g.get("new_form_id") is None:
            g.new_form_id = new_secret()
        return token_for("form", g.new_form_id)


def set_form_cookie(response):
    """after_request hook."""
    if g.get("new_form_id") is not None:
        cookies.write(response, cookies.FORM, g.new_form_id, None)
    return response
