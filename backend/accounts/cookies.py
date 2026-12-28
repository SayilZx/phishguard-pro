"""The three cookies.  No script can read them, and other websites cannot use them in forms."""

from __future__ import annotations

from typing import Optional

from flask import request

from config.settings import settings

SESSION = "tabbas_session"
FORM = "tabbas_form"            # ties a form to the browser of somebody who is not signed in
BROWSER = "tabbas_browser"      # this browser has signed in before

MAX_CHARACTERS = 128


def _name(name: str) -> str:
    # Browsers take "__Host-" only over HTTPS, for this exact host and without exceptions
    return f"__Host-{name}" if settings.is_production else name


def read(name: str) -> Optional[str]:
    value = request.cookies.get(_name(name))
    return value if value and len(value) <= MAX_CHARACTERS else None


def write(response, name: str, value: str, max_age: Optional[int]) -> None:
    response.set_cookie(_name(name), value, max_age=max_age, path="/", httponly=True,
                        samesite="Lax", secure=settings.is_production)


def forget(response, name: str) -> None:
    write(response, name, "", 0)
