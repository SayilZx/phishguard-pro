"""Names and passwords of admins."""

from __future__ import annotations

import re
from typing import Optional

from backend.accounts import passwords

MIN_PASSWORD = 16

# Plain letters only: two names that look the same could otherwise be two admins
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}[A-Za-z0-9]")


def clean_name(typed: str) -> Optional[str]:
    """The name without spaces around it, or None if nobody can have it."""
    name = typed.strip()
    return name if _NAME_RE.fullmatch(name) else None


def password_problem(password: str, name: str) -> Optional[str]:
    if wrong := passwords.problem_with(password, "", min_length=MIN_PASSWORD):
        return wrong
    lower = password.casefold()
    if name.casefold() in lower or _letters(name) and _letters(name) in _letters(password):
        return "Don't use the admin's name in the password."
    return None


def _letters(text: str) -> str:
    return re.sub(r"[\W_]+", "", text.casefold())
