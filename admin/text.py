"""Filters for the templates.  They return plain text, so the templates still escape it."""

from __future__ import annotations

import unicodedata
from datetime import date, datetime, timezone
from typing import Optional

# Letters and marks that take no room, or look like a space, although their category says otherwise
_BLANK = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0, *range(0x180B, 0x1810),
          *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)}
_MONTHS = ("January February March April May June July August September October November December").split()


def _is_visible(character: str) -> bool:
    if character == " ":
        return True
    return unicodedata.category(character)[0] not in "CZ" and ord(character) not in _BLANK


def visible(text: Optional[object]) -> str:
    """
    Every character that cannot be seen, or that turns the direction of the text, as a mark:
    "a\\u202eb" becomes "a[U+202E]b".
    """
    return "".join(character if _is_visible(character) else f"[U+{ord(character):04X}]"
                   for character in str("" if text is None else text))


def day(value: Optional[date]) -> str:
    """28 December 2026"""
    if value is None:
        return ""
    if isinstance(value, datetime):
        value = _in_utc(value)
    return f"{value.day} {_MONTHS[value.month - 1]} {value.year}"


def when(value: Optional[datetime]) -> str:
    """28 December 2026, 14:05 UTC"""
    return "" if value is None else f"{day(value)}, {_in_utc(value):%H:%M} UTC"


def _in_utc(value: datetime) -> datetime:
    return value.astimezone(timezone.utc) if value.tzinfo else value
