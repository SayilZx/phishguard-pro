"""Email addresses: one spelling for each, and nothing that could add a line to an email."""

from __future__ import annotations

import re
from typing import Optional

MAX_LENGTH = 254

_LOCAL = r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_ADDRESS_RE = re.compile(rf"(?=[^@]{{1,64}}@){_LOCAL}@{_LABEL}(?:\.{_LABEL})+")


def normalise(value: str) -> Optional[str]:
    """The address in lower case and without spaces around it, or None if it is not one."""
    address = value.strip().lower()
    return address if len(address) <= MAX_LENGTH and _ADDRESS_RE.fullmatch(address) else None
