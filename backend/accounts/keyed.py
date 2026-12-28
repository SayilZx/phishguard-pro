"""
backend/accounts/keyed.py
=========================
Random secrets and keyed hashes.

A session id, a link code or a browser id is random and long, so a plain SHA-256 of it
cannot be turned back.  An email address can be guessed, so wherever it has to be
remembered outside the database it is hashed together with the app's secret key.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from config.settings import settings

SECRET_BYTES = 32


def new_secret() -> str:
    return secrets.token_urlsafe(SECRET_BYTES)


def digest(secret: str) -> str:
    """What the database holds instead of the secret itself."""
    return hashlib.sha256(secret.encode("utf-8", "surrogatepass")).hexdigest()


def keyed_hash(purpose: str, value: str) -> str:
    """HMAC-SHA256.  ``purpose`` keeps hashes for different uses apart."""
    message = f"{purpose}\n{value}".encode("utf-8", "surrogatepass")
    return hmac.new(settings.FLASK_SECRET_KEY.encode("utf-8"), message, hashlib.sha256).hexdigest()


def is_same(left: str, right: str) -> bool:
    """Compare without telling by the time it takes how much was right."""
    return hmac.compare_digest(left.encode("utf-8", "surrogatepass"), right.encode("utf-8", "surrogatepass"))
