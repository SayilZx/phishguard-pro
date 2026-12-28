"""
admin/codes.py
==============
Codes from an authenticator app (RFC 6238), recovery codes, and how both are stored.

An authenticator secret has to be read again to check a code, so it is encrypted: AES-256-GCM
with a key derived from ADMIN_CODE_KEY, and bound to its admin.  A copy of the database alone
gives nobody a code, and a secret that is moved to another admin cannot be read.
Recovery codes are stored as keyed hashes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from typing import NamedTuple, Optional
from urllib.parse import quote, urlencode

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from admin.models import TOTP, AdminAuthenticator, AdminRecoveryCode
from admin.settings import admin_settings
from backend.accounts.errors import Unavailable

STEP_SECONDS = 30
STEPS_EITHER_WAY = 1
DIGITS = 6
SECRET_BYTES = 20
NONCE_BYTES = 12
RECOVERY_CODES = 10

_APP_CODE_RE = re.compile(r"[0-9]{6}")
_RECOVERY_CODE_RE = re.compile(r"[A-Z2-7]{16}")


def _derive(purpose: str, *more: str) -> bytes:
    """HMAC-SHA256 keeps the uses of ADMIN_CODE_KEY apart."""
    return hmac.new(admin_settings.code_key, "\n".join((purpose, *more)).encode(), hashlib.sha256).digest()


# --- Authenticator secrets --------------------------------------------------------

def new_secret() -> bytes:
    return secrets.token_bytes(SECRET_BYTES)


def _bound_to(admin_id: int, kind: str) -> bytes:
    return f"admin:{admin_id}:{kind}".encode()


def encrypt(secret: bytes, admin_id: int, kind: str = TOTP) -> str:
    nonce = os.urandom(NONCE_BYTES)
    sealed = AESGCM(_derive("authenticator-secret")).encrypt(nonce, secret, _bound_to(admin_id, kind))
    return base64.b64encode(nonce + sealed).decode()


def decrypt(stored: str, admin_id: int, kind: str = TOTP) -> bytes:
    """
    Raises:
        Unavailable: If ADMIN_CODE_KEY is not the one it was encrypted with, or it was changed.
    """
    try:
        data = base64.b64decode(stored, validate=True)
        return AESGCM(_derive("authenticator-secret")).decrypt(
            data[:NONCE_BYTES], data[NONCE_BYTES:], _bound_to(admin_id, kind))
    except (InvalidTag, ValueError):
        raise Unavailable("An authenticator secret cannot be read. Is ADMIN_CODE_KEY the right one?") from None


def typed_key(secret: bytes) -> str:
    """The secret as an authenticator app takes it by hand, in groups."""
    return _in_groups(base64.b32encode(secret).decode(), " ")


def setup_link(secret: bytes, name: str, issuer: str) -> str:
    """What the QR code says."""
    values = {"secret": base64.b32encode(secret).decode(), "issuer": issuer, "algorithm": "SHA1",
              "digits": DIGITS, "period": STEP_SECONDS}
    return f"otpauth://totp/{quote(issuer)}:{quote(name)}?{urlencode(values, quote_via=quote)}"


def _in_groups(text: str, between: str) -> str:
    return between.join(text[i:i + 4] for i in range(0, len(text), 4))


# --- Codes ------------------------------------------------------------------------

def step_now() -> int:
    return int(time.time() // STEP_SECONDS)


def code_at(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    start = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** DIGITS).zfill(DIGITS)


def matching_step(secret: bytes, code: str) -> Optional[int]:
    """
    The time step that a code belongs to.  The newest one if there are two, so that using it
    up uses up the code for both.
    """
    found, now = None, step_now()
    for step in range(now - STEPS_EITHER_WAY, now + STEPS_EITHER_WAY + 1):
        if hmac.compare_digest(code_at(secret, step).encode(), code.encode()):
            found = step
    return found


def new_recovery_codes() -> list[str]:
    return [_in_groups(base64.b32encode(secrets.token_bytes(10)).decode(), "-") for _ in range(RECOVERY_CODES)]


def recovery_hash(admin_id: int, code: str) -> str:
    return _derive("recovery-code", str(admin_id), plain(code)).hex()


def plain(typed: str) -> str:
    """Spaces and dashes only make a code easier to read."""
    return re.sub(r"[\s-]+", "", typed).upper()


class Used(NamedTuple):
    """A code that was right and is used up now."""

    is_recovery: bool
    left: int           # recovery codes that still work


_NOBODYS_SECRET = b"nobody has this one!"


def use(session: Session, admin_id: int, typed: str, allow_recovery: bool) -> Optional[Used]:
    """
    Use up a code, or None if it is not right.  Lock the admin first.

    The same statements run in every case, also for ``admin_id`` 0, which nobody has.  Each
    code is used up by one UPDATE, so of several requests only one gets it.
    """
    code = plain(typed)
    app_code = code if _APP_CODE_RE.fullmatch(code) else ""
    recovery = code if allow_recovery and _RECOVERY_CODE_RE.fullmatch(code) else ""

    row = session.execute(select(AdminAuthenticator.id, AdminAuthenticator.secret_encrypted).where(
        AdminAuthenticator.admin_id == admin_id, AdminAuthenticator.kind == TOTP)).first()
    secret = decrypt(row.secret_encrypted, admin_id) if row else _NOBODYS_SECRET
    step = matching_step(secret, app_code)
    is_app = session.execute(
        update(AdminAuthenticator)
        .where(AdminAuthenticator.id == (row.id if row and step is not None else 0),
               AdminAuthenticator.last_step < (step or 0))
        .values(last_step=step or 0).execution_options(synchronize_session=False)).rowcount == 1
    is_recovery = session.execute(
        update(AdminRecoveryCode)
        .where(AdminRecoveryCode.admin_id == (admin_id if recovery else 0),
               AdminRecoveryCode.code_hash == recovery_hash(admin_id, recovery),
               AdminRecoveryCode.used_at.is_(None))
        .values(used_at=func.now()).execution_options(synchronize_session=False)).rowcount == 1
    left = session.scalar(select(func.count(AdminRecoveryCode.id)).where(
        AdminRecoveryCode.admin_id == admin_id, AdminRecoveryCode.used_at.is_(None)))
    return Used(is_recovery, left) if is_app or is_recovery else None
