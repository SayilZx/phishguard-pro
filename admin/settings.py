"""
admin/settings.py
=================
Settings of the admin site.  They are apart from config/settings.py, so that the public app
does not even know their names.

Two keys are needed.  ADMIN_SECRET_KEY protects forms, ADMIN_CODE_KEY the authenticator
secrets and recovery codes in the database.  Without ADMIN_CODE_KEY nobody can sign in any
more, so it must be kept as carefully as a backup.

Development and tests may leave both out.  Then random keys are made once and saved in
.admin_keys.json, so that the site and scripts/admin_accounts.py use the same ones.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from config.settings import (
    _ORIGIN_RE, INSECURE_SECRET_KEYS, MIN_SECRET_KEY_LENGTH, ConfigurationError, settings,
)

KEYS_FILE = Path(__file__).resolve().parent.parent / ".admin_keys.json"
KEY_NAMES = ("ADMIN_SECRET_KEY", "ADMIN_CODE_KEY")
MIN_DIFFERENT = 8           # a key such as "aaaa..." is long and still a placeholder


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, "").strip() or default


@dataclass
class AdminSettings:
    # 127.0.0.1 only, see admin/app.py
    ADMIN_PORT: int = field(default_factory=lambda: int(_env("ADMIN_PORT", "5002")))
    ADMIN_SECRET_KEY: str = field(default_factory=lambda: _env("ADMIN_SECRET_KEY"), repr=False)
    ADMIN_CODE_KEY: str = field(default_factory=lambda: _env("ADMIN_CODE_KEY"), repr=False)
    # Address of the admin site, as the browser shows it.  Used in production only.
    ADMIN_SITE_URL: str = field(default_factory=lambda: _env("ADMIN_SITE_URL").rstrip("/"))
    # Reverse proxies in front of the admin site.  Apart from TRUSTED_PROXY_COUNT, because
    # the way to this site is usually another one.
    ADMIN_TRUSTED_PROXY_COUNT: int = field(
        default_factory=lambda: int(_env("ADMIN_TRUSTED_PROXY_COUNT", "0")))

    @property
    def form_key(self) -> bytes:
        return self._key("ADMIN_SECRET_KEY")

    @property
    def code_key(self) -> bytes:
        return self._key("ADMIN_CODE_KEY")

    def _key(self, name: str) -> bytes:
        value = getattr(self, name)
        if not value:
            if settings.is_production:
                raise ConfigurationError(f"{name} must be set.")
            value = _saved_keys()[name]
        return value.encode("utf-8")

    def validate(self) -> None:
        """
        Refuse unsafe settings before anything starts.

        Raises:
            ConfigurationError: Names the settings and never shows a key.
        """
        settings.validate()
        problems: list[str] = []
        if not 1 <= self.ADMIN_PORT <= 65535 or self.ADMIN_PORT == settings.FLASK_PORT:
            problems.append("ADMIN_PORT must be a port of its own, from 1 to 65535.")
        if self.ADMIN_TRUSTED_PROXY_COUNT < 0:
            problems.append("ADMIN_TRUSTED_PROXY_COUNT must be 0 or more.")
        if settings.is_production:
            problems += self._production_problems()
        if problems:
            raise ConfigurationError(
                f"Refusing to start the admin site (FLASK_ENV={settings.FLASK_ENV!r}): " + " ".join(problems))

    def _production_problems(self) -> list[str]:
        problems = []
        for name in KEY_NAMES:
            key = getattr(self, name)
            if len(key) < MIN_SECRET_KEY_LENGTH:
                problems.append(f"{name} must have at least {MIN_SECRET_KEY_LENGTH} characters.")
            elif key.lower() in INSECURE_SECRET_KEYS or len(set(key)) < MIN_DIFFERENT:
                problems.append(f"{name} must be a private random value.")
        if len({self.ADMIN_SECRET_KEY, self.ADMIN_CODE_KEY, settings.FLASK_SECRET_KEY.strip()}) < 3:
            problems.append("ADMIN_SECRET_KEY, ADMIN_CODE_KEY and FLASK_SECRET_KEY must all be different.")
        if not self.ADMIN_SITE_URL.lower().startswith("https://") or not _is_origin(self.ADMIN_SITE_URL):
            problems.append("ADMIN_SITE_URL must look like https://admin.example.com (no path).")
        elif _host(self.ADMIN_SITE_URL) == _host(settings.SITE_URL):
            # Cookies do not care about the port, so another port is not enough
            problems.append("ADMIN_SITE_URL must have another host than SITE_URL.")
        return problems


def _is_origin(address: str) -> bool:
    try:
        return bool(_ORIGIN_RE.fullmatch(address)) and urlsplit(address).port != 0
    except ValueError:
        return False


def _host(address: str) -> str:
    return (urlsplit(address).hostname or "").rstrip(".")


def _saved_keys() -> dict[str, str]:
    """The keys of this computer.  Made on first use, never in production."""
    if not KEYS_FILE.exists():
        _make_keys()
    problem = f"{KEYS_FILE.name} cannot be used. Restore it, or delete it and set up every admin again."
    try:
        os.chmod(KEYS_FILE, 0o600)
        keys = json.loads(KEYS_FILE.read_text(encoding="utf-8"))
        usable = all(isinstance(keys[name], str) and len(keys[name]) >= MIN_SECRET_KEY_LENGTH
                     for name in KEY_NAMES)
    except (OSError, ValueError, KeyError, TypeError):
        raise ConfigurationError(problem) from None
    if not usable:
        raise ConfigurationError(problem)
    return keys


def _make_keys() -> None:
    """The file appears complete or not at all, and one that is there is never replaced."""
    new = KEYS_FILE.with_name(f"{KEYS_FILE.name}.{secrets.token_hex(8)}")
    try:
        with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
            json.dump({name: secrets.token_hex(32) for name in KEY_NAMES}, file)
        os.link(new, KEYS_FILE)
    except FileExistsError:
        pass        # another process was faster: its keys count
    finally:
        new.unlink(missing_ok=True)


admin_settings = AdminSettings()
