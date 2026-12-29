"""
config/settings.py
==================
Central configuration for PhishGuard Pro.

All values are read from environment variables so that nothing sensitive
is hard-coded.  Call `load_dotenv()` once at application start-up (done
in backend/app.py) and then import this module wherever a setting is needed.

Usage:
    from config.settings import settings
    print(settings.FLASK_PORT)
"""

import os
import re
from email.utils import parseaddr
from pathlib import Path
from dataclasses import dataclass, field

from dotenv import load_dotenv
from sqlalchemy.engine import URL

# ---------------------------------------------------------------------------
# Locate the project root (one level above this file) and load .env
# ---------------------------------------------------------------------------
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

# Environments in which development conveniences are allowed.  Anything else,
# including a missing, empty or misspelt value, is treated as production.
NON_PRODUCTION_ENVS: frozenset[str] = frozenset({"development", "testing"})

DEFAULT_SECRET_KEY: str = "dev-secret-change-in-production"

# Placeholder values that must never protect a production deployment.
INSECURE_SECRET_KEYS: frozenset[str] = frozenset({
    DEFAULT_SECRET_KEY,
    "change-me",
    "changeme",
    "secret",
    "your_secret_key_here",
})

# Shortest secret key that production accepts, in characters.
MIN_SECRET_KEY_LENGTH: int = 32

LINK_MODEL_CHOICES: frozenset[str] = frozenset({"auto", "2.1"})
SMTP_SECURITY_CHOICES: frozenset[str] = frozenset({"starttls", "tls"})
LINK_RULES_CHOICES: frozenset[str] = frozenset({"auto", "off", "preview"})
SIGN_UP_CHOICES: frozenset[str] = frozenset({"invite", "open"})
LOG_TO_FILE_CHOICES: frozenset[str] = frozenset({"on", "off"})

_TRUE_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})


class ConfigurationError(RuntimeError):
    """Raised when the application must not start with the current settings."""


# scheme://host or scheme://host:port, exactly as a browser sends it in the
# Origin header: no path, no trailing slash, no wildcard.
_ORIGIN_RE = re.compile(
    r"https?://(?:[a-z0-9_.-]+|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?", re.IGNORECASE
)


def _env_list(name: str) -> tuple[str, ...]:
    """Comma-separated values, without blanks."""
    return tuple(part.strip() for part in os.getenv(name, "").split(",") if part.strip())


def _is_sender(value: str) -> bool:
    """One email address, with or without a name in front of it."""
    address = parseaddr(value)[1]
    return bool(re.fullmatch(r"[^\s@<>,]+@[^\s@<>,]+", address)) and not re.search(r"[\r\n]", value)


def _is_address(value: str) -> bool:
    """One plain email address.  It goes into a mailto: link, so nothing else may be in it."""
    return len(value) <= 254 and bool(re.fullmatch(
        r"[A-Za-z0-9._+-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}", value)) and ".." not in value


def _env_bool(name: str) -> bool:
    """True only when the variable is explicitly set to a truthy word."""
    return os.getenv(name, "").strip().lower() in _TRUE_VALUES


# ---------------------------------------------------------------------------
# Settings dataclass — every attribute maps 1-to-1 to an env variable.
# ---------------------------------------------------------------------------
@dataclass
class Settings:

    # ── Flask ────────────────────────────────────────────────────────────────
    FLASK_ENV: str = field(
        default_factory=lambda: os.getenv("FLASK_ENV", "").strip().lower() or "production"
    )
    FLASK_SECRET_KEY: str = field(
        default_factory=lambda: os.getenv(
            "FLASK_SECRET_KEY", DEFAULT_SECRET_KEY
        ),
        repr=False,     # never print the key
    )
    FLASK_PORT: int = field(
        default_factory=lambda: int(os.getenv("FLASK_PORT", "5000"))
    )
    # Off unless explicitly enabled; refused in production
    FLASK_DEBUG: bool = field(default_factory=lambda: _env_bool("FLASK_DEBUG"))

    # ── PostgreSQL / Database ─────────────────────────────────────────────────
    DB_HOST: str = field(default_factory=lambda: os.getenv("DB_HOST", "localhost"))
    DB_PORT: int = field(default_factory=lambda: int(os.getenv("DB_PORT", "5432")))
    DB_NAME: str = field(default_factory=lambda: os.getenv("DB_NAME", "phishguard"))
    DB_USER: str = field(default_factory=lambda: os.getenv("DB_USER", "postgres"))
    DB_PASSWORD: str = field(
        default_factory=lambda: os.getenv("DB_PASSWORD", ""),
        repr=False,     # never print the password
    )

    @property
    def DATABASE_URL(self) -> URL:
        """SQLAlchemy URL; special characters in the DB_ values are safe."""
        return URL.create(
            "postgresql+psycopg2",
            username=self.DB_USER, password=self.DB_PASSWORD or None,
            host=self.DB_HOST, port=self.DB_PORT, database=self.DB_NAME,
        )

    # ── Model Paths ───────────────────────────────────────────────────────────
    XGBOOST_MODEL_PATH: Path = field(
        default_factory=lambda: PROJECT_ROOT
        / os.getenv("XGBOOST_MODEL_PATH", "models/xgboost_url_classifier.json")
    )
    # "auto": link model 3 if a committed record approves it, otherwise 2.1.
    # "2.1": always 2.1, for example to go back to it without changing any file.
    LINK_MODEL: str = field(
        default_factory=lambda: os.getenv("LINK_MODEL", "").strip().lower().removeprefix("v") or "auto"
    )
    # Rules for short links, lookalike names, company sites and shared places.
    # "auto": on if a committed record approves them.  "off": never on.
    # "preview": on without an approval, to look at them.  Refused in production.
    LINK_RULES: str = field(
        default_factory=lambda: os.getenv("LINK_RULES", "").strip().lower() or "auto"
    )
    DISTILBERT_MODEL_PATH: Path = field(
        default_factory=lambda: PROJECT_ROOT
        / os.getenv("DISTILBERT_MODEL_PATH", "models/message_model_v1")
    )
    DISTILBERT_BASE_MODEL: str = field(
        default_factory=lambda: str(
            # If the env var looks like a path (contains /), resolve it
            # relative to PROJECT_ROOT so it works from any working directory.
            PROJECT_ROOT / os.getenv("DISTILBERT_BASE_MODEL", "distilbert-base-uncased")
            if "/" in os.getenv("DISTILBERT_BASE_MODEL", "")
            else os.getenv("DISTILBERT_BASE_MODEL", "distilbert-base-uncased")
        )
    )

    # ── NLP / Similarity ──────────────────────────────────────────────────────
    # Cosine-similarity threshold above which a URL/text is flagged as phishing
    # based on semantic match with known phishing templates.
    SIMILARITY_THRESHOLD: float = field(
        default_factory=lambda: float(os.getenv("SIMILARITY_THRESHOLD", "0.8"))
    )
    # Maximum token length passed to DistilBERT (hard limit: 512)
    MAX_TOKEN_LENGTH: int = field(
        default_factory=lambda: int(os.getenv("MAX_TOKEN_LENGTH", "512"))
    )

    # ── URL Analysis ──────────────────────────────────────────────────────────
    # URLs longer than this are treated as a suspicious feature by the extractor
    MAX_URL_LENGTH: int = field(
        default_factory=lambda: int(os.getenv("MAX_URL_LENGTH", "2000"))
    )
    # Seconds before WHOIS / DNS / HTTP requests time out
    REQUEST_TIMEOUT: int = field(
        default_factory=lambda: int(os.getenv("REQUEST_TIMEOUT", "10"))
    )

    # ── Rate Limiting ─────────────────────────────────────────────────────────
    # Storage backend for counters, e.g. redis://localhost:6379/0.
    # In-memory counters are per process, so production refuses them.
    RATE_LIMIT_STORAGE_URI: str = field(
        default_factory=lambda: os.getenv("RATE_LIMIT_STORAGE_URI", "memory://").strip()
    )
    # Default requests per minute per token owner (APIConsumer.rate_limit_rpm wins)
    RATE_LIMIT_PER_MINUTE: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_MINUTE", "30"))
    )
    # Maximum requests per day per token owner
    RATE_LIMIT_PER_DAY: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_DAY", "500"))
    )
    # Failed authentication attempts allowed per client IP
    AUTH_FAILURE_LIMIT: str = field(
        default_factory=lambda: os.getenv("AUTH_FAILURE_LIMIT", "20 per minute").strip()
    )
    # Number of reverse proxies in front of the app whose X-Forwarded-For /
    # X-Forwarded-Proto entries can be trusted.  0 = use the socket address.
    TRUSTED_PROXY_COUNT: int = field(
        default_factory=lambda: int(os.getenv("TRUSTED_PROXY_COUNT", "0"))
    )

    # ── Cross-origin requests ─────────────────────────────────────────────────
    # Other websites whose pages may call the API from a browser.
    # Empty = none: no CORS headers are sent.
    CORS_ALLOWED_ORIGINS: tuple[str, ...] = field(
        default_factory=lambda: _env_list("CORS_ALLOWED_ORIGINS")
    )

    # ── Accounts and email ────────────────────────────────────────────────────
    # Address of this website, as people see it: https://tabbas.example.com
    # Links in emails start with it.  They never use the Host header of a request.
    SITE_URL: str = field(
        default_factory=lambda: os.getenv("SITE_URL", "").strip().rstrip("/")
    )
    # Sender of the emails, for example: Tabbas <hello@example.com>
    MAIL_FROM: str = field(default_factory=lambda: os.getenv("MAIL_FROM", "").strip())
    SMTP_HOST: str = field(default_factory=lambda: os.getenv("SMTP_HOST", "").strip())
    SMTP_PORT: int = field(default_factory=lambda: int(os.getenv("SMTP_PORT", "").strip() or "587"))
    SMTP_USER: str = field(default_factory=lambda: os.getenv("SMTP_USER", "").strip(), repr=False)
    SMTP_PASSWORD: str = field(
        default_factory=lambda: os.getenv("SMTP_PASSWORD", ""),
        repr=False,     # never print the password
    )
    # "starttls" (usually port 587) or "tls" (usually port 465).  Never without encryption.
    SMTP_SECURITY: str = field(
        default_factory=lambda: os.getenv("SMTP_SECURITY", "").strip().lower() or "starttls"
    )
    # Where people can write to us.  The pages show it.  Empty = they show no Contact.
    CONTACT_EMAIL: str = field(default_factory=lambda: os.getenv("CONTACT_EMAIL", "").strip())
    # Outside production nothing is sent: each email is saved as a file here.
    MAIL_FOLDER: Path = field(
        default_factory=lambda: PROJECT_ROOT / (os.getenv("MAIL_FOLDER", "").strip() or "dev_emails")
    )

    # Who may create an account.  "invite": only with an invitation from the admin site.
    # "open": everybody.  Missing = "invite" in production and "open" elsewhere, see __post_init__.
    SIGN_UP: str = field(default_factory=lambda: os.getenv("SIGN_UP", "").strip().lower())

    def __post_init__(self) -> None:
        if not self.SIGN_UP:
            self.SIGN_UP = "invite" if self.is_production else "open"

    @property
    def site_origin(self) -> str:
        """SITE_URL, or this computer during development."""
        return self.SITE_URL or f"http://127.0.0.1:{self.FLASK_PORT}"

    # ── Geolocation ───────────────────────────────────────────────────────────
    # Path to a local GeoLite2-Country file.  Empty = the country stays blank.
    GEOLITE2_DB_PATH: str = field(
        default_factory=lambda: os.getenv("GEOLITE2_DB_PATH", "").strip()
    )

    # ── Logging ───────────────────────────────────────────────────────────────
    LOG_LEVEL: str = field(
        default_factory=lambda: os.getenv("LOG_LEVEL", "INFO").upper()
    )
    LOG_FORMAT: str = field(
        default_factory=lambda: os.getenv(
            "LOG_FORMAT",
            "[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s",
        )
    )
    # "off": to the console only, for a server that keeps the console output itself
    # and where the app may not write into its own folder.
    LOG_TO_FILE: str = field(
        default_factory=lambda: os.getenv("LOG_TO_FILE", "").strip().lower() or "on"
    )

    # ── Data Paths ────────────────────────────────────────────────────────────
    DATA_RAW_DIR: Path = field(
        default_factory=lambda: PROJECT_ROOT / "data" / "raw"
    )
    DATA_PROCESSED_DIR: Path = field(
        default_factory=lambda: PROJECT_ROOT / "data" / "processed"
    )
    EMBEDDINGS_DIR: Path = field(
        default_factory=lambda: PROJECT_ROOT / "data" / "embeddings"
    )

    # ── Start-up checks ───────────────────────────────────────────────────────
    @property
    def is_production(self) -> bool:
        """True for every environment that is not explicitly non-production."""
        return self.FLASK_ENV not in NON_PRODUCTION_ENVS

    def validate(self) -> None:
        """
        Refuse unsafe or meaningless settings before the app starts.

        Raises:
            ConfigurationError: With every problem found.  Secret values are
                                never included in the message.
        """
        problems: list[str] = []

        if self.TRUSTED_PROXY_COUNT < 0:
            problems.append("TRUSTED_PROXY_COUNT must be 0 or more.")
        if self.RATE_LIMIT_PER_MINUTE < 1 or self.RATE_LIMIT_PER_DAY < 1:
            problems.append("RATE_LIMIT_PER_MINUTE and RATE_LIMIT_PER_DAY must be 1 or more.")

        if self.LINK_MODEL not in LINK_MODEL_CHOICES:
            problems.append("LINK_MODEL must be 'auto' or '2.1'.")
        if self.LINK_RULES not in LINK_RULES_CHOICES:
            problems.append("LINK_RULES must be 'auto', 'off' or 'preview'.")
        if self.SIGN_UP not in SIGN_UP_CHOICES:
            problems.append("SIGN_UP must be 'invite' or 'open'.")
        if self.LOG_TO_FILE not in LOG_TO_FILE_CHOICES:
            problems.append("LOG_TO_FILE must be 'on' or 'off'.")

        for origin in self.CORS_ALLOWED_ORIGINS:
            if origin != "*" and not _ORIGIN_RE.fullmatch(origin):
                problems.append(
                    f"CORS_ALLOWED_ORIGINS entry {origin!r} must look like "
                    "https://example.com (no path or trailing slash)."
                )

        if self.SITE_URL and not _ORIGIN_RE.fullmatch(self.SITE_URL):
            problems.append("SITE_URL must look like https://tabbas.example.com (no path).")
        if self.SMTP_SECURITY not in SMTP_SECURITY_CHOICES:
            problems.append("SMTP_SECURITY must be 'starttls' or 'tls'.")
        if bool(self.SMTP_USER) != bool(self.SMTP_PASSWORD):
            problems.append("SMTP_USER and SMTP_PASSWORD must be set together or not at all.")
        if self.MAIL_FROM and not _is_sender(self.MAIL_FROM):
            problems.append("MAIL_FROM must be one email address, such as Tabbas <hello@example.com>.")
        if self.CONTACT_EMAIL and not _is_address(self.CONTACT_EMAIL):
            problems.append("CONTACT_EMAIL must be one email address and nothing else, such as hello@example.com.")

        if self.is_production:
            if not self.CONTACT_EMAIL:
                problems.append("CONTACT_EMAIL must be set, so that people can reach you.")
            if not self.SITE_URL.lower().startswith("https://"):
                problems.append("SITE_URL must be the https address of this website.")
            for name in ("MAIL_FROM", "SMTP_HOST"):
                if not getattr(self, name):
                    problems.append(f"{name} must be set, so that emails can be sent.")
            if "*" in self.CORS_ALLOWED_ORIGINS:
                problems.append("CORS_ALLOWED_ORIGINS must list exact origins, not '*'.")
            key = (self.FLASK_SECRET_KEY or "").strip()
            if not key or key.lower() in INSECURE_SECRET_KEYS:
                problems.append("FLASK_SECRET_KEY must be set to a private random value.")
            elif len(key) < MIN_SECRET_KEY_LENGTH:
                problems.append(
                    f"FLASK_SECRET_KEY must have at least {MIN_SECRET_KEY_LENGTH} characters."
                )
            uri = (self.RATE_LIMIT_STORAGE_URI or "").strip().lower()
            if not uri or uri.startswith(("memory", "async+memory")):
                problems.append(
                    "RATE_LIMIT_STORAGE_URI must name a shared store such as Redis, "
                    "not in-memory storage."
                )
            if self.LINK_RULES == "preview":
                problems.append("LINK_RULES must not be 'preview': these rules are not approved.")
            if self.FLASK_DEBUG:
                problems.append("FLASK_DEBUG must be off.")
            if problems:
                problems.append("For local development, set FLASK_ENV=development.")

        if problems:
            raise ConfigurationError(
                f"Refusing to start (FLASK_ENV={self.FLASK_ENV!r}): " + " ".join(problems)
            )


# ---------------------------------------------------------------------------
# Single shared instance — import this everywhere.
# ---------------------------------------------------------------------------
settings = Settings()

