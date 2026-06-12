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
from pathlib import Path
from dataclasses import dataclass, field

from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Locate the project root (one level above this file) and load .env
# ---------------------------------------------------------------------------
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


# ---------------------------------------------------------------------------
# Settings dataclass — every attribute maps 1-to-1 to an env variable.
# ---------------------------------------------------------------------------
@dataclass
class Settings:

    # ── Flask ────────────────────────────────────────────────────────────────
    FLASK_ENV: str = field(
        default_factory=lambda: os.getenv("FLASK_ENV", "development")
    )
    FLASK_SECRET_KEY: str = field(
        default_factory=lambda: os.getenv(
            "FLASK_SECRET_KEY", "dev-secret-change-in-production"
        )
    )
    FLASK_PORT: int = field(
        default_factory=lambda: int(os.getenv("FLASK_PORT", "5000"))
    )
    FLASK_DEBUG: bool = field(
        default_factory=lambda: os.getenv("FLASK_ENV", "development") == "development"
    )

    # ── PostgreSQL / Database ─────────────────────────────────────────────────
    DB_HOST: str = field(default_factory=lambda: os.getenv("DB_HOST", "localhost"))
    DB_PORT: int = field(default_factory=lambda: int(os.getenv("DB_PORT", "5432")))
    DB_NAME: str = field(default_factory=lambda: os.getenv("DB_NAME", "phishguard"))
    DB_USER: str = field(default_factory=lambda: os.getenv("DB_USER", "postgres"))
    DB_PASSWORD: str = field(default_factory=lambda: os.getenv("DB_PASSWORD", ""))

    @property
    def DATABASE_URL(self) -> str:
        """Full SQLAlchemy connection string built from individual DB_ vars."""
        return (
            f"postgresql+psycopg2://{self.DB_USER}:{self.DB_PASSWORD}"
            f"@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}"
        )

    # ── Model Paths ───────────────────────────────────────────────────────────
    XGBOOST_MODEL_PATH: Path = field(
        default_factory=lambda: PROJECT_ROOT
        / os.getenv("XGBOOST_MODEL_PATH", "models/xgboost_url_classifier.json")
    )
    DISTILBERT_MODEL_PATH: Path = field(
        default_factory=lambda: PROJECT_ROOT
        / os.getenv("DISTILBERT_MODEL_PATH", "models/distilbert_phishing")
    )
    # HuggingFace model name (downloaded on first use if not cached locally)
    SENTENCE_MODEL_NAME: str = field(
        default_factory=lambda: os.getenv(
            "SENTENCE_MODEL_NAME", "all-MiniLM-L6-v2"
        )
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
    # Maximum API requests allowed per minute per IP address
    RATE_LIMIT_PER_MINUTE: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_MINUTE", "30"))
    )
    # Maximum API requests allowed per day per IP address
    RATE_LIMIT_PER_DAY: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_DAY", "500"))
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


# ---------------------------------------------------------------------------
# Single shared instance — import this everywhere.
# ---------------------------------------------------------------------------
settings = Settings()

