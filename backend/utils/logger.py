"""
backend/utils/logger.py
=======================
App-wide structured logger for PhishGuard Pro.

Every module obtains its own child logger with a single import:

    from backend.utils.logger import get_logger
    log = get_logger(__name__)

    log.info("URL scan started", extra={"url": url})
    log.warning("WHOIS lookup timed out")
    log.error("Model file not found", exc_info=True)

The root 'phishguard' logger is configured once by _setup_logger() the first
time this module is imported.  Subsequent calls to get_logger() return
child loggers that inherit the root handler configuration automatically.

Handlers
--------
  Console  — StreamHandler → sys.stdout, coloured level labels in dev mode
  File     — RotatingFileHandler → logs/app.log
               max 5 MB per file, keeps last 3 rotated files
               not with LOG_TO_FILE=off, for a server whose journal keeps the console

Log format
----------
  [2024-10-01 14:23:01,123] [INFO ] [backend.api.routes] Scan request received
"""

import logging
import logging.handlers
import sys
from pathlib import Path

from config.settings import settings

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
ROOT_LOGGER_NAME = "phishguard"
LOG_FILE_PATH: Path = Path(__file__).resolve().parent.parent.parent / "logs" / "app.log"
LOG_MAX_BYTES: int = 5 * 1024 * 1024   # 5 MB per log file
LOG_BACKUP_COUNT: int = 3               # keep app.log, app.log.1, app.log.2

# ---------------------------------------------------------------------------
# ANSI colour codes for console output (only applied in development)
# ---------------------------------------------------------------------------
_LEVEL_COLOURS: dict[int, str] = {
    logging.DEBUG:    "\033[36m",   # cyan
    logging.INFO:     "\033[32m",   # green
    logging.WARNING:  "\033[33m",   # yellow
    logging.ERROR:    "\033[31m",   # red
    logging.CRITICAL: "\033[35m",   # magenta
}
_RESET = "\033[0m"


class _ColouredFormatter(logging.Formatter):
    """Formatter that adds ANSI colour to the log level name on console output."""

    def format(self, record: logging.LogRecord) -> str:
        colour = _LEVEL_COLOURS.get(record.levelno, "")
        record.levelname = f"{colour}{record.levelname:<8}{_RESET}"
        return super().format(record)


# ---------------------------------------------------------------------------
# One-time logger setup
# ---------------------------------------------------------------------------
def _setup_logger() -> logging.Logger:
    """
    Configure the root 'phishguard' logger with a console handler and a
    rotating file handler.  Called exactly once when this module is imported.
    """
    logger = logging.getLogger(ROOT_LOGGER_NAME)

    # Guard: if handlers already attached (e.g. during testing) do not duplicate
    if logger.handlers:
        return logger

    logger.setLevel(getattr(logging, settings.LOG_LEVEL, logging.INFO))
    # Prevent log records from bubbling up to the default root logger
    logger.propagate = False

    plain_formatter = logging.Formatter(
        fmt=settings.LOG_FORMAT,
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # ── Console handler ──────────────────────────────────────────────────────
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(getattr(logging, settings.LOG_LEVEL, logging.INFO))

    if settings.FLASK_DEBUG:
        # Coloured output helps during development
        console_handler.setFormatter(
            _ColouredFormatter(
                fmt=settings.LOG_FORMAT,
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
    else:
        console_handler.setFormatter(plain_formatter)

    logger.addHandler(console_handler)

    if settings.LOG_TO_FILE == "off":
        return logger

    # ── Rotating file handler ────────────────────────────────────────────────
    try:
        LOG_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            filename=LOG_FILE_PATH,
            maxBytes=LOG_MAX_BYTES,
            backupCount=LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setLevel(logging.DEBUG)  # capture everything in the file
        file_handler.setFormatter(plain_formatter)
        logger.addHandler(file_handler)
        logger.debug("File logging active → %s", LOG_FILE_PATH)
    except OSError as exc:
        # Non-fatal: fall back to console-only if the log file can't be created
        logger.warning("Could not open log file %s: %s — console only", LOG_FILE_PATH, exc)

    return logger


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
# Initialise the root logger immediately on import
_root_logger: logging.Logger = _setup_logger()


def get_logger(name: str) -> logging.Logger:
    """
    Return a named child logger parented to the 'phishguard' root logger.

    Args:
        name: Typically pass __name__ so log lines show the calling module.

    Returns:
        A configured logging.Logger instance.

    Example:
        from backend.utils.logger import get_logger
        log = get_logger(__name__)
        log.info("Ready.")
    """
    # Prefix non-phishguard names so all project loggers share the root config
    if not name.startswith(ROOT_LOGGER_NAME):
        full_name = f"{ROOT_LOGGER_NAME}.{name}"
    else:
        full_name = name
    return logging.getLogger(full_name)


def describe_exception(exc: BaseException) -> str:
    """
    Describe an exception by type and origin, leaving out its message.

    Exception messages and tracebacks can quote user input (submitted text,
    database parameters), so request handling code logs this instead.

    Example:
        "ValueError at classifier.py:120"
    """
    description = type(exc).__name__
    sqlstate = getattr(getattr(exc, "orig", None), "pgcode", None)
    if sqlstate:
        description += f" (SQLSTATE {sqlstate})"
    tb = exc.__traceback__
    if tb is None:
        return description
    while tb.tb_next is not None:
        tb = tb.tb_next
    return f"{description} at {Path(tb.tb_frame.f_code.co_filename).name}:{tb.tb_lineno}"


def set_log_level(level: str) -> None:
    """
    Dynamically change the log level at runtime without restarting.

    Args:
        level: One of 'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'.

    Example:
        from backend.utils.logger import set_log_level
        set_log_level("DEBUG")   # enable verbose output temporarily
    """
    numeric = getattr(logging, level.upper(), None)
    if numeric is None:
        _root_logger.warning("Unknown log level '%s' — ignored.", level)
        return
    _root_logger.setLevel(numeric)
    for handler in _root_logger.handlers:
        handler.setLevel(numeric)
    _root_logger.info("Log level changed to %s.", level.upper())
