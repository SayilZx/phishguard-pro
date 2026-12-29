"""
The admin site writes to logs/admin.log and never to the log of the public app.  With
LOG_TO_FILE=off there is no file.

backend/utils/logger.py leaves a logger alone that has handlers already, so this has to run
before anything from backend is imported.
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path

from config.settings import settings

LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "admin.log"
MAX_BYTES, BACKUPS = 5 * 1024 * 1024, 3


def set_up(on_screen: bool = True) -> None:
    logger = logging.getLogger("phishguard")
    if logger.handlers:
        return
    level = getattr(logging, settings.LOG_LEVEL, logging.INFO)
    logger.setLevel(level)
    logger.propagate = False
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)] if on_screen else []
    if settings.LOG_TO_FILE != "off":
        try:
            LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
            handlers.append(logging.handlers.RotatingFileHandler(
                LOG_FILE, maxBytes=MAX_BYTES, backupCount=BACKUPS, encoding="utf-8"))
        except OSError:
            print(f"Could not open the log file {LOG_FILE}.", file=sys.stderr)
    for handler in handlers or [logging.NullHandler()]:
        handler.setFormatter(logging.Formatter(settings.LOG_FORMAT, datefmt="%Y-%m-%d %H:%M:%S"))
        logger.addHandler(handler)
