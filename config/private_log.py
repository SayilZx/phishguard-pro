"""
config/private_log.py
=====================
Keeps what people send out of the output of a server: links, messages, email addresses, codes.

The app's own log lines are written with care.  This is for everything else that prints on its
own: libraries, warnings, errors in threads, and gunicorn, which quotes the first line of a
request that it can't read.  backend/wsgi.py, admin/wsgi.py and the two gunicorn files call it.

Standard library only and no settings, because it has to come before every other import.
"""

from __future__ import annotations

import logging
import sys
import threading
import warnings
from pathlib import Path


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


class _TypeAndPlace(logging.Formatter):
    """Who wrote a line, where, and the type of the error: never the words, they may quote somebody."""

    def __init__(self) -> None:
        super().__init__("[%(asctime)s] [%(levelname)s] [%(name)s] A message from %(filename)s:%(lineno)d%(error)s",
                         datefmt="%Y-%m-%d %H:%M:%S")

    def format(self, record: logging.LogRecord) -> str:
        error = record.exc_info[1] if isinstance(record.exc_info, tuple) else None
        values = {**record.__dict__, "error": f": {describe_exception(error)}" if error else "",
                  "asctime": self.formatTime(record, self.datefmt)}
        return self._fmt % values


def _say(text: str) -> None:
    """Never fails: this runs where nobody could catch it."""
    try:
        print(text, file=sys.stderr, flush=True)
    except Exception:  # noqa: BLE001
        pass


def set_up() -> None:
    """Replace every way in which Python prints the words of an error.  Twice is fine."""
    root = logging.getLogger()
    if not any(isinstance(handler.formatter, _TypeAndPlace) for handler in root.handlers):
        handler = logging.StreamHandler()
        handler.setLevel(logging.WARNING)
        handler.setFormatter(_TypeAndPlace())
        root.addHandler(handler)
    # Otherwise a log line that can't be written is printed with everything that belongs in it
    logging.raiseExceptions = False

    def in_thread(failed) -> None:
        if failed.exc_value is not None and failed.exc_type is not SystemExit:
            _say(f"Error in a thread: {describe_exception(failed.exc_value)}")

    def unraisable(failed) -> None:
        if failed.exc_value is not None:
            _say(f"Error that could not be raised: {describe_exception(failed.exc_value)}")

    def show_warning(message, category, filename, lineno, file=None, line=None) -> None:
        _say(f"{category.__name__} at {Path(filename).name}:{lineno}")

    threading.excepthook = in_thread
    sys.unraisablehook = unraisable
    warnings.showwarning = show_warning


# What gunicorn says about itself: starting, stopping, process numbers, the socket
_ABOUT_ITSELF = frozenset({
    "Starting gunicorn %s", "Listening at: %s (%s)", "Listening at: %s", "Using worker: %s",
    "Booting worker with pid: %s", "Worker exiting (pid: %s)", "Shutting down: %s", "Reason: %s",
    "Hang up: %s", "Quick shutdown requested", "Parent changed, shutting down: %s",
    "WORKER TIMEOUT (pid:%s)", "Worker (pid:%s) exited with code %s.", "Worker (pid:%s) was sent %s!",
    "Worker (pid:%s) was sent %s! Perhaps out of memory?",
    "Connection in use: %s", "Invalid address: %s", "Can't connect to %s",
})


class GunicornFilter(logging.Filter):
    """Lets gunicorn talk about itself, and shortens every line that may quote a request."""

    def filter(self, record: logging.LogRecord) -> bool:
        error = record.exc_info[1] if isinstance(record.exc_info, tuple) else None
        words = str(record.msg)
        if words not in _ABOUT_ITSELF:
            if words.startswith("Invalid request from "):
                words = "A request that is not valid HTTP was refused."
            elif words.startswith("Error handling request"):
                words = "A request failed outside the app."
            elif words == "Exception in worker process":
                words = "The worker process failed."
            else:
                words = "Another message of gunicorn, left out because it may quote a request."
            record.msg, record.args = words, ()
        if error is not None:
            record.msg = f"{record.getMessage()} {describe_exception(error)}"
            record.args = ()
        record.exc_info = record.exc_text = record.stack_info = None
        return True


def shorten_gunicorn() -> None:
    """For the gunicorn files.  They are read again at a reload, which must not add a second filter."""
    logger = logging.getLogger("gunicorn.error")
    if not any(isinstance(known, GunicornFilter) for known in logger.filters):
        logger.addFilter(GunicornFilter())
