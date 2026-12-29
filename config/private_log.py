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


# The same words as describe_exception() in backend/utils/logger.py, and a test compares the two.
# It can't come from there, because that file reads the settings.  And that file can't take it from
# here, because everything it imports would then belong to the files that a score depends on.
def _describe(exc: BaseException) -> str:
    """The type of an error and where it happened, without its message, which can quote somebody."""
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


def _with_reason(exc: BaseException) -> str:
    """The same, but for refused settings also why.  Those words are ours: names of settings, never a secret."""
    kind = type(exc)
    if (kind.__module__, kind.__name__) == ("config.settings", "ConfigurationError"):
        return f"{_describe(exc)}: {exc}"
    return _describe(exc)


class _TypeAndPlace(logging.Formatter):
    """Who wrote a line, where, and the type of the error: never the words, they may quote somebody."""

    def __init__(self) -> None:
        super().__init__("[%(asctime)s] [%(levelname)s] [%(name)s] A message from %(filename)s:%(lineno)d%(error)s",
                         datefmt="%Y-%m-%d %H:%M:%S")

    def format(self, record: logging.LogRecord) -> str:
        error = record.exc_info[1] if isinstance(record.exc_info, tuple) else None
        values = {**record.__dict__, "error": f": {_describe(error)}" if error else "",
                  "asctime": self.formatTime(record, self.datefmt)}
        return self._fmt % values


def _say(text: str) -> None:
    """Never fails: this runs where nobody could catch it."""
    try:
        print(text, file=sys.stderr, flush=True)
    except Exception:  # noqa: BLE001
        pass


def set_up() -> None:
    """
    Shorten what Python prints on its own: an error that ends the program or a thread, one that
    can't be raised, a warning, and log lines of libraries.  Twice is fine.

    Code that prints by itself, such as traceback.print_exc() or a library with a handler of
    its own, is not covered.
    """
    root = logging.getLogger()
    if not any(isinstance(handler.formatter, _TypeAndPlace) for handler in root.handlers):
        handler = logging.StreamHandler()
        handler.setLevel(logging.WARNING)
        handler.setFormatter(_TypeAndPlace())
        root.addHandler(handler)
    # Otherwise a log line that can't be written is printed with everything that belongs in it
    logging.raiseExceptions = False

    def at_the_end(kind, exc, traceback) -> None:
        _say(f"The program ended: {_with_reason(exc)}")

    def in_thread(failed) -> None:
        if failed.exc_value is not None and failed.exc_type is not SystemExit:
            _say(f"Error in a thread: {_describe(failed.exc_value)}")

    def unraisable(failed) -> None:
        if failed.exc_value is not None:
            _say(f"Error that could not be raised: {_describe(failed.exc_value)}")

    def show_warning(message, category, filename, lineno, file=None, line=None) -> None:
        _say(f"{category.__name__} at {Path(filename).name}:{lineno}")

    sys.excepthook = at_the_end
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
            record.msg = f"{record.getMessage()} {_with_reason(error)}"
            record.args = ()
        record.exc_info = record.exc_text = record.stack_info = None
        return True


def shorten_gunicorn() -> None:
    """For the gunicorn files.  They are read again at a reload, which must not add a second filter."""
    logger = logging.getLogger("gunicorn.error")
    if not any(isinstance(known, GunicornFilter) for known in logger.filters):
        logger.addFilter(GunicornFilter())
