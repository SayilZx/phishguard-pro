"""
admin/app.py
============
The admin site: a small Flask app of its own, apart from the public one.

    python admin/app.py

It listens on 127.0.0.1 only.  It has its own port, cookies, keys and log file, and no
scripts.  In production it belongs behind a VPN or a list of addresses, see section 9 of
docs/technical_summary.md.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if __name__ == "__main__":
    # Python puts this folder first, where settings.py or models.py could be taken for others
    sys.path[:] = [folder for folder in sys.path if Path(folder or ".").resolve() != PROJECT_ROOT / "admin"]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from admin.log_file import set_up  # noqa: E402

set_up()        # before anything from backend, see there

from flask import Flask, Response, g, request  # noqa: E402
from limits.errors import StorageError  # noqa: E402
from sqlalchemy.exc import SQLAlchemyError  # noqa: E402
from werkzeug.exceptions import HTTPException  # noqa: E402
from werkzeug.middleware.proxy_fix import ProxyFix  # noqa: E402

from admin import forms, text, tries  # noqa: E402
from admin.changes import SessionOver  # noqa: E402
from admin.pages import guard, pages_bp, problem, sign_in_again  # noqa: E402
from admin.settings import admin_settings  # noqa: E402
from backend.accounts.errors import Unavailable  # noqa: E402
from backend.community_db.db_connector import limit_waiting  # noqa: E402
from backend.utils.logger import describe_exception, get_logger  # noqa: E402
from config.product import PRODUCT_NAME  # noqa: E402
from config.settings import settings  # noqa: E402

log = get_logger("admin.app")

MAX_FORM_BYTES = 64 * 1024

_FEATURES = ("accelerometer", "autoplay", "bluetooth", "browsing-topics", "camera", "clipboard-read",
             "clipboard-write", "display-capture", "encrypted-media", "fullscreen", "geolocation", "gyroscope",
             "hid", "idle-detection", "local-fonts", "magnetometer", "microphone", "midi", "payment",
             "picture-in-picture", "publickey-credentials-get", "screen-wake-lock", "serial", "usb",
             "web-share", "xr-spatial-tracking")
_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    # "no-referrer" would make browsers send "Origin: null" with our own forms
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": ", ".join(f"{feature}=()" for feature in _FEATURES),
    "X-Robots-Tag": "noindex, nofollow, noarchive",
}

_PROBLEMS = {
    400: ("This request can't be read", "Go back, open the page again and try once more."),
    403: ("This isn't allowed", "Nothing was changed."),
    404: ("Page not found", "There is nothing at this address."),
    405: ("This doesn't work here", "This address doesn't take this kind of request."),
    413: ("That was too much", "What was sent is larger than any form of this site. Nothing was changed."),
    429: ("Too many tries", "Please wait a while, then try again."),
    500: ("Something went wrong", "The error is in the log of the server. Look first whether your change was saved."),
    503: ("This isn't available right now", "Something this site needs can't be reached or isn't as it should "
          "be, so it does nothing. The log of the server says more."),
}


class AdminFlask(Flask):
    """Flask without debug mode.  Errors are logged by type and place only."""

    @property
    def debug(self) -> bool:
        return False

    @debug.setter
    def debug(self, value: bool) -> None:
        pass

    def log_exception(self, exc_info) -> None:
        log.error("Unhandled exception on %s: %s", request.endpoint, describe_exception(exc_info[1]))


def _add_headers(response):
    for name, value in _HEADERS.items():
        response.headers[name] = value
    if settings.is_production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.endpoint == "static" and response.status_code in (200, 304):
        response.headers["Cache-Control"] = "no-cache"
    else:
        response.headers["Cache-Control"] = "no-store"
    return response


def _problem(status: int):
    """An error page, or plain text if even that cannot be made."""
    title, words = _PROBLEMS.get(status, _PROBLEMS[400] if status < 500 else _PROBLEMS[500])
    try:
        return problem(title, words, status)
    except Exception as exc:  # noqa: BLE001
        log.error("The error page could not be made: %s", describe_exception(exc))
        return Response(f"{title}. {words}\n", status, mimetype="text/plain")


def _handle_errors(app: Flask) -> None:
    @app.errorhandler(HTTPException)
    def http_error(exc):
        answer = app.make_response(_problem(exc.code or 500))
        for name, value in exc.get_headers():
            if name == "Allow":
                answer.headers[name] = value
        return answer

    @app.errorhandler(SessionOver)
    def session_over(exc):
        return sign_in_again()

    @app.errorhandler(SQLAlchemyError)
    def database_unavailable(exc):
        log.error("Database failure: %s", describe_exception(exc))
        return _problem(503)

    @app.errorhandler(StorageError)
    def store_unavailable(exc):
        log.error("Rate-limit storage failure: %s", type(exc.storage_error).__name__)
        return _problem(503)

    @app.errorhandler(Unavailable)
    def refuse_safely(exc):
        log.error("Refused: %s", exc)
        return _problem(503)


def create_app() -> Flask:
    """
    Raises:
        ConfigurationError: If the settings are unsafe.  The site does not start then.
    """
    admin_settings.validate()
    _ = admin_settings.form_key, admin_settings.code_key       # an unusable key shows now and not later

    app = AdminFlask("admin", template_folder=str(PROJECT_ROOT / "admin" / "templates"),
                     static_folder=str(PROJECT_ROOT / "admin" / "static"), static_url_path="/static",
                     root_path=str(PROJECT_ROOT / "admin"))
    # No SECRET_KEY on purpose: Flask's own session is not used and does not work
    app.config["MAX_CONTENT_LENGTH"] = app.config["MAX_FORM_MEMORY_SIZE"] = MAX_FORM_BYTES
    app.config["ADMIN_PORT"] = admin_settings.ADMIN_PORT
    app.extensions["admin_tries"] = tries.make_counter()
    app.jinja_env.globals["product_name"] = PRODUCT_NAME
    app.jinja_env.filters.update(visible=text.visible, when=text.when, day=text.day)
    limit_waiting()

    @app.before_request
    def check_host():
        """First of all, also for static files: another name could belong to anybody."""
        g.admin = None
        if request.environ.get("HTTP_HOST", "").lower() not in forms.allowed_hosts():
            return Response("Bad request.\n", 400, mimetype="text/plain")
        return None

    app.before_request(guard)
    app.after_request(forms.set_form_cookie)
    app.after_request(_add_headers)

    @app.context_processor
    def page_values() -> dict:
        return {"admin": g.get("admin"), "csrf_token": forms.FormToken()}

    _handle_errors(app)
    app.register_blueprint(pages_bp)
    if admin_settings.ADMIN_TRUSTED_PROXY_COUNT > 0:
        count = admin_settings.ADMIN_TRUSTED_PROXY_COUNT
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=count, x_proto=count, x_host=0, x_port=0, x_prefix=0)
    elif settings.is_production:
        log.warning("ADMIN_TRUSTED_PROXY_COUNT is 0. Behind a proxy everybody then has the same address, "
                    "and ten wrong sign-ins by anybody lock out every admin for 15 minutes.")
    log.info("Admin site started, env=%s", settings.FLASK_ENV)
    return app


if __name__ == "__main__":
    site = create_app()
    log.info("Open http://127.0.0.1:%d", admin_settings.ADMIN_PORT)
    site.run(host="127.0.0.1", port=admin_settings.ADMIN_PORT, debug=False, use_reloader=False, load_dotenv=False)
