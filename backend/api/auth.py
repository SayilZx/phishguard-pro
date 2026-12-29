"""
backend/api/auth.py
===================
Who sent this request?

The REST API accepts a bearer token, or the session of somebody who is signed in on the
website.  ``authenticate_request`` runs as an application-level before_request hook that
is registered before the rate limiter, so the order for every API request is:

    authentication  →  rate limit (per account or token)  →  body parsing

Every endpoint of the ``api`` blueprint is protected unless it is listed in
PUBLIC_ENDPOINTS, so a newly added route is private by default.

Somebody whose account is paused can read with a session and change nothing, and a token of the
account is answered as an unknown one.  A check that began before is stopped in routes.py.

A request with an Authorization header is judged by that header alone: its cookies are not
looked at.  A request with a session needs a CSRF token as well if it can change something.

On pages the hook only finds out who is signed in.  Pages that need it ask for it, see
login_required() in backend/accounts/pages.py.
"""

from __future__ import annotations

from typing import Optional

from flask import current_app, g, jsonify, request
from limits import parse

from backend import open_pages
from backend.accounts import cookies, csrf, sessions
from backend.accounts.limits import account_key
from backend.community_db.db_connector import get_db, init_db
from backend.community_db.queries import validate_api_token
from backend.extensions import client_ip, client_network, limiter
from backend.utils.logger import describe_exception, get_logger
from config.product import PRODUCT_NAME
from config.settings import settings

log = get_logger(__name__)

API_BLUEPRINT = "api"
PUBLIC_ENDPOINTS: frozenset[str] = frozenset({"api.health"})

_UNAUTHORISED_MESSAGE = "A valid API token is required."
PAUSED_MESSAGE = ("Your account is paused, so you can't check links or report them. You can still see your "
                  "scans, and delete them or your account.")


def _is_protected() -> bool:
    """True when the matched route needs a token.  CORS preflight does not."""
    return (
        request.blueprint == API_BLUEPRINT
        and request.endpoint not in PUBLIC_ENDPOINTS
        and request.method != "OPTIONS"
    )


def _bearer_token() -> Optional[str]:
    """Return the bearer token, or None if the header is missing or malformed."""
    parts = request.headers.get("Authorization", "").split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1]


def refuse_paused():
    """For an account that an admin has paused.  With a token it looks like an unknown token."""
    if g.account is None:
        return reject()
    log.info("A request of account #%d was refused: it is paused.", g.account.user_id)
    return jsonify({"error": PAUSED_MESSAGE}), 403


def reject():
    """
    401 for any unusable credential, or 429 once an address keeps failing.

    Only failures are counted and valid tokens never reach this function, so
    one client cannot lock out others who share its address.
    """
    limit = parse(settings.AUTH_FAILURE_LIMIT)
    if limiter.enabled and not limiter.limiter.hit(limit, "auth-failure", client_network()):
        log.warning("Too many failed authentication attempts from %s", client_ip())
        response = jsonify({"error": "Too many failed authentication attempts. Try again later."})
        response.status_code = 429
        response.headers["Retry-After"] = str(limit.get_expiry())
        return response

    response = jsonify({"error": _UNAUTHORISED_MESSAGE})
    response.status_code = 401
    response.headers["WWW-Authenticate"] = f'Bearer realm="{PRODUCT_NAME}"'
    return response


def service_unavailable():
    """503 used whenever the database or rate-limit store cannot be reached."""
    response = jsonify({"error": "Service temporarily unavailable. Please try again shortly."})
    response.status_code = 503
    return response


def connect() -> None:
    """Make sure that the tables are there, also if the database was down at the start."""
    if not current_app.config.get("DB_READY"):
        init_db()
        current_app.config["DB_READY"] = True


def _caller(consumer_id, rate_limit_rpm, user_id, user_key, checks_per_minute, checks_per_day) -> dict:
    """
    What the API needs to know about the sender.

    ``owner`` says whose scans these are, in the words of backend/community_db/queries.py.
    An account and all of its tokens are one owner with one allowance, counted under
    ``user_key``, see User.counted_as().  ``checks_per_minute`` is what an admin set for it, and
    ``checks_per_day`` what an admin set for the account or the key.
    """
    if user_id is None:
        return {"consumer_id": consumer_id, "rate_limit_rpm": rate_limit_rpm, "checks_per_minute": None,
                "checks_per_day": checks_per_day, "owner": {"consumer_id": consumer_id}, "limit_key": f"consumer:{consumer_id}"}
    return {"consumer_id": consumer_id, "rate_limit_rpm": None, "checks_per_minute": checks_per_minute,
            "checks_per_day": checks_per_day, "owner": {"user_id": user_id}, "limit_key": account_key(user_key)}


def _load_account(must_know: bool):
    """Set g.account from the session cookie."""
    session_id = cookies.read(cookies.SESSION)
    if session_id is None:
        return
    # Anybody can send any cookie, so while the database is down the pages that are open to
    # everybody do not wait for it each time
    may_skip = not must_know and request.endpoint in open_pages.ENDPOINTS
    if may_skip and not open_pages.database.begin():
        g.account_unknown = True
        return
    worked = False
    try:
        connect()
        with get_db() as session:
            g.account = sessions.find(session, session_id)
        worked = True
    except Exception as exc:  # noqa: BLE001
        if must_know:
            raise
        # A page without personal data is still shown.  The others refuse, see login_required()
        log.error("Session could not be checked: %s", describe_exception(exc))
        g.account_unknown = True
    finally:
        if may_skip:
            open_pages.database.end(worked)


def _authenticate_api():
    # Whatever goes wrong while checking, the request must not pass
    try:
        if "Authorization" not in request.headers:
            _load_account(must_know=True)
            if g.account is None:
                return reject()
            if request.method not in csrf.SAFE_METHODS and not csrf.is_valid():
                log.warning("API request with a session but without a valid CSRF token refused.")
                return jsonify({"error": "This page was open for too long. Reload it and try again."}), 403
            if g.account.is_paused and request.method not in csrf.SAFE_METHODS:
                return refuse_paused()
            g.api_consumer = _caller(None, None, g.account.user_id, g.account.limit_key,
                                     g.account.checks_per_minute, g.account.checks_per_day)
            return None

        token = _bearer_token()
        if token is None:
            return reject()
        connect()
        with get_db() as session:
            result = validate_api_token(session, token)
    except Exception as exc:  # noqa: BLE001
        log.error("Authentication unavailable: %s", describe_exception(exc))
        return service_unavailable()

    if not result["valid"]:
        return reject()

    g.api_consumer = _caller(result["consumer_id"], result["rate_limit_rpm"],
                             result["user_id"], result["user_limit_key"], result["user_checks_per_minute"],
                             result["checks_per_day"])
    return None


def authenticate_request():
    """before_request hook: set g.api_consumer and g.account, or answer the request here."""
    g.api_consumer = g.account = None
    if _is_protected():
        return _authenticate_api()
    if request.endpoint not in (None, "static") and request.blueprint != API_BLUEPRINT:
        _load_account(must_know=False)
    return None
