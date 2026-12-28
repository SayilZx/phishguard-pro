"""
backend/api/auth.py
===================
Bearer-token authentication for the REST API.

``authenticate_request`` runs as an application-level before_request hook that
is registered before the rate limiter, so the order for every request is:

    authentication  →  rate limit (per token owner)  →  body parsing

Every endpoint of the ``api`` blueprint is protected unless it is listed in
PUBLIC_ENDPOINTS, so a newly added route is private by default.
"""

from __future__ import annotations

from typing import Optional

from flask import current_app, g, jsonify, request
from limits import parse

from backend.community_db.db_connector import get_db, init_db
from backend.community_db.queries import validate_api_token
from backend.extensions import client_ip, limiter
from backend.utils.logger import describe_exception, get_logger
from config.product import PRODUCT_NAME
from config.settings import settings

log = get_logger(__name__)

API_BLUEPRINT = "api"
PUBLIC_ENDPOINTS: frozenset[str] = frozenset({"api.health"})

_UNAUTHORISED_MESSAGE = "A valid API token is required."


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


def _reject():
    """
    401 for any unusable credential, or 429 once an address keeps failing.

    Only failures are counted and valid tokens never reach this function, so
    one client cannot lock out others who share its address.
    """
    limit = parse(settings.AUTH_FAILURE_LIMIT)
    if limiter.enabled and not limiter.limiter.hit(limit, "auth-failure", client_ip()):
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


def authenticate_request():
    """before_request hook: set g.api_consumer or answer the request here."""
    g.api_consumer = None
    if not _is_protected():
        return None

    token = _bearer_token()
    if token is None:
        return _reject()

    # Whatever goes wrong while checking the token, the request must not pass
    try:
        if not current_app.config.get("DB_READY"):
            init_db()
            current_app.config["DB_READY"] = True
        with get_db() as session:
            result = validate_api_token(session, token)
    except Exception as exc:  # noqa: BLE001
        log.error("Authentication unavailable: %s", describe_exception(exc))
        return service_unavailable()

    if not result["valid"]:
        return _reject()

    g.api_consumer = result
    return None
