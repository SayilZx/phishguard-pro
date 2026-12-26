"""
backend/extensions.py
=====================
Shared Flask extensions — instantiated here (no app) so both app.py
and routes.py can import them without a circular dependency.
init_app() is called in create_app() to bind each extension to the app.

The rate-limit storage URI is deliberately not set here: create_app() passes
settings.RATE_LIMIT_STORAGE_URI through app.config.
"""
from flask import g, request
from flask_limiter import Limiter


def client_ip() -> str:
    """Client address.  Forwarded headers only count through ProxyFix."""
    return request.remote_addr or "unknown"


def rate_limit_key() -> str:
    """Token owner on authenticated requests, client address on public ones."""
    consumer = g.get("api_consumer")
    if consumer is not None:
        return f"consumer:{consumer['consumer_id']}"
    return f"ip:{client_ip()}"


limiter = Limiter(
    key_func=rate_limit_key,
    # Applies to public routes only; API routes declare their own limits.
    default_limits=["60 per minute"],
)
