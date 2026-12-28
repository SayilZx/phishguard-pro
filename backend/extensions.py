"""
backend/extensions.py
=====================
Shared Flask extensions — instantiated here (no app) so both app.py
and routes.py can import them without a circular dependency.
init_app() is called in create_app() to bind each extension to the app.

The rate-limit storage URI is deliberately not set here: create_app() passes
settings.RATE_LIMIT_STORAGE_URI through app.config.
"""
import ipaddress

from flask import g, request
from flask_limiter import Limiter


def client_ip() -> str:
    """Client address.  Forwarded headers only count through ProxyFix."""
    return request.remote_addr or "unknown"


def client_network() -> str:
    """
    What the limits count as one place: an IPv4 address, or the /64 network of an IPv6
    address.  One connection usually gets a whole /64, with more addresses than anyone could count.
    """
    text = client_ip()
    try:
        address = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return text
    if address.version == 4:
        return str(address)
    if address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(ipaddress.ip_network((address, 64), strict=False))


def rate_limit_key() -> str:
    """Account or token on authenticated API requests, client address on public ones."""
    consumer = g.get("api_consumer")
    if consumer is not None:
        return consumer["limit_key"]
    return f"ip:{client_network()}"


limiter = Limiter(
    key_func=rate_limit_key,
    # Applies to public routes only; API routes declare their own limits.
    default_limits=["60 per minute"],
)
