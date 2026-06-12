"""
backend/extensions.py
=====================
Shared Flask extensions — instantiated here (no app) so both app.py
and routes.py can import them without a circular dependency.
init_app() is called in create_app() to bind each extension to the app.
"""
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "60 per minute"],
    storage_uri="memory://",
)
