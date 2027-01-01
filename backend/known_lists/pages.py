"""
backend/known_lists/pages.py
============================
Saves whether Google may be asked about a person's links.

Registered only while the check is in use, so that the app answers as if this did not exist while
it is off.  Only the session of a signed-in person counts, never a token.
"""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from backend.accounts import csrf
from backend.known_lists.check import save_choice
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

choice_bp = Blueprint("google_choice", __name__, url_prefix="/api/v1")


@choice_bp.route("/google-check", methods=["POST"])
def choose():
    """Body: {"ask": true} or {"ask": false}"""
    if g.get("account_unknown"):
        return jsonify({"error": "Your choice couldn't be saved. Please try again."}), 503
    if g.account is None:
        return jsonify({"error": "You need to be signed in on the website."}), 401
    if not csrf.is_valid():
        return jsonify({"error": "This page was open for too long. Reload it and try again."}), 403
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or set(body) != {"ask"} or not isinstance(body["ask"], bool):
        return jsonify({"error": "Send {\"ask\": true} or {\"ask\": false}."}), 422
    try:
        is_saved = save_choice(g.account.user_id, body["ask"])
    except SQLAlchemyError as exc:
        log.warning("A choice about Google could not be saved: %s", describe_exception(exc))
        is_saved = False
    if not is_saved:
        return jsonify({"error": "Your choice couldn't be saved. Please try again."}), 503
    return jsonify({"ask": body["ask"]}), 200
