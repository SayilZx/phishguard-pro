"""
backend/app.py
===============
Flask application factory for Tabbas.

Entry point for the entire application.  All initialisation happens inside
``create_app()`` so the app can be created multiple times with different
configurations (production vs. test).

Start-up sequence inside create_app()
--------------------------------------
  0. Refuse unsafe production settings (settings.validate())
  1. Create Flask instance, configure from settings.py
  2. Enable CORS for configured origins, then authentication, then rate limiting
  3. Initialise database — create tables if they don't exist
  4. Load link model 2.1 from models/ (graceful fallback if missing), and link
     model 3 and the link rules, each if a committed record approves it
  5. Load the DistilBERT classifier, if a committed record approves it
  6. Load the sentence encoder and the attack stories, on the same condition
  7. Register API blueprint  (/api/v1/*)
  8. Register the account pages (backend/accounts/pages.py) and the frontend template
     routes  (/, /check, /history, /result, /about, /credits, /privacy)
  9. Register global 404 / 500 error handlers

Running the server
------------------
  # Development
  source .venv311/bin/activate
  python backend/app.py

  # Or via Flask CLI
  FLASK_APP=backend/app.py flask run --port 5000
"""

import hashlib
import json
import logging
import math
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Make sure the project root is on sys.path so all imports resolve correctly
# when this file is run directly (python backend/app.py).
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from flask import Flask, g, jsonify, make_response, redirect, render_template, request, url_for
from flask_cors import CORS
from flask_talisman import Talisman
from limits import parse as parse_limit
from limits.errors import StorageError
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.middleware.proxy_fix import ProxyFix

from config.product import PRODUCT_NAME
from config.settings import settings
from backend import limit_hits, open_pages
from backend.accounts import csrf, invitations, jobs
from backend.accounts.errors import Unavailable
from backend.accounts.pages import accounts_bp, login_required, problem
from backend.api.auth import API_BLUEPRINT, authenticate_request, service_unavailable
from backend.extensions import limiter, storage_options
from backend.known_lists import check as known_lists
from backend.known_lists.cert import check as cert_list
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)


class PhishGuardFlask(Flask):
    """Flask, but unhandled exceptions are logged without message or traceback."""

    def log_exception(self, exc_info) -> None:
        # Exception text and traceback lines can quote submitted messages
        log.error(
            "Unhandled exception on %s [%s]: %s",
            request.path, request.method, describe_exception(exc_info[1]),
        )


# ---------------------------------------------------------------------------
# create_app() — application factory
# ---------------------------------------------------------------------------

def create_app() -> Flask:
    """
    Create, configure, and return the Flask application instance.

    Returns:
        A fully configured Flask app ready to serve requests.

    Raises:
        ConfigurationError: If the settings are unsafe for production.

    An unavailable database or model does not stop the app from starting;
    affected requests answer 503 until it is available.
    """
    settings.validate()
    parse_limit(settings.AUTH_FAILURE_LIMIT)   # fail at start-up, not per request

    app = PhishGuardFlask(
        __name__,
        template_folder=str(PROJECT_ROOT / "frontend" / "templates"),
        static_folder=str(PROJECT_ROOT / "frontend" / "static"),
        static_url_path="/static",
    )
    app.jinja_env.globals["product_name"] = PRODUCT_NAME
    app.jinja_env.globals["contact_email"] = settings.CONTACT_EMAIL

    # ── Flask core config ────────────────────────────────────────────────────
    app.config["SECRET_KEY"]        = settings.FLASK_SECRET_KEY
    app.config["ENV"]               = settings.FLASK_ENV
    app.config["DEBUG"]             = settings.FLASK_DEBUG
    app.config["JSON_SORT_KEYS"]    = False    # preserve response key order
    app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024   # 1 MB max request body

    # Slots for ML model references (populated below, read in route handlers)
    app.config["DB_READY"]         = False
    app.config["XGB_MODEL"]        = None     # link model 2.1, also kept as the fallback
    app.config["URL_CUTOFFS"]      = None
    app.config["LINK_MODEL_V3"]    = None     # used instead of 2.1 when it is loaded
    app.config["LINK_MODEL_V3_FAILED"] = False     # approved, but could not be loaded
    app.config["LINK_RULES_IN_USE"] = None    # backend/link_rules, or None: they change no score
    app.config["LINK_RULES_FAILED"] = False   # approved, but something does not match
    app.config["NLP_CLASSIFIER"]   = None
    app.config["MESSAGE_CUTOFFS"]  = None
    app.config["SENTENCE_ENCODER"] = None
    app.config["ATTACK_STORIES"]   = None
    # "url" is the version of XGB_MODEL; LINK_MODEL_V3 knows its own
    app.config["MODEL_VERSIONS"]   = {"url": None, "message": None, "attack_stories": None}

    # ── CORS ────────────────────────────────────────────────────────────────
    _configure_cors(app)

    # ── Reverse proxy ────────────────────────────────────────────────────────
    # Forwarded headers are client-controlled unless a known proxy sets them.
    if settings.TRUSTED_PROXY_COUNT > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=settings.TRUSTED_PROXY_COUNT,
            x_proto=settings.TRUSTED_PROXY_COUNT,
            x_host=0, x_port=0, x_prefix=0,
        )

    # ── Authentication, then rate limiting ───────────────────────────────────
    # Hooks run in registration order: limits are counted per account or token, so
    # the caller must be known first.
    app.before_request(authenticate_request)
    app.config["RATELIMIT_STORAGE_URI"] = settings.RATE_LIMIT_STORAGE_URI or "memory://"
    app.config["RATELIMIT_STORAGE_OPTIONS"] = storage_options(app.config["RATELIMIT_STORAGE_URI"])
    limiter.init_app(app)
    open_pages.init_app(app)
    limit_hits.init_app(app)
    log.info("Authentication and rate limiting enabled.")

    # ── Accounts ─────────────────────────────────────────────────────────────
    _configure_accounts(app)

    # ── Security headers (Talisman) ──────────────────────────────────────────
    # The pages have no inline code or styles and load nothing from other hosts
    _csp = {
        "default-src": "'self'",
        "script-src":  "'self'",
        "style-src":   "'self'",
        "font-src":    "'self'",
        "img-src":     "'self'",
        "connect-src": "'self'",
        "object-src":  "'none'",
        "base-uri":    "'none'",
        "form-action": "'self'",
        "frame-ancestors": "'none'",
    }
    Talisman(
        app,
        force_https=False,                 # redirecting is the proxy's job
        # HSTS is sent on HTTPS requests only, and for this host only:
        # other sites on the same domain may not support HTTPS.
        strict_transport_security=settings.is_production,
        strict_transport_security_include_subdomains=False,
        content_security_policy=_csp,
        frame_options="DENY",              # X-Frame-Options: DENY
        x_content_type_options=True,       # X-Content-Type-Options: nosniff
        referrer_policy="strict-origin-when-cross-origin",
        session_cookie_secure=settings.is_production,
    )
    log.info("Security headers applied (CSP, X-Frame-Options: DENY, nosniff).")

    # ── Database initialisation ─────────────────────────────────────────────
    _init_database(app)

    # ── ML model loading ─────────────────────────────────────────────────────
    _load_xgboost(app)
    _load_link_model_v3(app)
    _load_link_rules(app)
    _load_distilbert(app)
    _load_sentence_encoder(app)
    _load_attack_stories(app)

    # ── Blueprint registration ───────────────────────────────────────────────
    from backend.api.routes import api_bp
    app.register_blueprint(api_bp)
    log.info("API blueprint registered at /api/v1")

    app.register_blueprint(accounts_bp)

    # ── The check against Google's list, off unless the settings say otherwise ─
    known_lists.init_app(app)
    # ── The copy of the CERT Polska Warning List, off as well ─
    cert_list.init_app(app)

    # ── Frontend routes ──────────────────────────────────────────────────────
    _register_frontend_routes(app)

    # ── Global error handlers ────────────────────────────────────────────────
    _register_error_handlers(app)

    log.info(
        "%s started — env=%s debug=%s port=%d",
        PRODUCT_NAME, settings.FLASK_ENV, settings.FLASK_DEBUG, settings.FLASK_PORT,
    )
    return app


# ---------------------------------------------------------------------------
# Initialisation helpers
# ---------------------------------------------------------------------------

def _configure_accounts(app: Flask) -> None:
    """What every page needs to know, and what must happen to every answer."""

    @app.context_processor
    def page_values() -> dict:
        account = g.get("account")
        return {"account": account, "csrf_token": csrf.FormToken(),
                "session_tag": account.tag if account else "",
                "account_tag": account.account_tag if account else "",
                "invite_only": invitations.are_needed(),
                # The configured address, never the one that the request names
                "site_url": settings.site_origin,
                "year": datetime.now(timezone.utc).year}

    @app.before_request
    def clean_up() -> None:
        if app.config["DB_READY"] and request.blueprint != API_BLUEPRINT:
            jobs.purge_sometimes()

    @app.after_request
    def keep_private(response):
        # Pages and answers can hold personal data: no cache may keep them
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    app.after_request(csrf.set_form_cookie)
    if not settings.is_production:
        log.info("Emails are not sent. They are saved in %s", settings.MAIL_FOLDER)


def _configure_cors(app: Flask) -> None:
    """Let the configured origins call the API; without any, send no CORS headers."""
    origins = settings.CORS_ALLOWED_ORIGINS
    if not origins:
        log.info("CORS disabled: no other origin may call the API from a browser.")
        return

    # Compiled, escaped patterns make every origin match exactly: flask-cors
    # treats some plain strings as regular expressions.
    allowed = "*" if "*" in origins else [
        re.compile(re.escape(origin.lower()) + r"\Z") for origin in origins
    ]
    CORS(
        app,
        resources={r"/api/*": {"origins": allowed}},
        methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        expose_headers=["Retry-After"],
        supports_credentials=False,
    )
    log.info("CORS enabled for: %s", ", ".join(origins))


def _init_database(app: Flask) -> None:
    """Create all ORM-mapped tables on first run."""
    with app.app_context():
        try:
            from backend.community_db.db_connector import SchemaOutdatedError, init_db, limit_waiting
            limit_waiting()
            init_db()
            app.config["DB_READY"] = True
            log.info("Database initialised successfully.")
        except SchemaOutdatedError as exc:
            log.error("%s Protected endpoints answer 503 until then.", exc)
        except Exception as exc:
            log.error(
                "Database initialisation failed: %s\n"
                "Protected endpoints answer 503 until the database is reachable.\n"
                "Check DB_HOST / DB_PASSWORD in your .env file.",
                describe_exception(exc),
            )


def _load_xgboost(app: Flask) -> None:
    """
    Load the trained XGBoost model, link model 2.1, from disk.

    Model file: settings.XGBOOST_MODEL_PATH  (default: models/xgboost_url_classifier.json)

    Falls back gracefully to None if:
      - The model file does not exist (not yet trained).
      - The xgboost package is not installed.
      - The file is corrupt or incompatible.
      - Its details file (name.details.json, with the risk cut-offs) is missing
        or belongs to another model file.

    When None, the API reports the URL check as not completed.
    Train the model by running:  python scripts/train_xgboost.py
    """
    model_path: Path = settings.XGBOOST_MODEL_PATH

    if not model_path.exists():
        log.warning(
            "XGBoost model not found at %s. "
            "URL checks will be reported as unavailable. "
            "Run scripts/train_xgboost.py to create the model.",
            model_path,
        )
        return

    try:
        import xgboost as xgb
        from backend.url_extractor.url_risk import details_path, load_cutoffs

        cutoffs = load_cutoffs(model_path)
        details = json.loads(details_path(model_path).read_text(encoding="utf-8"))
        # The model is built from the bytes that are checked here
        data = model_path.read_bytes()
        if hashlib.sha256(data).hexdigest() != details["model_sha256"]:
            raise ValueError("The model file changed while it was read.")
        model = xgb.Booster()
        model.load_model(bytearray(data))
        app.config["URL_CUTOFFS"] = cutoffs
        app.config["XGB_MODEL"] = model
        app.config["MODEL_VERSIONS"]["url"] = details.get("version")
        log.info("XGBoost model loaded from %s", model_path)
    except ImportError:
        log.error("xgboost package not installed — URL model unavailable.")
    except Exception as exc:
        log.error("XGBoost model load failed: %s", exc)


def _load_link_model_v3(app: Flask) -> None:
    """
    Load link model 3 if a committed record approves it and LINK_MODEL allows it.

    Whatever goes wrong, version 2.1 stays in use.  /health shows the version in use
    and whether an approved version 3 had to be left out.
    """
    app.config["LINK_MODEL_V3"], app.config["LINK_MODEL_V3_FAILED"] = None, False
    if settings.LINK_MODEL == "2.1":
        log.info("Link model 3 is not used: LINK_MODEL is set to 2.1.")
        return

    from backend.url_extractor import approved_link_model as approved

    try:
        model = approved.load_approved_link_model(approved.APPROVAL_RECORD, approved.MODEL_FOLDER)
    except approved.LinkModelNotApproved as exc:
        log.info("Link model 3 is not used. %s", exc)
    except Exception as exc:  # noqa: BLE001
        app.config["LINK_MODEL_V3_FAILED"] = True
        log.error(
            "Link model 3 is approved but could not be loaded: %s %s. Falling back to version %s.",
            describe_exception(exc), exc if isinstance(exc, ValueError) else "",
            app.config["MODEL_VERSIONS"]["url"] or "2.1, which is not available either",
        )
    else:
        app.config["LINK_MODEL_V3"] = model
        log.info("Link model %s loaded. Version %s is the fallback.", model.version,
                 app.config["MODEL_VERSIONS"]["url"] or "2.1 is missing, so nothing")


# Results of the one-time tests at MEDIUM_RISK or higher, for the landing page:
# data/processed/url_evaluation_v3.json and url_evaluation_v2.1.json
_TESTED = {
    "3.1": {"links": "10,055", "caught": 61, "false_alarms": 4},
    "2.1": {"links": "49,102", "caught": 63, "false_alarms": 13},
}


def _score_in_use(app: Flask) -> dict:
    """
    What the landing page may say about the link score.

    ``tested`` holds the results of the link model alone, also while link rules are in use.
    It is None for a version without a result here.  ``rules_version`` is the version of the
    link rules that are used with this model, or None.  They had tests of their own.
    """
    model = app.config.get("LINK_MODEL_V3")
    if model is not None:
        version = model.version
    elif app.config.get("XGB_MODEL") is not None and app.config.get("URL_CUTOFFS") is not None:
        version = app.config["MODEL_VERSIONS"].get("url")
    else:
        return {"has_score": False, "score_version": None, "tested": None, "rules_version": None}
    rules = app.config.get("LINK_RULES_IN_USE")
    has_rules = rules is not None and rules.fit(version)
    return {"has_score": True, "score_version": version, "tested": _TESTED.get(version),
            "rules_version": rules.version if has_rules else None}


def _load_link_rules(app: Flask) -> None:
    """
    Turn the link rules on if a committed record approves them, or for a preview.

    Whatever goes wrong, the link model decides alone.  /health shows the version in use
    and whether approved rules had to be left out.
    """
    from backend.link_rules import approval

    app.config["LINK_RULES_IN_USE"], app.config["LINK_RULES_FAILED"] = None, False
    if settings.LINK_RULES == "off":
        log.info("The link rules are not used: LINK_RULES is set to off.")
        return
    is_preview = settings.LINK_RULES == "preview"
    try:
        rules = approval.preview_rules() if is_preview else approval.load_approved_rules(approval.APPROVAL_RECORD)
    except approval.RulesNotApproved as exc:
        log.info("The link rules change no score. %s", exc)
    except Exception as exc:  # noqa: BLE001
        app.config["LINK_RULES_FAILED"] = True
        log.error("The link rules were asked for but are not used: %s %s The link model decides alone.",
                  describe_exception(exc), exc if isinstance(exc, ValueError) else "")
    else:
        app.config["LINK_RULES_IN_USE"] = rules
        log.log(logging.WARNING if is_preview else logging.INFO,
                "Link rules %s are used with link model %s.", rules.label, rules.link_model or "in use")


def _load_distilbert(app: Flask) -> None:
    """
    Initialise the DistilBERT classifier singleton and attach it to the app.

    The singleton is imported from distilbert_classifier.py.  If that module
    already instantiated the singleton at import time, this just retrieves it.
    Without an approved model ``classifier`` is in keyword_baseline mode,
    which the API does not accept as a completed message check.
    """
    try:
        from backend.nlp_engine.distilbert_classifier import classifier
        app.config["NLP_CLASSIFIER"] = classifier
        app.config["MESSAGE_CUTOFFS"] = classifier.cutoffs
        app.config["MODEL_VERSIONS"]["message"] = classifier.version
        log.info(
            "DistilBERT classifier attached — mode=%r loaded=%s",
            classifier.mode, classifier.is_loaded,
        )
    except Exception as exc:
        log.error(
            "DistilBERT classifier could not be attached: %s — "
            "NLP scans will be unavailable.",
            exc,
        )


def _load_sentence_encoder(app: Flask) -> None:
    """
    Initialise the SentenceEncoder singleton and attach it to the app.

    Without an approved local copy the encoder stays off.  Nothing is downloaded.
    """
    try:
        from backend.nlp_engine.sentence_encoder import encoder
        app.config["SENTENCE_ENCODER"] = encoder
        log.info(
            "SentenceEncoder attached — model=%r loaded=%s dim=%d",
            encoder._model_name, encoder.is_loaded, encoder.embedding_dim,
        )
    except Exception as exc:
        log.error(
            "SentenceEncoder could not be attached: %s — "
            "Similarity matching will be unavailable.",
            exc,
        )


def _load_attack_stories(app: Flask) -> None:
    """Attach the attack stories if a committed record turns them on."""
    from backend.nlp_engine.approval import NotApproved

    try:
        from backend.nlp_engine.attack_stories import AttackStories
        stories = AttackStories(app.config["SENTENCE_ENCODER"])
        app.config["ATTACK_STORIES"] = stories
        app.config["MODEL_VERSIONS"]["attack_stories"] = stories.version
        log.info("Attack stories %s loaded.", stories.version)
    except NotApproved as exc:
        log.info("Attack stories stay off. %s", exc)
    except Exception as exc:  # noqa: BLE001
        log.error("Attack stories could not be loaded: %s", describe_exception(exc))


def _register_frontend_routes(app: Flask) -> None:
    """
    Register the pages.  They hold no scans; their scripts call the API.  The first three
    after the landing page are for signed-in people.
    """

    # The limiter would refuse the open pages without its store: open_pages.py counts them instead
    @app.route("/")
    @limiter.exempt
    def index():
        """Landing page.  Its link reader runs in the browser only."""
        return render_template("index.html", **_score_in_use(app))

    @app.route("/check")
    @login_required
    def check_page():
        """Scan a link or message."""
        return render_template("check.html", google_choice=known_lists.choice_for_page(app, g.account))

    @app.route("/history")
    @login_required
    def history_page():
        """The caller's own scans."""
        return render_template("history.html")

    @app.route("/result")
    @login_required
    def result():
        """Every check of the scan shown last in this browser tab."""
        return render_template("result.html")

    @app.route("/about")
    @limiter.exempt
    def about():
        """What the app does, and what it cannot do."""
        return render_template("about.html")

    @app.route("/credits")
    @limiter.exempt
    def credits_page():
        """Data and software of others that we use."""
        return render_template("credits.html")

    @app.route("/privacy")
    @limiter.exempt
    def privacy():
        """What is stored and looked up."""
        return render_template("privacy.html")

    @app.route("/dashboard")
    def dashboard():
        """Address of the old dashboard."""
        return redirect(url_for("history_page"), code=301)

    log.info("Frontend routes registered: /, /check, /history, /result, /about, /credits, /privacy")


def _unavailable():
    """503 as JSON for the API and as a page for people."""
    if request.path.startswith("/api/"):
        return service_unavailable()
    return problem("This isn't available right now",
                   "Something we need can't be reached. Please try again shortly. If you were changing something, look first whether it was saved.", 503)


def _register_error_handlers(app: Flask) -> None:
    """Register error handlers.  They answer in JSON, except 429 and 503 for a page."""

    @app.errorhandler(400)
    def bad_request(exc):
        return jsonify({"error": "Bad request.", "detail": str(exc)}), 400

    @app.errorhandler(404)
    def not_found(exc):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(405)
    def method_not_allowed(exc):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(413)
    def request_too_large(exc):
        return jsonify({"error": "Request body too large. Maximum size is 1 MB."}), 413

    @app.errorhandler(429)
    def rate_limited(exc):
        wait = g.get("retry_after")         # set for the pages that open_pages.py counts
        try:
            wait = wait or max(1, math.ceil(limiter.current_limit.reset_at - time.time()))
        except Exception as error:  # noqa: BLE001 — the header is only a hint
            log.debug("Retry-After unavailable: %s", describe_exception(error))

        if request.path.startswith("/api/"):
            response = jsonify({
                "error": "Rate limit exceeded. Please slow down.",
                "limit": str(exc.description),
            })
        else:
            # Someone opened pages too often in a browser
            response = make_response(render_template("too_many.html", wait=wait or 60))
        response.status_code = 429
        if wait:
            response.headers["Retry-After"] = str(wait)
        return response

    @app.errorhandler(SQLAlchemyError)
    def database_unavailable(exc):
        log.error("Database failure: %s", describe_exception(exc))
        return _unavailable()

    @app.errorhandler(Unavailable)
    def refuse_safely(exc):
        log.error("Refused: %s", exc)
        return _unavailable()

    @app.errorhandler(StorageError)
    def limiter_unavailable(exc):
        # Without counters limits cannot be enforced, so do not serve the request
        log.error("Rate-limit storage failure: %s", type(exc.storage_error).__name__)
        return _unavailable()

    @app.errorhandler(500)
    def internal_error(exc):
        # Already logged by PhishGuardFlask.log_exception
        return jsonify({"error": "Internal server error."}), 500

    log.info("Global error handlers registered (400, 404, 405, 413, 429, 500, 503).")


# ---------------------------------------------------------------------------
# Development server entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app = create_app()
    known_lists.start_upkeep(app)
    cert_list.start_upkeep(app)
    log.info(
        "Starting %s development server on http://127.0.0.1:%d",
        PRODUCT_NAME, settings.FLASK_PORT,
    )
    app.run(
        host="127.0.0.1",
        port=settings.FLASK_PORT,
        debug=settings.FLASK_DEBUG,
        use_reloader=settings.FLASK_DEBUG,
        # use_reloader=False avoids double model loading in debug mode;
        # set to True if you want hot reload during development.
    )
