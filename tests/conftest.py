"""
Shared test set-up.

The order in this file matters.  config/settings.py reads the environment when
it is imported, so the test settings and the database safety check come before
any application import.  Nothing here reads or writes a .env file: variables
that already exist in the environment are never replaced by one.

Every run works in its own, uniquely named schema of the test database and
drops only that schema at the end, so several runs can happen side by side.

This file also works on commit fe66fe0, so names that only exist in newer code
are imported inside the fixtures that need them.
"""

import getpass
import json
import logging
import os
import re
import socket
import sys
import tempfile
import threading
import types
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# TEST_DB_HOST, TEST_DB_PORT, TEST_DB_USER, TEST_DB_PASSWORD and TEST_DB_NAME
# choose the test database.  They are read from the environment, not from .env.

# ---------------------------------------------------------------------------
# 1. Database safety check: before any connection and any application import
# ---------------------------------------------------------------------------
DB_NAME = os.environ.get("TEST_DB_NAME", "phishguard_test")
if not re.fullmatch(r"[A-Za-z0-9_]+_test", DB_NAME):
    pytest.exit(
        f"Refusing to run: database name {DB_NAME!r} does not end in '_test'.",
        returncode=3,
    )

SCHEMA = f"pgtest_{os.getpid()}_{uuid.uuid4().hex[:12]}"

# ---------------------------------------------------------------------------
# 2. Settings: every variable that config/settings.py reads
# ---------------------------------------------------------------------------
TEST_ENV = {
    "FLASK_ENV": "testing",
    "FLASK_SECRET_KEY": "only-for-tests",
    "FLASK_PORT": "5000",
    "FLASK_DEBUG": "",
    "DB_HOST": os.environ.get("TEST_DB_HOST") or "127.0.0.1",
    "DB_PORT": os.environ.get("TEST_DB_PORT") or "5432",
    "DB_NAME": DB_NAME,
    "DB_USER": os.environ.get("TEST_DB_USER") or getpass.getuser(),
    "DB_PASSWORD": os.environ.get("TEST_DB_PASSWORD", ""),
    "XGBOOST_MODEL_PATH": "tests/no-such-model.json",
    "LINK_MODEL": "2.1",
    "LINK_RULES": "off",
    "DISTILBERT_MODEL_PATH": "tests/no-such-model",
    "DISTILBERT_BASE_MODEL": "no-such-model",
    "SIMILARITY_THRESHOLD": "0.8",
    "MAX_TOKEN_LENGTH": "512",
    "MAX_URL_LENGTH": "2000",
    "REQUEST_TIMEOUT": "10",
    "RATE_LIMIT_STORAGE_URI": "memory://",
    "RATE_LIMIT_PER_MINUTE": "30",
    "RATE_LIMIT_PER_DAY": "500",
    "AUTH_FAILURE_LIMIT": "20 per minute",
    "TRUSTED_PROXY_COUNT": "0",
    "CORS_ALLOWED_ORIGINS": "",
    "SITE_URL": "http://localhost",         # what Flask's test client calls itself
    "MAIL_FROM": "",
    "SMTP_HOST": "",
    "SMTP_PORT": "587",
    "SMTP_USER": "",
    "SMTP_PASSWORD": "",
    "SMTP_SECURITY": "starttls",
    "CONTACT_EMAIL": "",
    "SIGN_UP": "open",
    "MAIL_FOLDER": tempfile.mkdtemp(prefix="tabbas_test_mail_"),
    "ADMIN_PORT": "5002",
    "ADMIN_SECRET_KEY": "only-for-tests-forms",
    "ADMIN_CODE_KEY": "only-for-tests-codes",
    "ADMIN_SITE_URL": "",
    "ADMIN_TRUSTED_PROXY_COUNT": "0",
    "GEOLITE2_DB_PATH": "",
    "GOOGLE_WEB_RISK": "",
    "GOOGLE_WEB_RISK_KEY": "",
    "GOOGLE_WEB_RISK_MONTHLY_LIMIT": "",
    "GOOGLE_WEB_RISK_ACCOUNT_LIMIT": "",
    "GOOGLE_WEB_RISK_SHOW_NO_MATCH": "",
    "CERT_WARNING_LIST": "",
    "CERT_WARNING_LIST_FOLDER": "",
    "LOG_LEVEL": "DEBUG",
    "LOG_TO_FILE": "on",
    "LOG_FORMAT": "[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s",
}
os.environ.update(TEST_ENV)
os.environ["PGOPTIONS"] = f"-c search_path={SCHEMA}"
for _name in ("PGSERVICE", "PGHOSTADDR", "PGPASSWORD", "PGDATABASE"):
    os.environ.pop(_name, None)

# ---------------------------------------------------------------------------
# 3. No outside network
# ---------------------------------------------------------------------------
BLOCKED_ATTEMPTS: list = []
_LOOPBACK = {"localhost", "127.0.0.1", "::1", "", None}


class NetworkBlocked(OSError):
    """A test tried to reach something outside this machine."""


def _check_host(host):
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if host not in _LOOPBACK:
        BLOCKED_ATTEMPTS.append(host)
        raise NetworkBlocked(f"Outside network access is blocked in tests: {host}")


def _guard_socket_method(name, address_position):
    original = getattr(socket.socket, name)

    def guarded(self, *args):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            _check_host(args[address_position][0])
        return original(self, *args)

    setattr(socket.socket, name, guarded)


def _guard_lookup(name):
    original = getattr(socket, name)

    def guarded(host, *args, **kwargs):
        _check_host(host)
        return original(host, *args, **kwargs)

    setattr(socket, name, guarded)


_guard_socket_method("connect", 0)
_guard_socket_method("connect_ex", 0)
_guard_socket_method("sendto", -1)
for _name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
    _guard_lookup(_name)


# ---------------------------------------------------------------------------
# 4. Stand-ins for the machine-learning packages (never installed or loaded)
# ---------------------------------------------------------------------------
class _NoGrad:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _table(data, *args, feature_names=None, **kwargs):
    """Stand-in for xgboost.DMatrix that the fake models can read: columns with names, if there are any."""
    import pandas as pd

    return data if feature_names is None else pd.DataFrame(data, columns=feature_names)


def _install_fake_ml_packages():
    torch = types.ModuleType("torch")
    torch.no_grad = _NoGrad
    torch.nn = types.ModuleType("torch.nn")
    torch.nn.functional = types.ModuleType("torch.nn.functional")
    xgboost = types.ModuleType("xgboost")
    xgboost.DMatrix = _table
    sys.modules.update({
        "torch": torch,
        "torch.nn": torch.nn,
        "torch.nn.functional": torch.nn.functional,
        "xgboost": xgboost,
        # None makes "import transformers" raise ImportError
        "transformers": None,
        "sentence_transformers": None,
    })


_install_fake_ml_packages()


# ---------------------------------------------------------------------------
# 5. Logs go to memory, not to logs/app.log
# ---------------------------------------------------------------------------
class LogStore(logging.Handler):
    """Keeps every formatted record, tracebacks included."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.setFormatter(logging.Formatter(TEST_ENV["LOG_FORMAT"]))
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))

    @property
    def text(self):
        return "\n".join(self.lines)


LOGS = LogStore()
# The application adds its console and file handlers only if there are none yet
_app_logger = logging.getLogger("phishguard")
_app_logger.addHandler(LOGS)
_app_logger.setLevel(logging.DEBUG)
_app_logger.propagate = False
logging.getLogger().addHandler(LOGS)


# ---------------------------------------------------------------------------
# 6. Private schema
# ---------------------------------------------------------------------------
def _admin_connection():
    import psycopg2

    connection = psycopg2.connect(
        host=TEST_ENV["DB_HOST"], port=TEST_ENV["DB_PORT"], dbname=DB_NAME,
        user=TEST_ENV["DB_USER"], password=TEST_ENV["DB_PASSWORD"], connect_timeout=3,
    )
    connection.autocommit = True
    return connection


@pytest.fixture(scope="session")
def database_schema():
    """Create this run's schema, and drop it (and nothing else) at the end."""
    connection = _admin_connection()
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_database()")
        assert cursor.fetchone()[0].endswith("_test")
        cursor.execute(f"CREATE SCHEMA {SCHEMA}")
    connection.close()
    # The application opens its own connection: it must reach the same place
    [where] = run_sql("SELECT current_database() AS name, current_schema() AS schema")
    assert where == {"name": DB_NAME, "schema": SCHEMA}
    yield SCHEMA
    connector = sys.modules.get("backend.community_db.db_connector")
    if connector is not None:
        connector.engine.dispose()
    connection = _admin_connection()
    with connection.cursor() as cursor:
        cursor.execute("SET lock_timeout = '10s'")
        cursor.execute(f"DROP SCHEMA {SCHEMA} CASCADE")
    connection.close()


def run_sql(statement, **parameters):
    """Run one statement in this run's schema; returns rows as dicts."""
    from sqlalchemy import text
    from backend.community_db.db_connector import engine

    with engine.begin() as connection:
        result = connection.execute(text(statement), parameters)
        return [dict(row) for row in result.mappings()] if result.returns_rows else []


def count_rows(table):
    return run_sql(f"SELECT count(*) AS n FROM {table}")[0]["n"]


# ---------------------------------------------------------------------------
# 7. Fake models
# ---------------------------------------------------------------------------
def columns_of(table):
    return {row["name"] for row in run_sql(
        "SELECT column_name AS name FROM information_schema.columns"
        " WHERE table_schema = current_schema() AND table_name = :table", table=table)}


class FakeUrlModel:
    def __init__(self, score=0.9):
        self.score = score
        self.calls = 0

    def predict(self, rows):
        self.calls += 1
        if isinstance(self.score, Exception):
            raise self.score
        return [self.score] * len(rows)


class FakeClassifier:
    is_loaded = True

    def __init__(self, probability=0.8, mode="neural"):
        self.probability = probability
        self.mode = mode
        self.messages = []

    def predict_with_cues(self, text):
        self.messages.append(text)
        if isinstance(self.probability, Exception):
            raise self.probability
        return {
            "label": "phishing" if self.probability >= 0.5 else "legitimate",
            "probability": self.probability,
            "mode": self.mode,
            "cues": {"URGENCY": True, "IMPERSONATION": False,
                     "FEAR": False, "REWARD_BAITING": False},
            "cue_keywords_found": {"URGENCY": ["urgent"], "IMPERSONATION": [],
                                   "FEAR": [], "REWARD_BAITING": []},
        }


class FakeEncoder:
    """Treats every message as the same text, so any stored report matches."""

    _model_name = "fake"
    is_loaded = True
    embedding_dim = 384

    def __init__(self, similarity=0.95, value=1.0):
        self.similarity = similarity
        self.value = value          # every number in the embedding
        self.calls = 0

    def encode(self, text, clean=True):
        import numpy as np

        self.calls += 1
        if isinstance(self.similarity, Exception):
            raise self.similarity
        return np.full(384, self.value, dtype=np.float32)

    def is_known_threat(self, text, embedding_store, threshold=None):
        self.calls += 1
        if isinstance(self.similarity, Exception):
            raise self.similarity
        best = embedding_store[0]
        return {
            "is_threat": self.similarity >= 0.8,
            "similarity": self.similarity,
            "best_match_text": best["text"],
            "best_match_meta": best["meta"],
            "above_threshold": self.similarity >= 0.8,
        }


def need_files(*paths):
    """Skip the test, and name the files, where model files are missing.  They are not in git."""
    if missing := [Path(path).name for path in paths if not Path(path).is_file()]:
        pytest.skip(f"Model files that are not on this computer: {', '.join(missing)}")


def attach_models(application, url=None, message=None, encoder=None):
    from backend.url_extractor.url_risk import RiskCutoffs

    application.config["XGB_MODEL"] = url
    application.config["LINK_MODEL_V3"] = None
    application.config["LINK_MODEL_V3_FAILED"] = False
    application.config["LINK_RULES_IN_USE"] = None
    application.config["LINK_RULES_FAILED"] = False
    # At the app's own limits, so a fake score of 0.9 stays 0.9
    application.config["URL_CUTOFFS"] = RiskCutoffs(0.40, 0.70)
    application.config["NLP_CLASSIFIER"] = message
    application.config["MESSAGE_CUTOFFS"] = RiskCutoffs(0.40, 0.70)
    application.config["SENTENCE_ENCODER"] = encoder
    application.config["ATTACK_STORIES"] = None


# ---------------------------------------------------------------------------
# 8. Fake WHOIS and DNS, at the edge of the third-party libraries
# ---------------------------------------------------------------------------
class FakeAnswer(list):
    ttl = 3600


class Lookups:
    """Records the host names asked for and holds the answers to give."""

    def __init__(self):
        self.whois_hosts = []
        self.dns_hosts = []
        self.whois_error = None
        self.dns_error = None
        self.records = {}       # e.g. {"A": ["203.0.113.7"]}

    def whois(self, domain, *args, **kwargs):
        self.whois_hosts.append(str(domain))
        if self.whois_error:
            raise self.whois_error
        return SimpleNamespace(
            creation_date=datetime(2001, 2, 3),
            expiration_date=datetime(2099, 2, 3),
            registrar="Example Registrar",
        )

    def resolve(self, name, record_type="A", *args, **kwargs):
        import dns.resolver

        self.dns_hosts.append(str(name))
        if self.dns_error:
            raise self.dns_error
        if record_type not in self.records:
            raise dns.resolver.NoAnswer
        return FakeAnswer(self.records[record_type])


@pytest.fixture(autouse=True)
def lookups(monkeypatch):
    import dns.resolver
    import whois

    fake = Lookups()
    fake.real_whois = whois.whois

    class FakeResolver:
        lifetime = timeout = 5.0
        nameservers = []

        def __init__(self, *args, **kwargs):
            pass

        def resolve(self, name, record_type="A", *args, **kwargs):
            return fake.resolve(name, record_type)

        query = resolve

    monkeypatch.setattr(whois, "whois", fake.whois)
    monkeypatch.setattr(dns.resolver, "Resolver", FakeResolver)
    monkeypatch.setattr(dns.resolver, "resolve", fake.resolve)
    _clear_lookup_caches()
    yield fake
    _clear_lookup_caches()


def _clear_lookup_caches():
    for module_name in ("dns_checker", "whois_lookup"):
        module = sys.modules.get(f"backend.url_extractor.{module_name}")
        for value in list(vars(module).values()) if module else []:
            if hasattr(value, "cache_clear"):
                value.cache_clear()


@pytest.fixture(autouse=True)
def no_outside_network():
    """Application code may swallow the error, so check the list as well."""
    BLOCKED_ATTEMPTS.clear()
    yield
    attempts = list(BLOCKED_ATTEMPTS)
    BLOCKED_ATTEMPTS.clear()
    assert not attempts, f"The test tried to reach the outside network: {attempts}"


# ---------------------------------------------------------------------------
# 9. Application, client and logs
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def _session_app(database_schema):
    from backend.app import create_app

    application = create_app()
    application.testing = False      # error handlers must behave as in production
    return application


def _reset_rate_limits():
    from backend import open_pages
    from backend.extensions import limiter

    limiter.reset()
    open_pages.reset()


@pytest.fixture
def app(_session_app):
    """The application with empty tables, fresh counters and working fake models."""
    from backend import limit_hits
    from backend.accounts import background

    background.wait_until_idle()
    limit_hits.reset()
    run_sql("TRUNCATE phishing_reports, genuine_reports, site_corrections, scan_records, api_consumers, users,"
            " given_up_addresses, invitations, limit_hits, known_list_usage, known_list_account_usage, known_list_counts,"
            " known_list_state, known_list_matches CASCADE")
    for saved in saved_mails():
        saved.unlink()
    _reset_rate_limits()
    attach_models(_session_app, FakeUrlModel(), FakeClassifier(), FakeEncoder())
    LOGS.lines.clear()
    yield _session_app
    background.wait_until_idle()
    limit_hits.reset()
    _reset_rate_limits()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def make_app(app, monkeypatch):
    """Build another application from environment variables."""
    from backend.app import create_app
    from backend.extensions import limiter
    from config.settings import Settings, settings

    # The limiter object is shared between applications, so put it back later
    limiter_state = dict(vars(limiter))

    def build(**environment):
        for name, value in environment.items():
            monkeypatch.setenv(name, value)
        for name, value in vars(Settings()).items():
            monkeypatch.setattr(settings, name, value)
        application = create_app()
        attach_models(application, FakeUrlModel(), FakeClassifier(), FakeEncoder())
        return application

    yield build
    vars(limiter).clear()
    vars(limiter).update(limiter_state)


@pytest.fixture
def logs():
    LOGS.lines.clear()
    return LOGS


# ---------------------------------------------------------------------------
# 10. Tokens and requests (newer code only)
# ---------------------------------------------------------------------------
class ApiUser:
    """A token owner with short helpers for the four protected routes."""

    def __init__(self, client, token, consumer_id):
        self.client = client
        self.token = token
        self.id = consumer_id
        self.headers = {"Authorization": f"Bearer {token}"}

    def with_client(self, client):
        return ApiUser(client, self.token, self.id)

    def scan(self, **options):
        body = {key: options.pop(key) for key in ("url", "message", "include_features")
                if key in options}
        return self.client.post("/api/v1/scan", json=body, headers=self.headers, **options)

    def report(self, scan_id, confirmed=True):
        return self.client.post("/api/v1/report", headers=self.headers,
                                json={"scan_id": scan_id, "confirmed": confirmed})

    def answer(self, scan_id, answer="phishing", **more):
        return self.client.post("/api/v1/report", headers=self.headers,
                                json={"scan_id": scan_id, "answer": answer, **more})

    def history(self, query=""):
        return self.client.get(f"/api/v1/history{query}", headers=self.headers)

    def stats(self):
        return self.client.get("/api/v1/stats", headers=self.headers)


@pytest.fixture
def new_user(app, client):
    """Issue a token: new_user(), or new_user(rpm=5)."""
    from backend.community_db.db_connector import get_db
    from backend.community_db.queries import create_api_consumer

    def create(org="Test Org", rpm=None):
        with get_db() as session:
            consumer, token = create_api_consumer(session, org_name=org, rate_limit_rpm=rpm)
            return ApiUser(client, token, consumer.id)

    return create


@pytest.fixture
def user(new_user):
    return new_user()


# ---------------------------------------------------------------------------
# 10b. Accounts
# ---------------------------------------------------------------------------
GOOD_PASSWORD = "violet kettle under maple"


def saved_mails():
    """Files of the emails that were "sent", oldest first."""
    return sorted(Path(TEST_ENV["MAIL_FOLDER"]).glob("*.eml"))


def mails_to(address):
    """Emails to one address, oldest first, once the background work is done."""
    from email import message_from_bytes, policy

    from backend.accounts import background

    background.wait_until_idle()
    mails = [message_from_bytes(path.read_bytes(), policy=policy.default) for path in saved_mails()]
    return [mail for mail in mails if mail["To"] == address]


def code_in(mail):
    """The code after the # of the link in an email."""
    [code] = re.findall(r"https?://\S+#([\w-]+)", mail.get_content())
    return code


def csrf_of(html):
    return re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html).group(1)


class Account:
    """A signed-in account with short helpers.  ``client`` holds its cookies."""

    def __init__(self, client, email, password, user_id):
        self.client = client
        self.email = email
        self.password = password
        self.id = user_id

    @property
    def session_id(self):
        cookie = self.client.get_cookie("tabbas_session")
        return cookie.value if cookie else None

    @property
    def cookies(self):
        """Cookies as {name: value}, for example for a browser."""
        found = {name: self.client.get_cookie(name)
                 for name in ("tabbas_session", "tabbas_browser", "tabbas_form")}
        return {name: cookie.value for name, cookie in found.items() if cookie}

    @property
    def csrf(self):
        from backend.accounts import csrf

        return csrf.token_for("session", self.session_id)

    def post(self, path, **fields):
        return self.client.post(path, data={"csrf_token": self.csrf, **fields})

    def api_post(self, path, body):
        return self.client.post(f"/api/v1/{path}", json=body, headers={"X-CSRF-Token": self.csrf})

    def scan(self, url="http://example.com/", **body):
        return self.api_post("scan", {"url": url, **body})

    def report(self, scan_id, confirmed=True):
        return self.api_post("report", {"scan_id": scan_id, "confirmed": confirmed})

    def answer(self, scan_id, answer="phishing", **more):
        return self.api_post("report", {"scan_id": scan_id, "answer": answer, **more})

    def history(self, query=""):
        return self.client.get(f"/api/v1/history{query}")

    def new_token(self, name="My script"):
        """Make an API token without the page.  Returns an ApiUser."""
        from backend.accounts import store
        from backend.community_db.db_connector import get_db

        with get_db() as session:
            row, token = store.add_token(session, self.id, name)
            return ApiUser(self.client.application.test_client(), token, row.id)


@pytest.fixture
def new_account(app):
    """new_account(), or new_account("ada@example.com", "a long password"): confirmed and signed in."""
    from backend.accounts import passwords, sessions, store
    from backend.community_db.db_connector import get_db
    from backend.community_db.models import User
    from sqlalchemy import func

    def create(email="ada@example.com", password=GOOD_PASSWORD, signed_in=True):
        client = app.test_client()
        with get_db() as session:
            user = User(email=email, password_hash=passwords.hash_password(password),
                        confirmed_at=func.now())
            session.add(user)
            session.flush()
            user_id = user.id
            if signed_in:
                raw = sessions.create(session, user_id)
                browser = store.remember_browser(session, user_id, None)
        if signed_in:
            client.set_cookie("tabbas_session", raw)
            client.set_cookie("tabbas_browser", browser)
        return Account(client, email, password, user_id)

    return create


@pytest.fixture
def account(new_account):
    return new_account()


# ---------------------------------------------------------------------------
# 10c. The admin site
# ---------------------------------------------------------------------------
@pytest.fixture
def admin_app(app):
    """The admin app with empty tables and fresh counters.  Its tables are made anew for each test."""
    from admin.app import create_app
    from admin.models import create_admin_tables, drop_admin_tables
    from backend.community_db.db_connector import engine

    with engine.begin() as connection:
        drop_admin_tables(connection)
        create_admin_tables(connection)
    application = create_app()
    application.testing = False
    return application


@pytest.fixture
def new_admin(admin_app):
    """new_admin("ada"): an admin who is not signed in, see tests/admin_help.py."""
    from tests.admin_help import make_admin

    return lambda name="ada", **options: make_admin(admin_app, name, **options)


@pytest.fixture
def admin(new_admin):
    """A signed-in admin, for requests without a server."""
    return new_admin().signed_in()


@pytest.fixture
def admin_site(admin_app, admin):
    """
    The admin app on a free local port: .url, .admin, and .cookies of a session that is
    signed in, as {name: value}.  .admin.code() is a fresh code.
    """
    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", 0, admin_app, threaded=True)
    admin_app.config["ADMIN_PORT"] = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield SimpleNamespace(url=f"http://127.0.0.1:{server.server_port}", admin=admin, name=admin.name,
                          cookies=admin.cookies, code=admin.code, app=admin_app)
    server.shutdown()
    thread.join()
    server.server_close()


# ---------------------------------------------------------------------------
# 11. A real browser (Google Chrome), for what only a browser can show
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def _chrome():
    from playwright.sync_api import Error, sync_playwright

    with sync_playwright() as playwright:
        try:
            chrome = playwright.chromium.launch(channel="chrome")
        except Error as exc:
            pytest.fail(f"The page tests need Google Chrome: {exc.message.splitlines()[0]}")
        yield chrome
        chrome.close()


@pytest.fixture
def site(app):
    """The application on a free local port, with this test's fake models."""
    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    thread.join()
    server.server_close()


@pytest.fixture
def open_page(_chrome, site):
    """
    open_page("/check", account=..., width=390) opens a page in a fresh browser.

    Every request is recorded in page.requested.  Requests that leave this
    machine are stopped, and they fail the test, as do script errors and
    anything that the Content-Security-Policy had to block.
    """
    contexts, outside, problems = [], [], []

    def open_it(path, token=None, account=None, width=1280, height=900, allow_problems=False, **options):
        context = _chrome.new_context(viewport={"width": width, "height": height}, **options)
        contexts.append(context)

        def check_request(route):
            if route.request.url.startswith((site, "data:", "blob:")):
                route.continue_()
            else:
                outside.append(route.request.url)
                route.abort()

        context.route("**/*", check_request)
        if account:
            context.add_cookies([{"name": name, "value": value, "url": site, "httpOnly": True, "sameSite": "Lax"}
                                 for name, value in account.cookies.items()])
        if token:
            context.add_init_script(
                f"sessionStorage.getItem('test-token-set') || (sessionStorage.setItem('test-token-set', '1'),"
                f" sessionStorage.setItem('phishguard_api_token', {json.dumps(token)}))")
        page = context.new_page()
        page.set_default_timeout(5000)
        page.requested = []
        page.on("request", lambda request: page.requested.append(request.url))
        if not allow_problems:
            page.on("pageerror", lambda error: problems.append(str(error)))
            page.on("console", lambda message: problems.append(message.text)
                    if message.type == "error" and "Failed to load resource" not in message.text else None)
        page.goto(site + path)
        return page

    yield open_it
    for context in contexts:
        context.close()
    assert not outside, f"The page tried to load something from outside: {outside}"
    assert not problems, problems


def insert_ownerless_scan(url="http://example.com/", message=None):
    """A scan written with only the columns that every schema version has."""
    return run_sql(
        "INSERT INTO scan_records (url_scanned, message_scanned, combined_score, verdict,"
        " cues_detected, scan_type) VALUES (:url, :message, 0.9, 'phishing', :cues, 'url')"
        " RETURNING id",
        url=url, message=message, cues=json.dumps(["URGENCY"]),
    )[0]["id"]


@pytest.fixture
def broken_database(monkeypatch):
    """Call it to make every new database connection fail."""
    import psycopg2
    from backend.community_db.db_connector import engine

    def refuse(*args, **kwargs):
        raise psycopg2.OperationalError("connection refused (test)")

    def break_it():
        engine.dispose()
        monkeypatch.setattr(psycopg2, "connect", refuse)

    return break_it


def tracked_files(*suffixes):
    """Project files with these suffixes, without tests, downloads and generated folders."""
    skipped = {"venv", "tests", "logs", "models", "raw", "__pycache__"}
    for path in sorted(PROJECT_ROOT.rglob("*")):
        folders = path.relative_to(PROJECT_ROOT).parts[:-1]
        if any(name in skipped or name.startswith(".") for name in folders):
            continue
        if path.is_file() and path.suffix in suffixes:
            yield path
