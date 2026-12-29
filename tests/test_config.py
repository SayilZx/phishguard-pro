"""R4 (CORS), R6 and R8 (start-up checks, debug, private logs) and the test guard."""

import ast
import getpass
import json
import os
import subprocess
import sys

import pytest

from tests.conftest import (
    PROJECT_ROOT, TEST_ENV, FakeClassifier, FakeEncoder, FakeUrlModel, attach_models, run_sql,
)

SAFE_PRODUCTION = {
    "FLASK_ENV": "production",
    "FLASK_SECRET_KEY": "3f9c1b7e5a2d4860917c6e8b0a4d2f13",
    "RATE_LIMIT_STORAGE_URI": "redis://127.0.0.1:1/0",
    "FLASK_DEBUG": "",
    "SITE_URL": "https://tabbas.example.com",
    "MAIL_FROM": "Tabbas <hello@example.com>",
    "SMTP_HOST": "mail.example.com",
    "CONTACT_EMAIL": "hello@example.com",
}


# --- The safety check of this test suite -------------------------------------

def run_pytest(tmp_path, database):
    """Start pytest on another database, with a psycopg2 that only leaves a trace."""
    trace = tmp_path / "connected"
    (tmp_path / "psycopg2.py").write_text(f"open({str(trace)!r}, 'w').close()\n")
    environment = dict(os.environ, TEST_DB_NAME=database, PYTHONPATH=str(tmp_path))
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "tests/test_nlp_engine.py"],
        cwd=PROJECT_ROOT, env=environment, capture_output=True, text=True, timeout=30)
    return result, trace.exists()


@pytest.mark.parametrize("database", ["phishguard", "phishguard_test_copy", "",
                                      "phishguard dbname=other_test"])
def test_suite_refuses_a_database_that_is_not_for_tests(tmp_path, database):
    result, connected = run_pytest(tmp_path, database)
    assert result.returncode != 0
    assert "Refusing to run" in result.stdout + result.stderr
    assert "passed" not in result.stdout
    assert not connected


def connection_used_by_the_suite(tmp_path, **variables):
    """Load conftest.py in a new process, with a psycopg2 that records its arguments."""
    (tmp_path / "psycopg2.py").write_text(
        "import json, types\n"
        "def connect(**arguments):\n"
        "    print('CONNECT ' + json.dumps(arguments))\n"
        "    return types.SimpleNamespace()\n")
    code = ("import json; from tests import conftest; conftest._admin_connection()\n"
            "print('APP ' + json.dumps(conftest.TEST_ENV))")
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith("TEST_DB_")}
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=PROJECT_ROOT, text=True, capture_output=True, timeout=30,
        env={**environment, "PYTHONPATH": str(tmp_path), **variables})
    assert result.returncode == 0, result.stderr
    lines = dict(line.split(" ", 1) for line in result.stdout.splitlines())
    return json.loads(lines["CONNECT"]), json.loads(lines["APP"])


def test_suite_reads_the_database_connection_from_the_environment(tmp_path):
    connect, application = connection_used_by_the_suite(
        tmp_path, TEST_DB_HOST="db.example", TEST_DB_PORT="6543",
        TEST_DB_USER="tester", TEST_DB_PASSWORD="only-a-test", TEST_DB_NAME="other_test")
    expected = {"host": "db.example", "port": "6543", "user": "tester",
                "password": "only-a-test", "dbname": "other_test"}
    assert {name: str(connect.get(name)) for name in expected} == expected
    # The application under test must use the same database
    assert {name: application[f"DB_{variable}"] for name, variable in (
        ("host", "HOST"), ("port", "PORT"), ("user", "USER"),
        ("password", "PASSWORD"), ("dbname", "NAME"))} == expected


@pytest.mark.parametrize("name, value", [
    ("DB_PASSWORD", "p@ss/w%41rd:?#"), ("DB_USER", "o'neil@corp"),
    ("DB_HOST", "::1"), ("DB_HOST", "/tmp"),
    ("DB_PASSWORD", "x@127.0.0.1:5432/other_database?application_name="),
])
def test_special_characters_do_not_change_the_database_connection(monkeypatch, name, value):
    """Otherwise a password could send the tests to a database that is not for tests."""
    from sqlalchemy import create_engine
    from config.settings import Settings

    monkeypatch.setenv(name, value)
    engine = create_engine(Settings().DATABASE_URL)
    _, arguments = engine.dialect.create_connect_args(engine.url)
    assert {key: str(arguments.get(key) or "") for key in
            ("host", "port", "user", "password", "dbname")} == {
        "host": os.environ["DB_HOST"], "port": os.environ["DB_PORT"],
        "user": os.environ["DB_USER"], "password": os.environ["DB_PASSWORD"],
        "dbname": os.environ["DB_NAME"]}
    assert not set(arguments) - {"host", "port", "user", "password", "dbname"}


@pytest.mark.parametrize("empty", [{}, {"TEST_DB_HOST": "", "TEST_DB_PORT": "", "TEST_DB_USER": "",
                                        "TEST_DB_PASSWORD": ""}], ids=["missing", "empty"])
def test_suite_connects_as_the_system_user_by_default(tmp_path, empty):
    connect, application = connection_used_by_the_suite(tmp_path, LOGNAME="someone-else", **empty)
    assert connect["user"] == application["DB_USER"] == "someone-else"
    assert (connect["host"], connect["port"]) == ("127.0.0.1", "5432")
    assert connect["dbname"] == "phishguard_test"
    assert not connect["password"]


def test_suite_blocks_the_outside_network():
    import socket
    from tests.conftest import BLOCKED_ATTEMPTS, NetworkBlocked

    with pytest.raises(NetworkBlocked):
        socket.create_connection(("192.0.2.1", 80), timeout=1)
    with pytest.raises(NetworkBlocked):
        socket.getaddrinfo("example.com", 80)
    assert BLOCKED_ATTEMPTS == ["192.0.2.1", "example.com"]
    BLOCKED_ATTEMPTS.clear()


def test_suite_sets_every_variable_that_settings_reads():
    """Otherwise a developer's .env file could change the test results."""
    assert settings_variables() <= set(TEST_ENV)


def settings_variables():
    """Names passed to os.getenv, os.environ.get and the _env_* helpers in settings.py."""
    tree = ast.parse((PROJECT_ROOT / "config" / "settings.py").read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
            function = ast.unparse(node.func)
            if function in ("os.getenv", "os.environ.get") or function.startswith("_env"):
                names.add(node.args[0].value)
    assert "DB_NAME" in names
    return names


# --- R4: CORS ----------------------------------------------------------------

ALLOWED = "https://app.example.com"
CORS_HEADERS = ("Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
                "Access-Control-Allow-Headers", "Access-Control-Allow-Methods")


def preflight(client, origin):
    return client.options("/api/v1/scan", headers={
        "Origin": origin, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization, content-type"})


def test_r4_no_cors_headers_by_default(client, user):
    headers = dict(user.headers, Origin=ALLOWED)
    for response in (client.get("/api/v1/stats", headers=headers), preflight(client, ALLOWED),
                     client.get("/api/v1/health", headers={"Origin": ALLOWED})):
        assert not [name for name in CORS_HEADERS if name in response.headers]


@pytest.fixture
def cors_client(make_app):
    return make_app(
        CORS_ALLOWED_ORIGINS=f"{ALLOWED}, https://admin.example.com:8443").test_client()


@pytest.mark.parametrize("origin", [ALLOWED, "https://admin.example.com:8443"])
def test_r4_listed_origin_is_allowed(user, cors_client, origin):
    response = cors_client.get("/api/v1/stats", headers=dict(user.headers, Origin=origin))
    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == origin

    before = preflight(cors_client, origin)         # a browser sends no token here
    assert before.status_code in (200, 204)
    assert before.headers["Access-Control-Allow-Origin"] == origin
    allowed = before.headers["Access-Control-Allow-Headers"].lower()
    assert "authorization" in allowed and "content-type" in allowed


def test_r4_allowed_origin_can_read_the_401(user, cors_client):
    response = cors_client.get("/api/v1/stats", headers={"Origin": ALLOWED})
    assert response.status_code == 401
    assert response.headers["Access-Control-Allow-Origin"] == ALLOWED


@pytest.mark.parametrize("origin", [
    "https://other.example", "https://app.example.com.evil.example", "https://evilapp.example.com",
    "https://appXexample.com", "https://app-example.com", "http://app.example.com",
    "https://app.example.com:8443", "https://sub.app.example.com", "https://admin.example.com",
    "https://app.example.com@evil.example", "null",
])
def test_r4_unlisted_and_lookalike_origins_are_not_allowed(user, cors_client, origin):
    response = cors_client.get("/api/v1/stats", headers=dict(user.headers, Origin=origin))
    for reply in (response, preflight(cors_client, origin)):
        assert "Access-Control-Allow-Origin" not in reply.headers


def test_r4_no_page_may_reach_the_app_in_a_private_network(cors_client):
    """Browsers ask first when a public page calls an address inside a private network."""
    reply = cors_client.options("/api/v1/scan", headers={
        "Origin": ALLOWED, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Private-Network": "true"})
    assert reply.headers["Access-Control-Allow-Origin"] == ALLOWED
    assert reply.headers.get("Access-Control-Allow-Private-Network", "false") == "false"


@pytest.mark.parametrize("path", ["/check", "/static/css/style.css", "/API/v1/health"])
def test_r4_only_the_api_gets_cors_headers(cors_client, path):
    reply = cors_client.get(path, headers={"Origin": ALLOWED})
    assert not [name for name in CORS_HEADERS if name in reply.headers]


# --- R6 and R8: production refuses unsafe settings ---------------------------

UNSAFE = {
    "default_key": {"FLASK_SECRET_KEY": "dev-secret-change-in-production"},
    "example_key": {"FLASK_SECRET_KEY": "your_secret_key_here"},
    "empty_key": {"FLASK_SECRET_KEY": ""},
    "blank_key": {"FLASK_SECRET_KEY": "   "},
    "short_key": {"FLASK_SECRET_KEY": "kT9xQ2vLm4Zr7Bw1Yd6Hs8Jn3Pf5Gc0"},      # 31 characters
    "no_site_address": {"SITE_URL": ""},
    "site_address_without_https": {"SITE_URL": "http://tabbas.example.com"},
    "site_address_with_a_path": {"SITE_URL": "https://tabbas.example.com/app"},
    "no_sender": {"MAIL_FROM": ""},
    "sender_with_two_addresses": {"MAIL_FROM": "a@example.com, b@example.com"},
    "no_contact": {"CONTACT_EMAIL": ""},
    "contact_with_a_name": {"CONTACT_EMAIL": "Tabbas <hello@example.com>"},
    "contact_with_two_addresses": {"CONTACT_EMAIL": "a@example.com,b@example.com"},
    "contact_with_a_subject": {"CONTACT_EMAIL": "hello@example.com?subject=x"},
    "contact_without_a_site": {"CONTACT_EMAIL": "hello@localhost"},
    "contact_with_a_mark": {"CONTACT_EMAIL": 'hello"@example.com'},
    "no_mail_server": {"SMTP_HOST": ""},
    "mail_without_encryption": {"SMTP_SECURITY": "none"},
    "mail_user_without_password": {"SMTP_USER": "tabbas"},
    "short_key_with_spaces": {"FLASK_SECRET_KEY": "  kT9xQ2vLm4Zr7Bw  " + " " * 20},
    "memory_storage": {"RATE_LIMIT_STORAGE_URI": "memory://"},
    "memory_storage_upper_case": {"RATE_LIMIT_STORAGE_URI": "MEMORY://"},
    "empty_storage": {"RATE_LIMIT_STORAGE_URI": ""},
    "debug": {"FLASK_DEBUG": "true"},
    "rules_without_approval": {"LINK_RULES": "preview"},
    "sign_up_for_some": {"SIGN_UP": "closed"},
    "log_to_somewhere": {"LOG_TO_FILE": "logs/other.log"},
}


@pytest.mark.parametrize("environment", ["production", "staging", "Production", "", "developement"])
@pytest.mark.parametrize("change", UNSAFE.values(), ids=UNSAFE.keys())
def test_r6_r8_production_refuses_unsafe_settings(make_app, environment, change):
    """Every name except development and testing counts as production."""
    with pytest.raises(RuntimeError) as refusal:
        make_app(**{**SAFE_PRODUCTION, **change, "FLASK_ENV": environment})
    assert SAFE_PRODUCTION["FLASK_SECRET_KEY"] not in str(refusal.value)


@pytest.mark.parametrize("change", UNSAFE.values(), ids=UNSAFE.keys())
def test_r6_r8_missing_flask_env_is_production(make_app, monkeypatch, change):
    from config.settings import Settings

    monkeypatch.delenv("FLASK_ENV")
    assert Settings().is_production
    with pytest.raises(RuntimeError, match="FLASK_ENV"):
        make_app(**{**{name: value for name, value in SAFE_PRODUCTION.items()
                       if name != "FLASK_ENV"}, **change})


@pytest.mark.parametrize("value", [None, "", "   "])
def test_r8_missing_or_empty_flask_env_is_reported_as_production(monkeypatch, value):
    from config.settings import Settings

    monkeypatch.delenv("FLASK_ENV")
    if value is not None:
        monkeypatch.setenv("FLASK_ENV", value)
    assert Settings().FLASK_ENV == "production"


def test_r8_secret_key_length_limit(make_app):
    """31 characters are refused and 32 are enough."""
    key = "kT9xQ2vLm4Zr7Bw1Yd6Hs8Jn3Pf5Gc0A"
    assert len(key) == 32
    make_app(**{**SAFE_PRODUCTION, "FLASK_SECRET_KEY": key})
    with pytest.raises(RuntimeError, match="FLASK_SECRET_KEY.*32"):
        make_app(**{**SAFE_PRODUCTION, "FLASK_SECRET_KEY": key[:31]})


def test_r8_short_key_is_fine_in_development(make_app):
    make_app(FLASK_ENV="development", FLASK_SECRET_KEY="short")


def test_r8_secret_key_is_never_printed(make_app, logs, capfd):
    from config.settings import Settings

    short = "kT9xQ2vLm4Zr7Bw1"
    with pytest.raises(RuntimeError) as refusal:
        make_app(**{**SAFE_PRODUCTION, "FLASK_SECRET_KEY": short})
    shown = str(refusal.value) + repr(Settings())
    make_app(**SAFE_PRODUCTION)
    shown += repr(Settings())
    printed = capfd.readouterr()
    shown += logs.text + printed.out + printed.err
    for key in (short, SAFE_PRODUCTION["FLASK_SECRET_KEY"]):
        assert key not in shown and key[:8] not in shown and key[-8:] not in shown


def test_database_password_is_not_shown_when_settings_are_printed(monkeypatch):
    from config.settings import Settings

    monkeypatch.setenv("DB_PASSWORD", "Vq8Zt3-database-password")
    settings = Settings()
    assert settings.DB_PASSWORD == "Vq8Zt3-database-password"
    for shown in (repr(settings), str(settings), f"{settings}",
                  repr(settings.DATABASE_URL), str(settings.DATABASE_URL)):
        assert "Vq8Zt3" not in shown and "DB_PASSWORD" not in shown


# --- HTTPS -------------------------------------------------------------------

def https_app(make_app, monkeypatch, environment):
    from flask import session
    from backend.extensions import limiter

    application = make_app(**{**SAFE_PRODUCTION, "FLASK_ENV": environment})
    monkeypatch.setattr(limiter, "enabled", False)      # there is no Redis to count in

    @application.route("/test-session")
    def set_session():
        session["seen"] = True
        return "ok"

    return application.test_client()


def test_production_sends_hsts_and_secure_cookies(make_app, monkeypatch):
    client = https_app(make_app, monkeypatch, "production")
    for path in ("/", "/api/v1/stats", "/no-such-page"):
        header = client.get(path, base_url="https://localhost").headers["Strict-Transport-Security"]
        assert int(header.split(";")[0].removeprefix("max-age=")) >= 180 * 24 * 3600
        # Other sites on the same domain are not this application's business
        assert "includesubdomains" not in header.lower() and "preload" not in header.lower()
    cookie = client.get("/test-session", base_url="https://localhost").headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie


def test_production_does_not_redirect_to_https(make_app, monkeypatch):
    response = https_app(make_app, monkeypatch, "production").get("/", base_url="http://localhost")
    assert response.status_code == 200
    assert "Strict-Transport-Security" not in response.headers     # not valid over HTTP


def test_hsts_behind_trusted_proxies(make_app, monkeypatch):
    """Every proxy adds an entry; the count says which one to believe."""
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "2")
    client = https_app(make_app, monkeypatch, "production")
    for forwarded, sent in (("https, http", True), ("http, http", False)):
        response = client.get("/", base_url="http://localhost",
                              headers={"X-Forwarded-Proto": forwarded})
        assert ("Strict-Transport-Security" in response.headers) is sent


@pytest.mark.parametrize("environment", ["development", "testing"])
def test_no_hsts_or_secure_cookies_outside_production(make_app, monkeypatch, environment):
    client = https_app(make_app, monkeypatch, environment)
    assert "Strict-Transport-Security" not in client.get(
        "/", base_url="https://localhost").headers
    cookie = client.get("/test-session", base_url="http://localhost").headers["Set-Cookie"]
    assert "Secure" not in cookie


def test_r8_production_starts_with_safe_settings(make_app):
    application = make_app(**SAFE_PRODUCTION)
    assert application.debug is False


@pytest.mark.parametrize("environment", ["development", "testing"])
def test_r8_defaults_are_fine_outside_production(make_app, monkeypatch, environment):
    for name in ("FLASK_SECRET_KEY", "RATE_LIMIT_STORAGE_URI", "FLASK_DEBUG"):
        monkeypatch.delenv(name)
    assert make_app(FLASK_ENV=environment).debug is False


@pytest.mark.parametrize("change", [UNSAFE["default_key"], UNSAFE["memory_storage"]],
                         ids=["default_key", "memory_storage"])
def test_r6_r8_production_process_exits_with_an_error(change):
    """The same check in a separate process that reads a real environment."""
    code = ("import logging; logging.getLogger('phishguard').addHandler(logging.NullHandler())\n"
            "from backend.app import create_app; create_app(); print('STARTED')")
    result = subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, text=True,
                            env={**os.environ, **SAFE_PRODUCTION, **change},
                            capture_output=True, timeout=30)
    assert result.returncode != 0
    assert "STARTED" not in result.stdout
    assert next(iter(change)) in result.stderr      # names the variable to fix


def test_r4_production_refuses_every_origin(make_app):
    with pytest.raises(RuntimeError, match="CORS_ALLOWED_ORIGINS"):
        make_app(**SAFE_PRODUCTION, CORS_ALLOWED_ORIGINS="*")


@pytest.mark.parametrize("origin", [
    "https://example.com/", "https://example.com/app", "example.com", "ftp://example.com",
    "https://*.example.com", "https://.*", "https://user@example.com", "https://a.example b.example",
])
@pytest.mark.parametrize("before", ["", "https://good.example,"])
def test_r4_malformed_origin_is_refused(make_app, before, origin):
    """Such an entry could never match, or could match too much."""
    with pytest.raises(RuntimeError, match="CORS_ALLOWED_ORIGINS"):
        make_app(CORS_ALLOWED_ORIGINS=before + origin)


def test_r6_negative_proxy_count_is_refused(make_app):
    with pytest.raises(RuntimeError, match="TRUSTED_PROXY_COUNT"):
        make_app(TRUSTED_PROXY_COUNT="-1")


# --- R8: debug ---------------------------------------------------------------

@pytest.mark.parametrize("value, enabled", [
    (None, False), ("", False), ("0", False), ("false", False), ("off", False), ("no", False),
    ("maybe", False), ("1", True), ("true", True), ("TRUE", True), ("yes", True), ("on", True),
])
@pytest.mark.parametrize("environment", ["development", "testing"])
def test_r8_debug_only_when_explicitly_enabled(make_app, monkeypatch, environment, value, enabled):
    from config.settings import Settings

    monkeypatch.setenv("FLASK_ENV", environment)
    monkeypatch.delenv("FLASK_DEBUG")
    if value is not None:
        monkeypatch.setenv("FLASK_DEBUG", value)
    assert Settings().FLASK_DEBUG is enabled
    if not enabled:
        assert make_app().debug is False


# --- R8: message contents stay out of the logs -------------------------------

MARKER = "Qz7vKp2mWx"
MESSAGE = f"{MARKER} please pay at http://{MARKER}.example/{MARKER} now, {MARKER}"


def assert_private(logs, capfd):
    printed = capfd.readouterr()
    text = (logs.text + printed.out + printed.err).lower()
    assert logs.lines                               # something was logged
    assert MARKER.lower()[:6] not in text
    assert MARKER.lower()[-6:] not in text


def test_r8_successful_scan_report_and_history_log_no_message(user, logs, capfd):
    first = user.scan(url="http://example.com/", message=MESSAGE).get_json()["scan_id"]
    assert user.report(first).status_code == 201
    run_sql("INSERT INTO phishing_reports (message_embedding, attack_types, confidence, report_count, source)"
            " VALUES (:vector, '[]', 0.9, 1, 'seed')", vector=str([1.0] * 384))
    second = user.scan(message=MESSAGE)             # now also compared with an example
    assert second.get_json()["similarity_result"] is not None
    assert MARKER in user.history().get_data(as_text=True)
    assert_private(logs, capfd)


@pytest.mark.parametrize("body", [
    {"message": MESSAGE, "url": 5},
    {"message": [MESSAGE]},
    {"message": MESSAGE, MARKER: 1},
    {"message": MESSAGE * 1000},
    {"message": "\x00" + MESSAGE},
], ids=["bad_url", "bad_type", "unknown_field", "too_long", "nul"])
def test_r8_validation_error_logs_no_message(user, client, logs, capfd, body):
    assert client.post("/api/v1/scan", json=body, headers=user.headers).status_code == 422
    assert_private(logs, capfd)


def test_r8_cut_off_json_logs_no_message(user, client, logs, capfd):
    response = client.post("/api/v1/scan", data='{"message": "' + MESSAGE, headers=user.headers,
                           content_type="application/json")
    assert response.status_code == 422
    assert_private(logs, capfd)


def test_r8_model_exceptions_log_no_message(app, user, logs, capfd):
    """The exceptions quote the message, as real libraries do."""
    user.report(user.scan(message="An earlier message").get_json()["scan_id"])
    error = ValueError(f"cannot process {MESSAGE!r}")
    attach_models(app, FakeUrlModel(error), FakeClassifier(error), FakeEncoder(error))
    assert user.scan(url="http://example.com/", message=MESSAGE).status_code == 503
    attach_models(app, FakeUrlModel(), FakeClassifier(), FakeEncoder(error))
    scan = user.scan(message=MESSAGE)
    assert scan.status_code == 200
    assert user.report(scan.get_json()["scan_id"]).status_code == 200      # no link, so nothing to share
    assert_private(logs, capfd)


def test_r8_real_classifier_logs_no_message(app, user, logs, capfd, monkeypatch):
    from backend.nlp_engine.distilbert_classifier import DistilBertClassifier
    from backend.nlp_engine.sentence_encoder import SentenceEncoder

    def broken(text, *args, **kwargs):
        raise ValueError(f"cannot process {text!r}")

    classifier, encoder = DistilBertClassifier(), SentenceEncoder()
    classifier._mode, classifier._model, classifier._tokenizer = "neural", broken, broken
    encoder._model = type("Model", (), {"encode": staticmethod(broken)})()
    attach_models(app, FakeUrlModel(), classifier, encoder)
    assert user.scan(url="http://example.com/", message=MESSAGE).status_code == 200
    assert_private(logs, capfd)


@pytest.mark.parametrize("change", [
    "ALTER TABLE scan_records RENAME COLUMN message_scanned TO moved",
    "ALTER TABLE scan_records ADD CONSTRAINT refuse CHECK (message_scanned IS NULL) NOT VALID",
], ids=["missing_column", "constraint"])
def test_r8_database_error_logs_no_message(user, logs, capfd, change):
    """PostgreSQL and SQLAlchemy both quote the values in their messages."""
    run_sql(change)
    try:
        response = user.scan(message=MESSAGE)
    finally:
        run_sql("ALTER TABLE scan_records RENAME COLUMN moved TO message_scanned"
                if "moved" in change else "ALTER TABLE scan_records DROP CONSTRAINT refuse")
    assert response.status_code == 503
    assert MARKER not in response.get_data(as_text=True)
    assert_private(logs, capfd)


def test_r8_sql_logging_of_debug_mode_shows_no_message(user, logs, capfd):
    """FLASK_DEBUG=true makes SQLAlchemy log every statement."""
    from backend.community_db.db_connector import engine

    engine.echo = True
    try:
        assert user.scan(message=MESSAGE).status_code == 200
    finally:
        engine.echo = False
    assert "INSERT INTO scan_records" in logs.text
    assert_private(logs, capfd)


def test_r8_logs_name_only_the_host_of_a_url(user, logs, capfd):
    """URLs can hold passwords and addresses.  Checked at the default level, INFO."""
    url = f"http://{MARKER}:{MARKER}@example.com/{MARKER}?mail={MARKER}#{MARKER}"
    assert user.report(user.scan(url=url).get_json()["scan_id"]).status_code == 201
    logs.lines[:] = [line for line in logs.lines if "[DEBUG]" not in line]
    assert "example.com" in logs.text
    assert_private(logs, capfd)
