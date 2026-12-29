"""The landing, About, privacy and Credits pages stay open when the counters or the database are down.  Nothing else does."""

import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.accounts_help import ADA
from tests.conftest import GOOD_PASSWORD, attach_models, run_sql

OPEN = ["/", "/privacy", "/about", "/credits"]
CLOSED = ["/api/v1/health", "/sign-in", "/sign-up", "/forgot-password", "/change-email", "/check", "/history",
          "/account", "/dashboard"]
DEAD_REDIS = "redis://127.0.0.1:1/0"


@pytest.fixture
def silent_redis():
    """A server that takes connections and never says anything.  Gives its address and its connections."""
    server = socket.create_server(("127.0.0.1", 0))
    connections = []

    def accept():
        while True:
            try:
                connections.append(server.accept()[0])
            except OSError:
                return

    threading.Thread(target=accept, daemon=True).start()
    yield f"redis://127.0.0.1:{server.getsockname()[1]}/0", connections
    server.close()
    for connection in connections:
        connection.close()


@pytest.fixture
def lookups_of_sessions(monkeypatch):
    """Counts how often a session is really looked up."""
    from backend.accounts import sessions

    asked, find = [], sessions.find
    monkeypatch.setattr(sessions, "find", lambda *a: (asked.append(1), find(*a))[1])
    return asked


def later(monkeypatch, seconds):
    real = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: real() + seconds)


# --- What stays open --------------------------------------------------------------

@pytest.mark.parametrize("path", OPEN)
def test_open_without_the_counters(make_app, account, path):
    client = make_app(RATE_LIMIT_STORAGE_URI=DEAD_REDIS).test_client()
    assert client.get(path).status_code == 200
    client.set_cookie("tabbas_session", account.session_id)
    page = client.get(path)
    assert page.status_code == 200 and "Your scans" in page.text        # still signed in
    assert page.headers["Cache-Control"] == "no-store" and "Content-Security-Policy" in page.headers


@pytest.mark.parametrize("path", OPEN)
def test_open_without_the_database(account, broken_database, path):
    broken_database()
    for _ in range(3):
        page = account.client.get(path)
        assert page.status_code == 200 and "Your scans" not in page.text


def test_the_app_starts_and_shows_both_pages_with_everything_down(make_app, account, broken_database):
    broken_database()
    application = make_app(RATE_LIMIT_STORAGE_URI=DEAD_REDIS)
    client = application.test_client()
    client.set_cookie("tabbas_session", "any cookie")
    assert not application.config["DB_READY"]
    for path in OPEN * 2:
        assert client.get(path).status_code == 200
    assert client.get("/static/css/style.css").status_code == 200
    for path in CLOSED:
        assert client.get(path).status_code == 503, path


@pytest.mark.parametrize("path", CLOSED)
def test_everything_else_refuses_without_the_counters(make_app, account, path):
    client = make_app(RATE_LIMIT_STORAGE_URI=DEAD_REDIS).test_client()
    client.set_cookie("tabbas_session", account.session_id)
    client.get("/")                                 # the counting in this process is for the open pages only
    assert client.get(path).status_code == 503


@pytest.mark.parametrize("path", ["/sign-in", "/sign-up", "/forgot-password", "/account/email", "/change-email"])
def test_forms_refuse_without_the_counters(make_app, account, path):
    client = make_app(RATE_LIMIT_STORAGE_URI=DEAD_REDIS).test_client()
    client.set_cookie("tabbas_session", account.session_id)
    client.get("/")
    answer = client.post(path, data={"csrf_token": account.csrf, "email": ADA, "password": GOOD_PASSWORD})
    assert answer.status_code == 503


def test_cleaning_up_cannot_close_the_pages(client, monkeypatch, broken_database):
    from backend.accounts import background, jobs

    broken_database()
    monkeypatch.setattr(jobs, "_last_purge", float("-inf"))
    assert client.get("/").status_code == 200
    background.wait_until_idle()

    def refuse(*args):
        raise RuntimeError("no more threads")

    monkeypatch.setattr(jobs, "_last_purge", float("-inf"))
    monkeypatch.setattr(background, "later", refuse)
    assert client.get("/privacy").status_code == 200


# --- Counting ---------------------------------------------------------------------

@pytest.mark.parametrize("store", ["memory://", DEAD_REDIS])
@pytest.mark.parametrize("path", OPEN)
def test_both_pages_have_the_usual_limit(make_app, store, path):
    client = make_app(RATE_LIMIT_STORAGE_URI=store).test_client()
    # In the middle of a minute, so that no new one begins meanwhile
    if time.time() % 60 > 50:
        time.sleep(61 - time.time() % 60)
    assert {client.get(path).status_code for _ in range(60)} == {200}
    answer = client.get(path)
    assert answer.status_code == 429 and "Too many page loads" in answer.text
    assert 1 <= int(answer.headers["Retry-After"]) <= 61 and answer.headers["Retry-After"] in answer.text
    assert client.get(path, environ_base={"REMOTE_ADDR": "192.0.2.9"}).status_code == 200
    other = OPEN[1 - OPEN.index(path)]
    assert client.get(other).status_code == 200     # each page has its own count, as before


def test_one_ipv6_network_is_one_place_also_in_this_process(make_app, monkeypatch):
    client = make_app(RATE_LIMIT_STORAGE_URI=DEAD_REDIS).test_client()
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    answers = [client.get("/", environ_base={"REMOTE_ADDR": f"2001:db8::{n:x}"}).status_code for n in range(61)]
    assert answers == [200] * 60 + [429]


def test_the_limit_can_be_switched_off(client, monkeypatch):
    from backend.extensions import limiter

    monkeypatch.setattr(limiter, "enabled", False)
    assert {client.get("/").status_code for _ in range(70)} == {200}


def test_the_count_in_this_process_ends_and_stays_small(monkeypatch):
    from backend import open_pages

    now = 6_000_000.0
    monkeypatch.setattr(time, "time", lambda: now)
    counter = open_pages.LocalCounter()
    assert [counter.wait_for(("ada", "index")) for _ in range(61)] == [None] * 60 + [60]
    now += 60
    assert counter.wait_for(("ada", "index")) is None and len(counter._counts) == 1
    monkeypatch.setattr(open_pages, "MAX_ADDRESSES", 100)
    for number in range(1000):
        counter.wait_for((f"address {number}", "index"))
        assert len(counter._counts) <= 100


# --- Not waiting again and again ----------------------------------------------------

def test_a_silent_store_is_not_asked_by_every_page_load(make_app, silent_redis, monkeypatch):
    uri, connections = silent_redis
    client = make_app(RATE_LIMIT_STORAGE_URI=uri).test_client()
    start = time.monotonic()
    assert client.get("/").status_code == 200
    first = time.monotonic() - start
    assert 0.5 < first < 6                          # short timeouts, one more try
    asked = len(connections)
    start = time.monotonic()
    for path in OPEN * 5:
        assert client.get(path).status_code == 200
    assert time.monotonic() - start < 0.5 and len(connections) == asked
    # A form is different: it always asks, and refuses
    assert client.get("/sign-in").status_code == 503
    assert len(connections) > asked
    asked = len(connections)
    later(monkeypatch, 6)
    assert client.get("/").status_code == 200 and len(connections) > asked


def test_only_one_request_at_a_time_tries_again(monkeypatch):
    from backend import open_pages

    part = open_pages.Break()
    assert part.begin() and part.begin()            # nothing is known to be down
    part.end(True)
    assert part.begin()
    part.end(False)
    assert not part.begin()
    later(monkeypatch, 6)
    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(lambda _: part.begin(), range(40))) == 1
    part.end(False)
    assert not part.begin()                         # it failed again: wait again
    later(monkeypatch, 12)
    assert part.begin()
    part.end(True)
    assert part.begin() and part.begin()


def test_a_session_is_not_looked_up_by_every_page_load(account, broken_database, monkeypatch):
    from backend.community_db import db_connector
    from backend.api import auth

    tries, get_db = [], db_connector.get_db
    monkeypatch.setattr(auth, "get_db", lambda: (tries.append(1), get_db())[1])
    broken_database()
    for path in OPEN * 5:
        assert account.client.get(path).status_code == 200
    assert len(tries) == 1
    # Pages and requests that must know always ask
    for path in ("/account", "/check", "/api/v1/history", "/sign-in"):
        before = len(tries)
        account.client.get(path)
        assert len(tries) == before + 1, path
    later(monkeypatch, 6)
    account.client.get("/")
    assert len(tries) == 6


def test_the_menu_comes_back_with_the_database(account, monkeypatch, lookups_of_sessions):
    import psycopg2
    from backend.community_db.db_connector import engine

    connect = psycopg2.connect

    def refuse(*args, **kwargs):
        raise psycopg2.OperationalError("connection refused (test)")

    engine.dispose()
    monkeypatch.setattr(psycopg2, "connect", refuse)
    assert "Your scans" not in account.client.get("/").text
    monkeypatch.setattr(psycopg2, "connect", connect)
    assert "Your scans" not in account.client.get("/").text         # not asked yet
    assert account.client.get("/account").status_code == 200         # the others ask at once
    later(monkeypatch, 6)
    assert "Your scans" in account.client.get("/").text
    count = len(lookups_of_sessions)
    account.client.get("/")
    assert len(lookups_of_sessions) == count + 1


def test_an_outdated_database_closes_neither_page(app, account, monkeypatch):
    from backend.api import auth
    from backend.community_db.db_connector import SchemaOutdatedError

    def outdated():
        raise SchemaOutdatedError("Table users is out of date.")

    monkeypatch.setitem(app.config, "DB_READY", False)
    monkeypatch.setattr(auth, "init_db", outdated)
    assert [account.client.get(path).status_code for path in (*OPEN, "/account")] == [200] * 4 + [503]


# --- Options for the store ------------------------------------------------------------

@pytest.mark.parametrize("uri, is_redis", [("redis://localhost/0", True), ("rediss://localhost/0", True),
                                           ("redis+unix:///tmp/redis.sock", True), ("memory://", False),
                                           ("memcached://localhost", False)])
def test_only_redis_gets_short_timeouts(uri, is_redis):
    from backend.extensions import storage_options

    options = storage_options(uri)
    assert options["wrap_exceptions"] is True
    assert (options.get("socket_timeout"), options.get("socket_connect_timeout")) == ((1.0, 1.0) if is_redis else (None, None))


# --- What the landing page may say about the link score ---------------------------------

@pytest.mark.parametrize("rules_for, version", [("3.1", "1.1"), ("another model", None), (None, None)])
def test_figures_of_the_model_stay_with_the_rules(app, rules_for, version):
    from types import SimpleNamespace
    from backend.app import _TESTED, _score_in_use
    from backend.link_rules.approval import LinkRules

    attach_models(app)
    app.config["LINK_MODEL_V3"] = SimpleNamespace(version="3.1")
    app.config["LINK_RULES_IN_USE"] = LinkRules("1.1", rules_for) if rules_for else None
    assert _score_in_use(app) == {"has_score": True, "score_version": "3.1", "tested": _TESTED["3.1"],
                                  "rules_version": version}
    app.config["LINK_MODEL_V3"] = None
    assert _score_in_use(app) == {"has_score": False, "score_version": None, "tested": None, "rules_version": None}


# --- A database that keeps the connection and says nothing --------------------------

@pytest.fixture
def short_waits(app, monkeypatch):
    from backend.community_db import db_connector

    monkeypatch.setattr(db_connector, "CONNECT_TIMEOUT_SECONDS", 0.4)
    monkeypatch.setattr(db_connector, "ANSWER_TIMEOUT_SECONDS", 0.4)


def test_a_silent_database_is_given_up_and_used_again_later(short_waits):
    from sqlalchemy import text
    from sqlalchemy.exc import OperationalError
    from backend.community_db.db_connector import engine

    started = time.monotonic()
    with pytest.raises(OperationalError, match="did not answer"), engine.connect() as connection:
        connection.execute(text("SELECT pg_sleep(5)"))
    assert time.monotonic() - started < 2
    with engine.connect() as connection:
        assert connection.execute(text("SELECT 1")).scalar() == 1


def test_a_server_that_never_answers_a_new_connection(short_waits, silent_redis):
    import psycopg2

    port = int(silent_redis[0].rsplit(":", 1)[1].split("/")[0])
    started = time.monotonic()
    with pytest.raises(psycopg2.OperationalError, match="did not answer"):
        psycopg2.connect(host="127.0.0.1", port=port, dbname="x", user="x", sslmode="disable")
    assert time.monotonic() - started < 2


def test_pages_while_the_database_is_silent(app, account, short_waits, monkeypatch):
    from sqlalchemy import text
    from backend.accounts import sessions
    from backend.api import auth

    asked = []

    def silent(session, session_id):
        asked.append(1)
        session.execute(text("SELECT pg_sleep(5)"))

    monkeypatch.setattr(sessions, "find", silent)
    assert auth.sessions is sessions
    for path in OPEN * 3:
        assert account.client.get(path).status_code == 200
    assert len(asked) == 1
    assert account.client.get("/check").status_code == 503
    assert account.client.get("/api/v1/history").status_code == 503


def test_a_migration_may_take_as_long_as_it_needs():
    import subprocess
    import sys

    code = "import scripts.migrate_database; from psycopg2 import extensions; print(extensions.get_wait_callback())"
    shown = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert shown.stdout.strip().splitlines()[-1] == "None", shown.stderr


def test_no_address_stays_in_memory_when_the_counters_are_back(app):
    from backend import open_pages

    open_pages._local.wait_for(("ip:198.51.100.9", "index"))
    assert app.test_client().get("/").status_code == 200
    assert open_pages._local._counts == {}
