"""R2: token storage, the token script, the seed script and the migration."""

import hashlib
import importlib.util
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.conftest import (
    LOGS, PROJECT_ROOT, FakeEncoder, attach_models, count_rows, run_sql, tracked_files,
)
from tests.old_schema import OLD_SCHEMA, PUBLISHED_SEED_TOKEN

TOKEN_RE = re.compile(r"(?<![\w-])[\w-]{40,}(?![\w-])", re.ASCII)


def load_script(name):
    spec = importlib.util.spec_from_file_location(
        f"script_{name}", PROJECT_ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def printed_token(output):
    """The one token in a script's output, checking that it appears only once."""
    found = TOKEN_RE.findall(output)
    assert len(found) == 1, "expected exactly one token in the output"
    return found[0]


def pieces(token, size=6):
    return {token[i:i + size] for i in range(len(token) - size + 1)}


def leaked(token, text):
    return sorted(piece for piece in pieces(token) if piece in text)


def stats_status(client, token):
    return client.get("/api/v1/stats", headers={"Authorization": f"Bearer {token}"}).status_code


# --- Storage -----------------------------------------------------------------

def test_r2_only_the_sha256_hash_is_stored(user):
    user.stats()
    user.scan(url="http://example.com/")
    [row] = run_sql("SELECT * FROM api_consumers")
    assert row["token_hash"] == hashlib.sha256(user.token.encode("utf-8")).hexdigest()
    for table in ("api_consumers", "scan_records", "phishing_reports"):
        for stored in run_sql(f"SELECT t::text AS row FROM {table} t"):
            assert user.token not in stored["row"]


def test_r2_hash_api_token_is_sha256_of_utf8():
    from backend.community_db.queries import hash_api_token

    # Published SHA-256 test vector for "abc"
    assert hash_api_token("abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert hash_api_token("é") == hashlib.sha256("é".encode("utf-8")).hexdigest()


def test_r2_tokens_are_long_unique_and_random(new_user):
    tokens = [new_user(org=f"Org {i}").token for i in range(40)]
    assert len(set(tokens)) == 40
    # 32 random bytes need at least 43 URL-safe characters
    assert min(map(len, tokens)) >= 43
    # No position is fixed: 40 random characters are never all the same few
    for position in range(43):
        assert len({token[position] for token in tokens}) > 4


def test_use_of_a_token_is_counted(client, new_user):
    used, unused = new_user(), new_user()
    for _ in range(3):
        used.stats()
    client.get("/api/v1/stats", headers={"Authorization": "Bearer wrong"})
    rows = {row["id"]: row for row in run_sql("SELECT * FROM api_consumers")}
    assert rows[used.id]["total_requests"] == 3
    assert rows[used.id]["last_seen_at"] is not None
    assert rows[unused.id]["total_requests"] == 0
    assert rows[unused.id]["last_seen_at"] is None


def test_r2_the_same_hash_cannot_be_stored_twice(user):
    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError):
        run_sql("INSERT INTO api_consumers (token_hash, org_name, is_active, total_requests)"
                " SELECT token_hash, 'Copy', TRUE, 0 FROM api_consumers")


# --- Logs --------------------------------------------------------------------

def test_r2_no_part_of_any_token_is_logged(client, new_user, logs, capfd):
    """The log store captures every level from DEBUG up."""
    valid, inactive = new_user(), new_user()
    run_sql("UPDATE api_consumers SET is_active = FALSE WHERE id = :id", id=inactive.id)
    unknown = "Zq7-uX4nTgW9xKf3LmP0sVt5Rb8YhJ2cNd6Qe1"
    headers = [f"Bearer {valid.token}", f"Bearer {inactive.token}", f"Bearer {unknown}",
               f"Basic {unknown}", unknown, f"Bearer {unknown} extra"]
    for header in headers:
        for method, path in (("post", "scan"), ("post", "report"),
                             ("get", "history"), ("get", "stats")):
            options = {"json": {"url": "http://example.com/"}} if method == "post" else {}
            getattr(client, method)(f"/api/v1/{path}", headers={"Authorization": header}, **options)

    printed = capfd.readouterr()
    text = logs.text + printed.out + printed.err
    assert "DEBUG" in logs.text and "WARNING" in logs.text     # the capture works
    for token in (valid.token, inactive.token, unknown):
        assert leaked(token, text) == []


def test_r2_token_is_not_logged_when_the_database_fails(client, user, broken_database, logs):
    broken_database()
    assert stats_status(client, user.token) == 503
    assert logs.lines
    assert leaked(user.token, logs.text) == []


def test_r2_refused_response_does_not_repeat_the_token(client):
    token = "Zq7-uX4nTgW9xKf3LmP0sVt5Rb8YhJ2cNd6Qe1"
    response = client.get("/api/v1/stats", headers={"Authorization": f"Bearer {token}"})
    assert leaked(token, response.get_data(as_text=True) + str(response.headers)) == []


# --- scripts/create_token.py -------------------------------------------------

def test_r2_create_token_prints_a_working_token_once(client, capsys, logs):
    script = load_script("create_token")
    assert script.main(["--org", "Example Ltd", "--email", "a@example.com", "--rpm", "7"]) == 0
    captured = capsys.readouterr()
    token = printed_token(captured.out)

    assert leaked(token, logs.text + captured.err) == []
    [row] = run_sql("SELECT * FROM api_consumers")
    assert (row["org_name"], row["email"], row["rate_limit_rpm"], row["is_active"]) == (
        "Example Ltd", "a@example.com", 7, True)
    assert token not in str(row)
    assert stats_status(client, token) == 200


def test_r2_create_token_as_a_real_command(client):
    """Also proves that console log lines do not repeat the token."""
    launcher = (
        "import logging, runpy, sys\n"
        "log = logging.getLogger('phishguard')\n"      # keeps logs/app.log untouched
        "log.addHandler(logging.StreamHandler(sys.stdout)); log.setLevel(logging.DEBUG)\n"
        "sys.argv = ['create_token.py', '--org', 'Command Line']\n"
        "runpy.run_path('scripts/create_token.py', run_name='__main__')\n"
    )
    result = subprocess.run([sys.executable, "-c", launcher], cwd=PROJECT_ROOT,
                            env=dict(os.environ), capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    token = printed_token(result.stdout)
    assert leaked(token, result.stdout.replace(token, "") + result.stderr) == []
    assert stats_status(client, token) == 200


@pytest.mark.parametrize("arguments", [
    [], ["--org", ""], ["--org", "   "], ["--org", "X", "--rpm", "0"],
    ["--org", "X", "--rpm", "-1"], ["--org", "X", "--rpm", "many"],
])
def test_r2_create_token_refuses_bad_arguments(app, capsys, arguments):
    with pytest.raises(SystemExit) as stopped:
        load_script("create_token").main(arguments)
    assert stopped.value.code != 0
    assert count_rows("api_consumers") == 0


def test_r2_create_token_prints_no_token_when_the_database_is_down(app, capsys, broken_database):
    broken_database()
    assert load_script("create_token").main(["--org", "X"]) != 0
    captured = capsys.readouterr()
    assert not TOKEN_RE.findall(captured.out + captured.err)


# --- scripts/seed_database.py ------------------------------------------------

def test_r2_seed_token_is_random_and_works(client, monkeypatch, capsys, logs):
    seed = load_script("seed_database")
    monkeypatch.setattr(seed, "SentenceEncoder", FakeEncoder)
    tokens = []
    for _ in range(2):
        run_sql("TRUNCATE phishing_reports, scan_records, api_consumers CASCADE")
        seed.seed()
        captured = capsys.readouterr()
        tokens.append(printed_token(captured.out))
        assert stats_status(client, tokens[-1]) == 200
        assert leaked(tokens[-1], logs.text + captured.err) == []
    assert tokens[0] != tokens[1]
    assert stats_status(client, tokens[0]) == 401
    assert stats_status(client, PUBLISHED_SEED_TOKEN) == 401


def test_r2_seeding_twice_adds_no_second_token(app, monkeypatch, capsys):
    seed = load_script("seed_database")
    monkeypatch.setattr(seed, "SentenceEncoder", FakeEncoder)
    seed.seed()
    rows = count_rows("phishing_reports"), count_rows("api_consumers")
    capsys.readouterr()
    seed.seed()
    assert (count_rows("phishing_reports"), count_rows("api_consumers")) == rows
    assert not TOKEN_RE.findall(capsys.readouterr().out)


def test_seeding_again_fills_in_missing_embeddings(app, monkeypatch, capsys):
    """The first run had no encoder.  An embedding that exists is left alone."""
    class NoEncoder(FakeEncoder):
        is_loaded = False

    def vectors():
        return [row["first"] for row in run_sql(
            "SELECT (message_embedding::jsonb ->> 0)::float AS first FROM phishing_reports"
            " ORDER BY id")]

    seed = load_script("seed_database")
    monkeypatch.setattr(seed, "SentenceEncoder", NoEncoder)
    seed.seed()
    samples = count_rows("phishing_reports")
    assert samples and vectors() == [None] * samples
    run_sql("UPDATE phishing_reports SET message_embedding = :vector"
            " WHERE id = (SELECT min(id) FROM phishing_reports)", vector=str([7.0] * 384))

    monkeypatch.setattr(seed, "SentenceEncoder", FakeEncoder)
    seed.seed()
    assert vectors() == [7.0] + [1.0] * (samples - 1)
    assert (count_rows("phishing_reports"), count_rows("api_consumers")) == (samples, 1)


@pytest.mark.parametrize("stored, expected", [(None, 1.0), ("null", 1.0), (str([5.0] * 384), 5.0)],
                         ids=["sql_null", "json_null", "present"])
def test_seeding_completes_a_sample_that_a_user_reported_first(
        app, monkeypatch, capsys, stored, expected):
    """A missing embedding is added; one that exists is kept."""
    seed = load_script("seed_database")
    monkeypatch.setattr(seed, "SentenceEncoder", FakeEncoder)
    url = seed.SEED_PHISHING[0][0]
    run_sql("INSERT INTO phishing_reports (url, message_embedding, attack_types, confidence,"
            " report_count, source) VALUES (:url, :vector, '[]', 0.5, 1, 'community')",
            url=url, vector=stored)
    seed.seed()
    assert run_sql("SELECT (message_embedding::jsonb ->> 0)::float AS first FROM phishing_reports"
                   " WHERE url = :url", url=url) == [{"first": expected}]


def test_seeding_does_not_store_embeddings_of_only_zeros(app, monkeypatch, capsys):
    seed = load_script("seed_database")
    monkeypatch.setattr(seed, "SentenceEncoder", lambda: FakeEncoder(value=0.0))
    seed.seed()
    assert run_sql("SELECT DISTINCT message_embedding IS NULL AS empty FROM phishing_reports") == [
        {"empty": True}]


def test_r2_published_seed_token_is_gone_from_the_project():
    for path in tracked_files(".py", ".md", ".js", ".html", ".txt", ".example"):
        assert PUBLISHED_SEED_TOKEN not in path.read_text(encoding="utf-8"), path


# --- scripts/migrate_database.py ---------------------------------------------

OLD_TOKENS = {
    "active": "old-active-token-0123456789abcdef",
    "inactive": "old-inactive-token-0123456789abcdef",
    "limited": "old-limited-token-é-ü-0123456789",
    "seed": PUBLISHED_SEED_TOKEN,
}
TABLES = "scan_records, phishing_reports, api_consumers"
OLD_SCAN_COLUMNS = ("id, url_scanned, message_scanned, url_score, nlp_score, similarity_score,"
                    " combined_score, verdict, cues_detected::text, scan_type, ip_address,"
                    " scanned_at")


@pytest.fixture
def old_database(app):
    """This run's schema with the fe66fe0 tables and some data in them."""
    from backend.community_db.db_connector import engine, init_db

    run_sql(f"DROP TABLE {TABLES} CASCADE")
    with engine.begin() as connection:
        connection.exec_driver_sql(OLD_SCHEMA)
    for name, token in OLD_TOKENS.items():
        run_sql(
            "INSERT INTO api_consumers (api_token, org_name, is_active, rate_limit_rpm,"
            " total_requests) VALUES (:token, :name, :active, :rpm, 5)",
            token=token, name=name, active=name != "inactive", rpm=3 if name == "limited" else None)
    for number in range(3):
        run_sql(
            "INSERT INTO scan_records (url_scanned, message_scanned, url_score, combined_score,"
            " verdict, cues_detected, scan_type, ip_address) VALUES (:url, 'Old message', 0.9, 0.9,"
            " 'phishing', '[\"FEAR\"]', 'combined', '192.0.2.1')",
            url=f"http://old-{number}.example/")
    run_sql("INSERT INTO phishing_reports (url, message_text, attack_types, confidence,"
            " report_count, source) VALUES ('http://old.example/', 'Old', '[]', 0.9, 4, 'seed')")
    yield
    run_sql(f"DROP TABLE IF EXISTS {TABLES} CASCADE")
    init_db()


def columns(table):
    return {row["column_name"] for row in run_sql(
        "SELECT column_name FROM information_schema.columns"
        " WHERE table_schema = current_schema() AND table_name = :table", table=table)}


def snapshot():
    """Everything the old schema held, as text."""
    return [run_sql(f"SELECT t::text AS row FROM {table} t ORDER BY id")
            for table in ("api_consumers", "scan_records", "phishing_reports")]


@pytest.fixture
def migrate(capsys):
    """Run the script; no old token may ever appear in its output or in the logs."""
    script = load_script("migrate_database")

    def run():
        code = script.main()
        captured = capsys.readouterr()
        run.output = captured.out
        for token in OLD_TOKENS.values():
            assert token not in captured.out + captured.err + LOGS.text
        return code

    return run


def test_r2_migration_keeps_old_tokens_working(client, old_database, migrate):
    assert migrate() == 0
    assert stats_status(client, OLD_TOKENS["active"]) == 200
    assert stats_status(client, OLD_TOKENS["inactive"]) == 401
    rows = {row["org_name"]: row for row in run_sql("SELECT * FROM api_consumers")}
    assert set(rows) == set(OLD_TOKENS)
    for name, token in OLD_TOKENS.items():
        assert rows[name]["token_hash"] == hashlib.sha256(token.encode("utf-8")).hexdigest()
    assert rows["limited"]["rate_limit_rpm"] == 3
    assert rows["limited"]["total_requests"] == 5


def test_r2_migration_deactivates_the_published_seed_token(client, old_database, migrate):
    migrate()
    assert stats_status(client, PUBLISHED_SEED_TOKEN) == 401
    assert run_sql("SELECT org_name FROM api_consumers WHERE NOT is_active ORDER BY 1") == [
        {"org_name": "inactive"}, {"org_name": "seed"}]


def test_r2_migration_removes_the_plain_text_column(old_database, migrate):
    migrate()
    assert "api_token" not in columns("api_consumers")
    everything = str(snapshot())
    for token in OLD_TOKENS.values():
        assert token not in everything


def test_r3_migration_keeps_old_scans_but_shows_them_to_nobody(client, old_database, migrate):
    before = run_sql(f"SELECT {OLD_SCAN_COLUMNS} FROM scan_records ORDER BY id")
    migrate()
    assert run_sql(f"SELECT {OLD_SCAN_COLUMNS} FROM scan_records ORDER BY id") == before
    assert run_sql("SELECT DISTINCT consumer_id, reported_at FROM scan_records") == [
        {"consumer_id": None, "reported_at": None}]

    headers = {"Authorization": f"Bearer {OLD_TOKENS['active']}"}
    assert client.get("/api/v1/history", headers=headers).get_json()["scans"] == []
    for confirmed in (True, False):
        response = client.post("/api/v1/report", headers=headers,
                               json={"scan_id": before[0]["id"], "confirmed": confirmed})
        assert response.status_code == 404
    assert run_sql("SELECT report_count FROM phishing_reports") == [{"report_count": 4}]


def test_r2_migration_can_be_run_twice(client, old_database, migrate):
    assert migrate() == 0
    before = snapshot()
    assert migrate() == 0
    assert snapshot() == before
    assert stats_status(client, OLD_TOKENS["active"]) == 200


def test_r2_migration_is_harmless_on_a_new_database(client, user, migrate):
    before = snapshot()
    assert migrate() == 0
    assert snapshot() == before
    assert stats_status(client, user.token) == 200


def test_r2_failed_migration_changes_nothing(client, old_database, migrate):
    """A view on api_token makes PostgreSQL refuse to drop that column."""
    run_sql("CREATE VIEW blocks_migration AS SELECT api_token FROM api_consumers")
    before = snapshot()
    old_columns = columns("api_consumers"), columns("scan_records")
    try:
        assert migrate() != 0
        assert snapshot() == before
        assert (columns("api_consumers"), columns("scan_records")) == old_columns
    finally:
        run_sql("DROP VIEW blocks_migration")
    assert migrate() == 0
    assert stats_status(client, OLD_TOKENS["active"]) == 200


def test_r2_late_failure_also_changes_nothing(old_database, migrate):
    """scan_records comes after the tokens; a clash there must undo them too."""
    run_sql("ALTER TABLE scan_records ADD COLUMN consumer_id TEXT DEFAULT 'not a number'")
    before = snapshot()
    assert migrate() != 0
    assert snapshot() == before
    assert "api_token" in columns("api_consumers")


def test_r2_migrated_schema_matches_a_new_one(app, old_database, migrate):
    from sqlalchemy import inspect
    from backend.community_db.db_connector import engine, init_db

    def describe():
        found = inspect(engine)
        return {
            table: (
                {c["name"]: (str(c["type"]), c["nullable"]) for c in found.get_columns(table)},
                {u["name"]: u["column_names"] for u in found.get_unique_constraints(table)},
                {i["name"]: i["column_names"] for i in found.get_indexes(table)},
                {(f["name"], f["referred_table"], f["options"].get("ondelete"))
                 for f in found.get_foreign_keys(table)},
            )
            for table in found.get_table_names()
        }

    assert migrate() == 0
    migrated = describe()
    run_sql(f"DROP TABLE {TABLES} CASCADE")
    init_db()
    assert migrated == describe()


def test_r2_app_on_an_old_database_refuses_instead_of_letting_requests_in(old_database, make_app):
    application = make_app()
    attach_models(application)
    assert stats_status(application.test_client(), OLD_TOKENS["active"]) == 503


def test_r2_migration_recomputes_wrong_and_empty_hashes(client, old_database, migrate):
    """An interrupted attempt may have left any of these behind."""
    run_sql("ALTER TABLE api_consumers ADD COLUMN token_hash VARCHAR(64)")
    run_sql("UPDATE api_consumers SET token_hash = CASE org_name WHEN 'active' THEN ''"
            " WHEN 'inactive' THEN '' WHEN 'limited' THEN :other END",
            other=hashlib.sha256(OLD_TOKENS["active"].encode("utf-8")).hexdigest())
    assert migrate() == 0
    rows = {row["org_name"]: row["token_hash"] for row in run_sql("SELECT * FROM api_consumers")}
    assert rows == {name: hashlib.sha256(token.encode("utf-8")).hexdigest()
                    for name, token in OLD_TOKENS.items()}
    assert stats_status(client, OLD_TOKENS["active"]) == 200


def test_r2_migration_can_correct_hashes_that_are_already_unique(client, old_database, migrate):
    """Two swapped hashes: correcting them one by one would clash for a moment."""
    hashes = [hashlib.sha256(OLD_TOKENS[name].encode("utf-8")).hexdigest()
              for name in ("active", "limited")]
    run_sql("ALTER TABLE api_consumers ADD COLUMN token_hash VARCHAR(64)")
    run_sql("ALTER TABLE api_consumers"
            " ADD CONSTRAINT uq_api_consumers_token_hash UNIQUE (token_hash)")
    run_sql("UPDATE api_consumers SET token_hash = CASE org_name WHEN 'active' THEN :limited"
            " WHEN 'limited' THEN :active END", active=hashes[0], limited=hashes[1])
    assert migrate() == 0
    assert run_sql("SELECT token_hash FROM api_consumers WHERE org_name = 'active'") == [
        {"token_hash": hashes[0]}]
    assert stats_status(client, OLD_TOKENS["active"]) == 200


def test_r2_migration_reports_tokens_with_whitespace(client, old_database, migrate):
    """Such a token cannot be sent as a bearer token."""
    odd = ["with-a space-Xk29", "with-a\ttab-Vq84", "space-at-the-end-Jw57 "]
    for number, token in enumerate(odd):
        run_sql("INSERT INTO api_consumers (api_token, org_name, is_active, total_requests)"
                " VALUES (:token, :name, TRUE, 0)", token=token, name=f"odd {number}")
    assert migrate() == 0
    [line] = [line for line in migrate.output.splitlines() if "whitespace" in line]
    assert re.search(r"\b3\b", line) and re.search("reissue", line, re.IGNORECASE)
    for token in odd:
        assert leaked(token, migrate.output + LOGS.text) == []
    assert stats_status(client, OLD_TOKENS["active"]) == 200


def test_r2_migration_says_nothing_about_whitespace_without_such_tokens(old_database, migrate):
    migrate()
    assert "whitespace" not in migrate.output


def test_migration_adds_the_newest_column_to_a_newer_database(user, migrate):
    """A database that already has hashes and owners, but not report_confirmed."""
    own = user.scan(url="http://example.com/").get_json()["scan_id"]
    run_sql("ALTER TABLE scan_records DROP COLUMN report_confirmed")
    assert migrate() == 0
    assert "report_confirmed" in columns("scan_records")
    assert user.report(own).status_code == 201


def test_r2_plain_text_tokens_leave_the_table_file(old_database, migrate):
    """Dropping a column keeps its values on disk until the table is rewritten."""
    def table_file():
        from backend.community_db.db_connector import engine
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            connection.exec_driver_sql("CHECKPOINT")
        return bytes(run_sql(
            "SELECT pg_read_binary_file(pg_relation_filepath('api_consumers')) AS data")[0]["data"])

    token = OLD_TOKENS["active"].encode()
    assert token in table_file()        # shows that the check can find it
    assert migrate() == 0
    assert token not in table_file()


# --- Several processes at once -----------------------------------------------

def waits_for_schema_lock(action):
    """
    Run action in a thread while another connection holds the schema lock.

    Returns True if the action waited for it, and lets it finish either way.
    """
    from sqlalchemy import text
    from backend.community_db.db_connector import SCHEMA_LOCK_ID, engine

    with ThreadPoolExecutor(1) as pool:
        with engine.begin() as holder:
            holder.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
            holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
            result = pool.submit(action)
            deadline = time.monotonic() + 5
            waited = False
            while not waited and not result.done() and time.monotonic() < deadline:
                waited = bool(run_sql(
                    "SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
                    " AND objid = :id AND :holder = ANY(pg_blocking_pids(pid))",
                    id=SCHEMA_LOCK_ID, holder=holder_pid))
                threading.Event().wait(0.01)
        result.result(timeout=10)
    return waited


def test_r2_migration_waits_for_the_schema_lock(old_database, capsys):
    script = load_script("migrate_database")
    assert waits_for_schema_lock(script.migrate)
    assert "api_token" not in columns("api_consumers")


def test_init_db_waits_for_the_same_lock(app):
    from backend.community_db.db_connector import init_db

    assert waits_for_schema_lock(init_db)


def test_init_db_gives_up_when_the_lock_is_never_released(app):
    """
    Just before init_db asks for the lock, this reads the time limit set on its
    connection and shortens it, so that the test need not wait for the real one.
    """
    from sqlalchemy import event, text
    from sqlalchemy.exc import SQLAlchemyError
    from backend.community_db.db_connector import SCHEMA_LOCK_ID, engine, init_db

    limits = []

    def shorten(connection, cursor, statement, *args):
        if "pg_advisory" in statement:
            cursor.execute("SELECT setting::int FROM pg_settings WHERE name = 'lock_timeout'")
            limits.append(cursor.fetchone()[0])
            cursor.execute("SET LOCAL lock_timeout = '100ms'")

    with engine.begin() as holder:
        holder.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        event.listen(engine, "before_cursor_execute", shorten)
        try:
            with pytest.raises(SQLAlchemyError):
                init_db()
        finally:
            event.remove(engine, "before_cursor_execute", shorten)
    assert len(limits) == 1
    assert 0 < limits[0] <= 60_000      # milliseconds; 0 means "wait for ever"
    init_db()                           # works again once the lock is free


def test_several_first_starts_at_once(app):
    """Without a lock, PostgreSQL refuses all but one of the CREATE TABLEs."""
    from backend.community_db.db_connector import init_db

    workers = 6
    for _ in range(3):
        run_sql(f"DROP TABLE {TABLES} CASCADE")
        start = threading.Barrier(workers)

        def first_start(_):
            start.wait(timeout=5)
            init_db()

        try:
            with ThreadPoolExecutor(workers) as pool:
                list(pool.map(first_start, range(workers)))
        finally:
            init_db()
    assert count_rows("api_consumers") == 0
