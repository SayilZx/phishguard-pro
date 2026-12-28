"""The database update for accounts, and how to take it back."""

import hashlib

import pytest

from tests.conftest import attach_models, count_rows, run_sql
from tests.old_schema import SCHEMA_BEFORE_ACCOUNTS
from tests.test_tokens_and_migration import columns, load_script, stats_status

TABLES = "known_browsers, email_links, user_sessions, scan_records, phishing_reports, api_consumers, users"
TOKENS = {"first": "a-token-from-before-accounts-111", "second": "a-token-from-before-accounts-222",
          "off": "a-token-from-before-accounts-333"}
NEW_TABLES = {"users", "user_sessions", "email_links", "known_browsers"}


def table_names():
    return {row["name"] for row in run_sql(
        "SELECT tablename AS name FROM pg_tables WHERE schemaname = current_schema()")}


def contents():
    """Everything in the older tables, without the new column."""
    return {table: run_sql(f"SELECT to_jsonb(t) - 'user_id' AS row FROM {table} t ORDER BY id")
            for table in ("api_consumers", "scan_records", "phishing_reports")}


@pytest.fixture
def before_accounts(app):
    """The schema of the version before accounts, with tokens, their scans and a report."""
    from backend.community_db.db_connector import engine, init_db

    run_sql(f"DROP TABLE {TABLES} CASCADE")
    with engine.begin() as connection:
        connection.exec_driver_sql(SCHEMA_BEFORE_ACCOUNTS)
    for name, token in TOKENS.items():
        run_sql("INSERT INTO api_consumers (token_hash, org_name, is_active, rate_limit_rpm, total_requests)"
                " VALUES (:hash, :name, :active, 7, 5)", name=name, active=name != "off",
                hash=hashlib.sha256(token.encode()).hexdigest())
    for number in range(6):
        run_sql("INSERT INTO scan_records (url_scanned, combined_score, verdict, cues_detected, scan_type,"
                " consumer_id, url_score) VALUES (:url, 0.9, 'phishing', '[]', 'url', :owner, 0.9)",
                url=f"http://old-{number}.example/", owner=number % 2 + 1)
    run_sql("INSERT INTO scan_records (combined_score, verdict, cues_detected, scan_type)"
            " VALUES (0.1, 'legitimate', '[]', 'url')")
    run_sql("INSERT INTO phishing_reports (url, attack_types, confidence, report_count, source)"
            " VALUES ('http://old.example/', '[]', 0.9, 4, 'community')")
    yield
    run_sql(f"DROP TABLE IF EXISTS {TABLES} CASCADE")
    init_db()


@pytest.fixture
def script():
    return load_script("migrate_database")


def history(client, token):
    answer = client.get("/api/v1/history?limit=100", headers={"Authorization": f"Bearer {token}"})
    return [scan["url_scanned"] for scan in answer.get_json()["scans"]]


def test_no_token_and_no_scan_is_lost(client, before_accounts, script, capsys):
    before = contents()
    for _ in range(2):                              # safe to run twice
        assert script.main() == 0
        assert contents() == before
        assert "1 older scans have no owner" in capsys.readouterr().out
    assert stats_status(client, TOKENS["first"]) == 200
    assert stats_status(client, TOKENS["off"]) == 401
    assert history(client, TOKENS["first"]) == [f"http://old-{n}.example/" for n in (4, 2, 0)]
    assert history(client, TOKENS["second"]) == [f"http://old-{n}.example/" for n in (5, 3, 1)]
    assert run_sql("SELECT rate_limit_rpm FROM api_consumers WHERE org_name = 'first'") == [{"rate_limit_rpm": 7}]


def test_running_again_with_accounts_keeps_them(account, script):
    account.scan()
    account.new_token()
    tables = ("users", "user_sessions", "known_browsers", "scan_records", "api_consumers")
    before = [run_sql(f"SELECT * FROM {table}") for table in tables]
    assert script.main() == 0
    assert [run_sql(f"SELECT * FROM {table}") for table in tables] == before
    assert account.history().status_code == 200


def test_new_app_leaves_an_old_database_as_it_is(before_accounts, make_app):
    before = contents(), table_names(), columns("scan_records")
    application = make_app()
    attach_models(application)
    client = application.test_client()
    assert stats_status(client, TOKENS["first"]) == 503
    client.set_cookie("tabbas_session", "x")
    assert client.get("/api/v1/history").status_code == 503
    assert client.get("/check").status_code == 503
    assert client.get("/").status_code == 200
    assert (contents(), table_names(), columns("scan_records")) == before


def test_undo_gives_back_the_old_database(client, before_accounts, new_account, script, capsys):
    names, before = table_names(), contents()
    script.main()
    account = new_account()
    account.scan()
    raw = account.new_token().token
    capsys.readouterr()
    assert script.main(["--undo-accounts", "delete-all-accounts"]) == 0
    out = capsys.readouterr().out
    assert "1 accounts, 1 of their scans and 1 of their API tokens" in out
    assert contents() == before and table_names() == names
    assert "user_id" not in columns("scan_records") | columns("api_consumers")
    assert hashlib.sha256(raw.encode()).hexdigest() not in str(contents())
    # Twice is harmless, and the update can be made again
    assert script.main(["--undo-accounts", "delete-all-accounts"]) == 0
    assert script.main() == 0
    assert contents() == before and stats_status(client, TOKENS["first"]) == 200


@pytest.mark.parametrize("arguments", [["--undo-accounts"], ["--undo-accounts", "yes"], ["--undo"]])
def test_undo_needs_the_exact_words(account, script, arguments, capsys):
    with pytest.raises(SystemExit) as stopped:
        script.main(arguments)
    assert stopped.value.code != 0
    assert count_rows("users") == 1


def test_failed_undo_changes_nothing(account, script, capsys):
    account.scan()
    run_sql("CREATE VIEW needs_users AS SELECT email FROM users")
    try:
        assert script.main(["--undo-accounts", "delete-all-accounts"]) == 1
        assert count_rows("users") == count_rows("scan_records") == 1
        assert account.history().status_code == 200
    finally:
        run_sql("DROP VIEW needs_users")


def test_updated_schema_matches_a_new_one(before_accounts, script):
    from sqlalchemy import inspect
    from backend.community_db.db_connector import engine, init_db

    def describe():
        found = inspect(engine)
        return {table: ({c["name"]: (str(c["type"]), c["nullable"]) for c in found.get_columns(table)},
                        {u["name"]: u["column_names"] for u in found.get_unique_constraints(table)},
                        {i["name"]: i["column_names"] for i in found.get_indexes(table)},
                        {(f["name"], f["referred_table"], f["options"].get("ondelete"))
                         for f in found.get_foreign_keys(table)})
                for table in found.get_table_names()}

    assert script.main() == 0
    assert NEW_TABLES <= table_names()
    updated = describe()
    run_sql(f"DROP TABLE {TABLES} CASCADE")
    init_db()
    assert updated == describe()
