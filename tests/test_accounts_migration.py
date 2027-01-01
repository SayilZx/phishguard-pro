"""The database update for accounts, and how to take it back."""

import hashlib

import pytest

from tests.accounts_help import ADA, OTHER_PASSWORD, Visitor, last_code, user_row
from tests.conftest import GOOD_PASSWORD, attach_models, count_rows, run_sql
from tests.old_schema import ACCOUNTS_BEFORE_EMAIL_CHANGE, SCHEMA_BEFORE_ACCOUNTS
from tests.test_tokens_and_migration import columns, load_script, stats_status

ADMIN_TABLES = "admin_log, admin_sessions, admin_recovery_codes, admin_authenticators, admins"
KNOWN_LISTS = "known_list_matches, known_list_state, known_list_counts, known_list_account_usage, known_list_usage"
KNOWN_LIST_NAMES = set(KNOWN_LISTS.split(", "))
TABLES = (KNOWN_LISTS + ", invitations, genuine_reports, site_corrections, limit_hits, given_up_addresses, known_browsers, email_links, user_sessions, scan_records, phishing_reports,"
          " api_consumers, users")
TOKENS = {"first": "a-token-from-before-accounts-111", "second": "a-token-from-before-accounts-222",
          "off": "a-token-from-before-accounts-333"}
# Columns that feedback, corrections and daily limits added, and the one of the step for guidance
NEW_SINCE_STEP_8 = "'{improve_count,reviewed_at,feedback_link,feedback_may_improve,checks_per_day,medium_because,google_check}'::text[]"
NEW_TABLES = {"users", "user_sessions", "email_links", "known_browsers", "given_up_addresses"}


def drop_everything():
    from admin.models import drop_admin_tables
    from backend.community_db.db_connector import engine

    with engine.begin() as connection:
        drop_admin_tables(connection)
    run_sql(f"DROP TABLE IF EXISTS {TABLES} CASCADE")


def table_names():
    return {row["name"] for row in run_sql(
        "SELECT tablename AS name FROM pg_tables WHERE schemaname = current_schema()")}


def contents():
    """Everything in the older tables, without the new column."""
    return {table: run_sql(f"SELECT to_jsonb(t) - 'user_id' - 'contact_note' - {NEW_SINCE_STEP_8} AS row"
                           f" FROM {table} t ORDER BY id")
            for table in ("api_consumers", "scan_records", "phishing_reports")}


@pytest.fixture
def before_accounts(app):
    """The schema of the version before accounts, with tokens, their scans and a report."""
    from backend.community_db.db_connector import engine, init_db

    drop_everything()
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
    drop_everything()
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


@pytest.mark.parametrize("arguments", [["--undo-accounts"], ["--undo-accounts", "yes"], ["--undo"],
                                       ["--undo-email"]])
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


def describe():
    from sqlalchemy import inspect
    from backend.community_db.db_connector import engine

    found = inspect(engine)
    return {table: ({c["name"]: (str(c["type"]), c["nullable"]) for c in found.get_columns(table)},
                    {u["name"]: u["column_names"] for u in found.get_unique_constraints(table)},
                    {i["name"]: i["column_names"] for i in found.get_indexes(table)},
                    {(f["name"], f["referred_table"], f["options"].get("ondelete"))
                     for f in found.get_foreign_keys(table)})
            for table in found.get_table_names()}


def test_updated_schema_matches_a_new_one(before_accounts, script):
    from backend.community_db.db_connector import init_db

    assert script.main() == 0
    assert NEW_TABLES <= table_names()
    run_sql(f"DROP TABLE {ADMIN_TABLES}")         # init_db() never makes these
    updated = describe()
    drop_everything()
    init_db()
    assert updated == describe()


# --- The update for changing the email address ------------------------------------------

ACCOUNT_TABLES = ("users", "user_sessions", "email_links", "known_browsers")


@pytest.fixture
def before_email_change(before_accounts, app):
    """The schema of the version with accounts, and one account with everything it can have."""
    from backend.accounts import passwords
    from backend.accounts.keyed import digest
    from backend.community_db.db_connector import engine

    with engine.begin() as connection:
        connection.exec_driver_sql(ACCOUNTS_BEFORE_EMAIL_CHANGE)
    run_sql("INSERT INTO users (email, password_hash, confirmed_at) VALUES (:email, :hash, now())",
            email=ADA, hash=passwords.hash_password(GOOD_PASSWORD))
    for table, hashed in (("user_sessions", "id_hash"), ("known_browsers", "id_hash"), ("email_links", "code_hash")):
        more = ", purpose" if table == "email_links" else ""
        run_sql(f"INSERT INTO {table} ({hashed}, user_id, expires_at{more}) SELECT :hash, id,"
                f" now() + interval '1 hour'{', :purpose' if more else ''} FROM users",
                hash=digest(f"ada-{table}"), **({"purpose": "reset"} if more else {}))
    run_sql("INSERT INTO api_consumers (token_hash, org_name, is_active, total_requests, user_id)"
            " SELECT :hash, 'Ada', TRUE, 0, id FROM users", hash=digest("a-token-of-ada"))
    run_sql("INSERT INTO scan_records (url_scanned, combined_score, verdict, cues_detected, scan_type, user_id)"
            " SELECT 'http://ada.example/', 0.9, 'phishing', '[]', 'url', id FROM users")


def everything():
    """All rows, without the new columns."""
    return {table: run_sql(f"SELECT to_jsonb(t) - 'limit_key' - 'limit_key_until' - 'new_email' - 'paused_at'"
                           f" - 'checks_per_minute' - 'contact_note' - {NEW_SINCE_STEP_8} AS row FROM {table} t ORDER BY id")
            for table in ("api_consumers", "scan_records", "phishing_reports", *ACCOUNT_TABLES)}


def test_email_change_update_forth_and_back(client, before_email_change, script, capsys):
    from backend.community_db.db_connector import init_db

    schema, rows = describe(), everything()
    for _ in range(2):
        assert script.main() == 0
        assert everything() == rows
    updated = describe()
    client.set_cookie("tabbas_session", "ada-user_sessions")
    assert client.get("/api/v1/history").get_json()["count"] == 1
    assert history(client, "a-token-of-ada") == ["http://ada.example/"]
    rows = everything()                 # the requests were counted
    assert script.main(["--undo-admin", "delete-admin-log"]) == 0
    for _ in range(2):
        assert script.main(["--undo-email-change"]) == 0
        assert describe() == schema and everything() == rows
    assert script.main() == 0
    assert describe() == updated and everything() == rows
    drop_everything()
    init_db()
    assert describe() == {table: columns for table, columns in updated.items() if table not in ADMIN_TABLES}


def test_undo_removes_open_changes_and_nothing_else(app, account, before_email_change_is_undone):
    """An older version would not know what these links are for."""
    visitor = Visitor(app)
    visitor.forgot()
    reset = last_code(subject="new")
    account.post("/account/email", new_email="new@example.com", email_password=GOOD_PASSWORD)
    last_code("new@example.com")
    token = account.new_token()
    before_email_change_is_undone()
    assert run_sql("SELECT purpose FROM email_links") == [{"purpose": "reset"}]
    assert count_rows("users") == count_rows("api_consumers") == count_rows("user_sessions") == 1
    # The new app refuses until the update was made again, and then all is as before
    from backend.community_db.db_connector import SchemaOutdatedError, init_db
    with pytest.raises(SchemaOutdatedError):
        init_db()
    load_script("migrate_database").main()
    assert token.stats().status_code == 200 and account.history().status_code == 200
    assert visitor.reset(reset, OTHER_PASSWORD).status_code == 302


@pytest.fixture
def before_email_change_is_undone(app, script):
    yield lambda: script.main(["--undo-email-change"])
    script.main()


def test_failed_undo_of_the_email_change_changes_nothing(account, script):
    run_sql("CREATE VIEW needs_keys AS SELECT limit_key FROM users")
    before = describe()
    try:
        assert script.main(["--undo-email-change"]) == 1
        assert describe() == before
    finally:
        run_sql("DROP VIEW needs_keys")


@pytest.mark.parametrize("updated", [False, True])
def test_accounts_can_be_undone_with_and_without_the_email_change(before_email_change, script, updated):
    if updated:
        script.main()
    assert script.main(["--undo-accounts", "delete-all-accounts"]) == 0
    assert not NEW_TABLES & table_names()
    assert count_rows("scan_records") == 7 and count_rows("api_consumers") == 3


def test_undo_email_change_is_harmless_before_accounts(before_accounts, script):
    before = describe(), contents()
    assert script.main(["--undo-email-change"]) == 0
    assert (describe(), contents()) == before


def test_only_one_undo_at_a_time(account, script, capsys):
    with pytest.raises(SystemExit):
        script.main(["--undo-email-change", "--undo-accounts", "delete-all-accounts"])
    assert user_row() and "given_up_addresses" in table_names()
