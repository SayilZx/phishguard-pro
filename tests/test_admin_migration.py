"""Step 7 of the database update, for the admin site, and how to take it back."""

import pytest

from tests.admin_help import make_admin
from tests.conftest import GOOD_PASSWORD, count_rows, run_sql
from tests.old_schema import EMAIL_CHANGE_BEFORE_ADMIN
from tests.test_accounts_migration import (
    ADMIN_TABLES, KNOWN_LIST_NAMES, before_accounts, before_email_change, describe, drop_everything, everything, history, script, table_names,  # noqa: F401
)

ADMIN_NAMES = {*ADMIN_TABLES.split(", "), "limit_hits"}
FEEDBACK_NAMES = {"genuine_reports", "site_corrections"}
INVITATIONS = {"invitations"}
UNDO = ["--undo-admin", "delete-admin-log"]


@pytest.fixture
def before_admin(before_email_change):  # noqa: F811
    """The database of the version before the admin site, with an account that has something of everything."""
    from backend.community_db.db_connector import engine

    with engine.begin() as connection:
        connection.exec_driver_sql(EMAIL_CHANGE_BEFORE_ADMIN)


def test_update_undo_and_update_again(app, client, before_admin, script, capsys):  # noqa: F811
    from admin.models import log_is_protected
    from backend.community_db.db_connector import engine, init_db

    schema, rows, names = describe(), everything(), table_names()
    for _ in range(2):
        assert script.main([]) == 0
        assert everything() == rows and table_names() == names | ADMIN_NAMES | FEEDBACK_NAMES | INVITATIONS | KNOWN_LIST_NAMES
        with engine.connect() as connection:
            assert log_is_protected(connection)
    updated = describe()
    assert history(client, "a-token-of-ada") == ["http://ada.example/"]
    rows = everything()
    run_sql("UPDATE users SET paused_at = now(), checks_per_minute = 5")
    run_sql("INSERT INTO admin_log (action) VALUES ('search'), ('pause')")
    run_sql("INSERT INTO limit_hits VALUES (now(), 'api', 1)")
    capsys.readouterr()
    assert script.main(UNDO) == 0
    out = capsys.readouterr().out
    assert "2 log entries" in out and "1 paused accounts are active again" in out
    assert describe() == schema and everything() == rows and table_names() == names
    assert run_sql("SELECT proname FROM pg_proc WHERE proname = 'admin_log_only_grows'"
                   " AND pronamespace = current_schema()::regnamespace") == []
    assert script.main(UNDO) == 0                   # twice is harmless
    assert describe() == schema and everything() == rows
    assert script.main([]) == 0
    assert describe() == updated and everything() == rows
    # A new database without step 7 is the one written down in old_schema.py
    drop_everything()
    init_db()
    assert describe() == {table: columns for table, columns in updated.items() if table not in ADMIN_TABLES}
    script.main(UNDO)
    assert describe() == schema


def test_running_again_keeps_admins_and_the_log(admin, account, script):  # noqa: F811
    admin.open()
    tables = [*ADMIN_NAMES, "users", "api_consumers"]
    before = {table: run_sql(f"SELECT * FROM {table}") for table in tables}
    assert script.main([]) == 0
    assert {table: run_sql(f"SELECT * FROM {table}") for table in tables} == before
    assert admin.get("/").status_code == 200


def test_the_new_public_app_refuses_the_old_database(before_admin, client):
    assert client.get("/api/v1/stats", headers={"Authorization": "Bearer a-token-of-ada"}).status_code == 503
    assert client.get("/").status_code == 200
    assert not ADMIN_NAMES & table_names()


def test_the_public_app_never_makes_the_admin_tables(app):
    from admin.models import drop_admin_tables
    from backend.community_db.db_connector import engine, init_db

    with engine.begin() as connection:
        drop_admin_tables(connection)
    init_db()
    assert ADMIN_NAMES & table_names() == {"limit_hits"}


@pytest.mark.parametrize("arguments", [["--undo-admin"], ["--undo-admin", "yes"], ["--undo-adm", "delete-admin-log"],
                                       ["--undo-admin", "delete-admin-log", "--undo-email-change"]])
def test_undo_needs_the_exact_words(admin, script, arguments):  # noqa: F811
    with pytest.raises(SystemExit):
        script.main(arguments)
    assert count_rows("admins") == count_rows("admin_log") == 1


def test_a_failed_undo_changes_nothing(admin, script, capsys):  # noqa: F811
    run_sql("CREATE VIEW needs_paused AS SELECT paused_at FROM users")
    try:
        before = describe()
        assert script.main(UNDO) == 1
        assert "nothing was changed" in capsys.readouterr().err
        assert describe() == before and count_rows("admin_log") == 1
    finally:
        run_sql("DROP VIEW needs_paused")


def test_undoing_the_accounts_takes_the_admins_too(admin, account, script, capsys):  # noqa: F811
    assert script.main(["--undo-accounts", "delete-all-accounts"]) == 0
    assert not ADMIN_NAMES & table_names() and "1 entries of its log" in capsys.readouterr().out
    assert script.main(["--undo-accounts", "delete-all-accounts"]) == 0
    assert script.main([]) == 0
    assert ADMIN_NAMES <= table_names()


def test_undoing_the_email_change_leaves_the_admins(admin, account, script):  # noqa: F811
    assert script.main(["--undo-email-change"]) == 0
    assert count_rows("admins") == 1 and ADMIN_NAMES <= table_names()
    assert script.main([]) == 0
    assert admin.get("/").status_code == 200 and account.history().status_code == 200


def test_an_undone_pause_lets_the_account_check_again(admin_app, account, script):  # noqa: F811
    make_admin(admin_app)
    run_sql("UPDATE users SET paused_at = now()")
    assert account.scan().status_code == 403
    script.main(UNDO)
    script.main([])
    assert account.scan().status_code == 200 and account.password == GOOD_PASSWORD
