"""Step 11 of the database update, for the check against Google's list, and how to take it back."""

import pytest

from tests.conftest import columns_of, count_rows, run_sql
from tests.test_accounts_migration import (  # noqa: F401
    before_accounts, before_email_change, describe, everything, script, table_names,
)

UNDO = ["--undo-known-lists", "delete-known-lists"]
TABLES = {"known_list_usage", "known_list_account_usage", "known_list_counts", "known_list_state", "known_list_matches"}


def choices():
    return [row["google_check"] for row in run_sql("SELECT google_check FROM users ORDER BY id")]


def use_it():
    run_sql("UPDATE users SET google_check = TRUE WHERE id = (SELECT max(id) FROM users)")
    run_sql("INSERT INTO known_list_usage VALUES ('google', date_trunc('month', timezone('UTC', now()))::date, 7)")
    run_sql("INSERT INTO known_list_usage VALUES ('google', '2026-01-01', 900)")


def test_update_undo_and_update_again(admin, new_account, script, capsys):  # noqa: F811
    for name in ("ada", "ben"):
        new_account(f"{name}@example.com").scan()
    schema, rows = describe(), everything()
    for table in TABLES:                                                # the version before
        run_sql(f"DROP TABLE {table}")
    run_sql("ALTER TABLE users DROP COLUMN google_check")
    before = describe()
    for _ in range(2):
        assert script.main([]) == 0
        assert describe() == schema and everything() == rows
        assert choices() == [None, None]                                # also after an undo: asked again
        use_it()
        assert script.main([]) == 0 and choices() == [None, True]       # running again keeps it
        assert count_rows("known_list_usage") == 2
        capsys.readouterr()
        assert script.main(UNDO) == 0
        said = capsys.readouterr().out
        assert "choices of 1 accounts" in said and "7 calls this month" in said and "asked again" in said
        assert describe() == before and everything() == rows
    assert script.main(UNDO) == 0                                       # twice is harmless
    assert script.main([]) == 0 and describe() == schema


def test_an_older_database_gets_it(before_email_change, script):  # noqa: F811
    rows = everything()
    assert script.main([]) == 0
    assert everything() == rows and set(choices()) == {None} and TABLES <= table_names()


def test_the_app_refuses_until_the_step_was_made(account, client, script, make_app):  # noqa: F811
    account.scan()
    script.main(UNDO)
    try:
        fresh = make_app().test_client()
        assert fresh.get("/api/v1/history", headers={"Authorization": "Bearer x"}).status_code == 503
        assert fresh.get("/").status_code == 200 and count_rows("scan_records") == 1
        assert not TABLES & table_names()                               # and it makes nothing by itself
    finally:
        assert script.main([]) == 0


@pytest.mark.parametrize("arguments", [["--undo-known-lists"], ["--undo-known-lists", "yes"], [*UNDO, "--undo-guidance"]])
def test_undo_needs_the_exact_words(account, script, arguments):  # noqa: F811
    with pytest.raises(SystemExit) as stopped:
        script.main(arguments)
    assert stopped.value.code != 0 and TABLES <= table_names() and "google_check" in columns_of("users")


def test_a_failed_undo_changes_nothing(account, script, capsys):  # noqa: F811
    use_it()
    run_sql("CREATE VIEW needs_it AS SELECT google_check FROM users")
    try:
        assert script.main(UNDO) == 1
        assert "nothing was changed" in capsys.readouterr().err
        assert choices() == [True] and count_rows("known_list_usage") == 2
    finally:
        run_sql("DROP VIEW needs_it")


@pytest.mark.parametrize("arguments, is_gone", [
    (["--undo-admin", "delete-admin-log"], True), (["--undo-accounts", "delete-all-accounts"], True),
    (["--undo-invitations", "delete-invitations"], False), (["--undo-feedback", "delete-feedback"], False),
    (["--undo-guidance"], False), (["--undo-email-change"], False)])
def test_what_the_other_undos_do_with_it(admin, account, script, arguments, is_gone):  # noqa: F811
    assert script.main(arguments) == 0
    assert (not TABLES & table_names()) is is_gone
    assert script.main([]) == 0 and TABLES <= table_names() and "google_check" in columns_of("users")
