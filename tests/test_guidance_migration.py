"""Step 10 of the database update, for the note on why a scan is medium risk, and how to take it back."""

import pytest

from tests.conftest import columns_of, count_rows, run_sql
from tests.test_accounts_migration import (  # noqa: F401
    before_accounts, before_email_change, describe, everything, script, table_names,
)

UNDO = ["--undo-guidance"]


def reasons():
    return [row["medium_because"] for row in run_sql("SELECT medium_because FROM scan_records ORDER BY id")]


def test_update_undo_and_update_again(admin, account, script, capsys):  # noqa: F811
    for _ in range(2):
        account.scan()
    schema, rows = describe(), everything()
    run_sql("ALTER TABLE scan_records DROP COLUMN medium_because")      # the version before
    before = describe()
    for _ in range(2):
        assert script.main([]) == 0
        assert describe() == schema and everything() == rows and reasons() == [None, None]
        run_sql("UPDATE scan_records SET medium_because = 'score' WHERE id = (SELECT max(id) FROM scan_records)")
        assert script.main([]) == 0 and reasons() == [None, "score"]    # running again keeps it
        capsys.readouterr()
        assert script.main(UNDO) == 0
        assert "Every scan and its scores are as before" in capsys.readouterr().out
        assert describe() == before and everything() == rows
    assert script.main(UNDO) == 0                                       # twice is harmless
    assert script.main([]) == 0 and describe() == schema


def test_an_older_database_gets_the_column(before_email_change, script):  # noqa: F811
    rows = everything()
    assert "medium_because" not in columns_of("scan_records")
    assert script.main([]) == 0
    assert everything() == rows and set(reasons()) == {None}


def test_the_app_refuses_until_the_step_was_made(account, client, script, make_app):  # noqa: F811
    account.scan()
    script.main(UNDO)
    try:
        fresh = make_app().test_client()
        assert fresh.get("/api/v1/history", headers={"Authorization": "Bearer x"}).status_code == 503
        assert fresh.get("/").status_code == 200 and count_rows("scan_records") == 1
    finally:
        assert script.main([]) == 0


def test_a_scan_of_the_app_before_leaves_it_empty(account, script):  # noqa: F811
    account.scan()
    run_sql("INSERT INTO scan_records (url_scanned, combined_score, verdict, cues_detected, scan_type, user_id)"
            " SELECT 'https://news.example/', 0.5, 'legitimate', '[]', 'url', id FROM users")
    assert account.history().get_json()["scans"][0]["guidance"] is None


@pytest.mark.parametrize("arguments", [["--undo-guidance", "yes"], ["--undo-guid"], [*UNDO, "--undo-email-change"]])
def test_undo_needs_exactly_this(app, script, arguments):  # noqa: F811
    with pytest.raises(SystemExit) as stopped:
        script.main(arguments)
    assert stopped.value.code != 0 and "medium_because" in columns_of("scan_records")


def test_a_failed_undo_changes_nothing(account, script, capsys):  # noqa: F811
    account.scan()
    run_sql("CREATE VIEW needs_it AS SELECT medium_because FROM scan_records")
    try:
        assert script.main(UNDO) == 1
        assert "nothing was changed" in capsys.readouterr().err and count_rows("scan_records") == 1
    finally:
        run_sql("DROP VIEW needs_it")


@pytest.mark.parametrize("arguments, is_gone", [
    (["--undo-admin", "delete-admin-log"], True), (["--undo-accounts", "delete-all-accounts"], True),
    (["--undo-invitations", "delete-invitations"], False), (["--undo-feedback", "delete-feedback"], False),
    (["--undo-email-change"], False)])
def test_what_the_other_undos_do_with_it(admin, account, script, arguments, is_gone):  # noqa: F811
    assert script.main(arguments) == 0
    assert ("medium_because" not in columns_of("scan_records")) is is_gone
    assert script.main([]) == 0 and "medium_because" in columns_of("scan_records")
