"""Step 9 of the database update, for invitations, and how to take it back."""

import pytest

from tests.conftest import count_rows, run_sql
from tests.test_accounts_migration import (  # noqa: F401
    before_accounts, before_email_change, describe, everything, script, table_names,
)

UNDO = ["--undo-invitations", "delete-invitations"]


def add(count):
    for number in range(count):
        run_sql("INSERT INTO invitations (code_hash, expires_at) VALUES (:hash, now())", hash=f"{number:064d}")


def test_update_undo_and_update_again(admin, account, script, capsys):  # noqa: F811
    account.scan()
    schema, rows = describe(), everything()
    run_sql("DROP TABLE invitations")                   # the version before
    names = table_names()
    for _ in range(2):
        assert script.main([]) == 0
        assert describe() == schema and everything() == rows
        add(2)
        run_sql("DELETE FROM invitations WHERE id % 2 = 0")
        assert count_rows("invitations") == 1
        assert script.main([]) == 0 and count_rows("invitations") == 1      # running again keeps them
        capsys.readouterr()
        assert script.main(UNDO) == 0
        assert "with 1 invitations" in capsys.readouterr().out
        assert table_names() == names and everything() == rows
    assert script.main(UNDO) == 0                       # twice is harmless
    assert "with 0 invitations" in capsys.readouterr().out
    assert script.main([]) == 0 and describe() == schema


def test_an_older_database_gets_the_table(before_email_change, script):  # noqa: F811
    rows = everything()
    assert "invitations" not in table_names()
    assert script.main([]) == 0
    assert "invitations" in table_names() and everything() == rows


@pytest.mark.parametrize("arguments, others", [
    (["--undo-admin", "delete-admin-log"], {"users"}), (["--undo-accounts", "delete-all-accounts"], set())])
def test_the_wider_undos_take_them_too(admin, account, script, capsys, arguments, others):  # noqa: F811
    add(3)
    assert script.main(arguments) == 0
    assert "3 invitations" in capsys.readouterr().out
    assert "invitations" not in table_names() and others <= table_names()
    assert script.main([]) == 0 and count_rows("invitations") == 0


@pytest.mark.parametrize("arguments", [["--undo-feedback", "delete-feedback"], ["--undo-email-change"]])
def test_the_narrower_undos_leave_them(admin, account, script, arguments):  # noqa: F811
    add(3)
    assert script.main(arguments) == 0 and count_rows("invitations") == 3
    assert script.main([]) == 0


@pytest.mark.parametrize("arguments", [["--undo-invitations"], ["--undo-invitations", "yes"],
                                       ["--undo-inv", "delete-invitations"], [*UNDO, "--undo-email-change"]])
def test_undo_needs_the_exact_words(app, script, arguments):  # noqa: F811
    with pytest.raises(SystemExit) as stopped:
        script.main(arguments)
    assert stopped.value.code != 0
    assert "invitations" in table_names()


def test_a_failed_undo_changes_nothing(app, script, capsys):  # noqa: F811
    add(2)
    run_sql("CREATE VIEW needs_them AS SELECT id FROM invitations")
    try:
        assert script.main(UNDO) == 1
        assert "nothing was changed" in capsys.readouterr().err and count_rows("invitations") == 2
    finally:
        run_sql("DROP VIEW needs_them")
