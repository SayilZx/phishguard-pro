"""Step 8 of the database update, for feedback, corrections and daily limits, and how to take it back."""

import pytest

from tests.conftest import columns_of, count_rows, run_sql
from tests.old_schema import ADMIN_BEFORE_FEEDBACK
from tests.test_accounts_migration import (  # noqa: F401
    ADMIN_TABLES, KNOWN_LIST_NAMES, before_accounts, before_email_change, describe, drop_everything, everything, history, script, table_names,
)
from tests.test_admin_migration import FEEDBACK_NAMES, INVITATIONS, before_admin  # noqa: F401

UNDO = ["--undo-feedback", "delete-feedback"]


@pytest.fixture
def before_feedback(before_admin):  # noqa: F811
    """The database of commit c6aecac, with confirmed scans of every kind."""
    from admin.models import create_admin_tables
    from backend.community_db.db_connector import engine

    with engine.begin() as connection:
        connection.exec_driver_sql(ADMIN_BEFORE_FEEDBACK)
        create_admin_tables(connection)
    run_sql("DELETE FROM phishing_reports")
    run_sql("INSERT INTO phishing_reports (id, url, attack_types, confidence, report_count, source) VALUES"
            " (900, 'one.example/a', '[]', 0.9, 2, 'community'), (901, 'http://full.example/x?q=1', '[]', 0.9, 1, 'community'),"
            " (902, 'beside.example/', '[]', 0.9, 1, 'community')")
    for number, (url, message, score, confirmed) in enumerate([
            ("https://one.example/a?ada", None, 0.9, True), ("http://full.example/x?q=1", None, 0.9, True),
            ("https://removed.example/", None, 0.9, True), ("https://one.example/a", None, 0.9, False),
            ("https://beside.example/", "Pay now", 0.1, True), (None, "Pay now", None, True)]):
        run_sql("INSERT INTO scan_records (id, url_scanned, message_scanned, url_score, combined_score, verdict, cues_detected,"
                " scan_type, user_id, reported_at, report_confirmed) SELECT :id, :url, :message, :score, 0.9, 'phishing', '[]',"
                " 'url', id, now(), :confirmed FROM users", id=1000 + number, url=url, message=message, score=score,
                confirmed=confirmed)


def links():
    return {row["id"]: (row["feedback_link"], row["feedback_may_improve"]) for row in run_sql(
        "SELECT id, feedback_link, feedback_may_improve FROM scan_records WHERE id >= 1000")}


FILLED = {1000: ("one.example/a", False), 1001: ("http://full.example/x?q=1", False), 1002: (None, False),
          1003: (None, None), 1004: (None, False), 1005: (None, False)}


def test_update_undo_and_update_again(client, before_feedback, script, capsys):  # noqa: F811
    from backend.community_db.db_connector import init_db

    schema, before, names = describe(), everything(), table_names()
    for _ in range(2):
        assert script.main([]) == 0
        assert everything() == before and table_names() == names | FEEDBACK_NAMES | INVITATIONS | KNOWN_LIST_NAMES and links() == FILLED
    updated = describe()
    assert history(client, "a-token-of-ada")[0] is None
    before = everything()
    run_sql("INSERT INTO genuine_reports (url, report_count) VALUES ('a.example/', 1)")
    run_sql("INSERT INTO site_corrections (kind, host) VALUES ('phishing', 'b.example'), ('phishing', 'c.example')")
    run_sql("UPDATE users SET checks_per_day = 5")
    capsys.readouterr()
    assert script.main(UNDO) == 0
    assert script.main(["--undo-guidance"]) == 0        # later steps of their own
    assert script.main(["--undo-known-lists", "delete-known-lists"]) == 0
    out = capsys.readouterr().out
    assert "1 links reported as genuine, 2 corrections and 1 daily limits" in out
    for _ in range(2):
        left = {table: found for table, found in describe().items() if table not in INVITATIONS}
        assert left == schema and everything() == before
        assert script.main(UNDO) == 0                   # twice is harmless
    assert script.main([]) == 0
    assert describe() == updated and everything() == before and links() == FILLED
    drop_everything()
    init_db()
    assert describe() == {table: found for table, found in updated.items() if table not in ADMIN_TABLES}


def test_old_answers_can_be_taken_back(before_feedback, script):  # noqa: F811
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    script.main([])
    with get_db() as session:
        [user] = run_sql("SELECT id FROM users")
        store.lock_user(session, user["id"])
        store.delete_scans(session, user["id"])
    assert run_sql("SELECT id, report_count AS n FROM phishing_reports ORDER BY id") == [{"id": 900, "n": 1}, {"id": 902, "n": 1}]


def test_running_again_never_counts_a_removed_report_again(admin, account, script):  # noqa: F811
    scan = account.scan().get_json()["scan_id"]
    report = account.answer(scan).get_json()["report_id"]
    admin.post(f"/reports/{report}/remove", reason="Asked for by phone")
    run_sql("INSERT INTO phishing_reports (url, attack_types, confidence, report_count, source)"
            " VALUES ('example.com/', '[]', 0.9, 1, 'community')")
    script.main([])
    assert run_sql("SELECT feedback_link FROM scan_records") == [{"feedback_link": None}]


def test_a_removed_answer_is_not_counted_in_a_newer_report(before_feedback, script):  # noqa: F811
    """Somebody else reported the link again after an admin had removed the report."""
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    run_sql("UPDATE scan_records SET reported_at = now() - interval '2 days' WHERE id >= 1000")
    run_sql("UPDATE phishing_reports SET created_at = now() - interval '1 day', report_count = 1")
    script.main([])
    assert {link for link, _ in links().values()} == {None}
    with get_db() as session:
        [user] = run_sql("SELECT id FROM users")
        store.lock_user(session, user["id"])
        store.delete_scans(session, user["id"])
    assert run_sql("SELECT id, report_count AS n FROM phishing_reports ORDER BY id") == [
        {"id": number, "n": 1} for number in (900, 901, 902)]


def test_an_answer_that_the_older_app_saved_is_filled_in(account, script):  # noqa: F811
    scan = account.scan().get_json()["scan_id"]
    # The older app does not know the new columns, and they fill themselves.  It saves both at the same time
    run_sql("INSERT INTO phishing_reports (url, attack_types, confidence, report_count, source)"
            " VALUES ('example.com/', '[]', 0.9, 1, 'community')")
    run_sql("UPDATE scan_records SET reported_at = (SELECT created_at FROM phishing_reports), report_confirmed = TRUE")
    script.main([])
    account.answer(scan, "genuine")
    assert count_rows("phishing_reports") == 0 and count_rows("genuine_reports") == 1


@pytest.mark.parametrize("arguments", [["--undo-feedback"], ["--undo-feedback", "yes"], ["--undo-feed", "delete-feedback"],
                                       [*UNDO, "--undo-email-change"], [*UNDO, "--undo-admin", "delete-admin-log"]])
def test_undo_needs_the_exact_words(account, script, arguments):  # noqa: F811
    with pytest.raises(SystemExit):
        script.main(arguments)
    assert FEEDBACK_NAMES <= table_names()


def test_a_failed_undo_changes_nothing(account, script, capsys):  # noqa: F811
    run_sql("CREATE VIEW needs_day AS SELECT checks_per_day FROM users")
    try:
        before = describe()
        assert script.main(UNDO) == 1 and "nothing was changed" in capsys.readouterr().err
        assert describe() == before
    finally:
        run_sql("DROP VIEW needs_day")


@pytest.mark.parametrize("arguments", [["--undo-admin", "delete-admin-log"], ["--undo-accounts", "delete-all-accounts"]])
def test_the_other_undos_take_step_8_too(admin, account, script, arguments):  # noqa: F811
    assert script.main(arguments) == 0
    assert not FEEDBACK_NAMES & table_names()
    assert not {"feedback_link", "improve_count", "checks_per_day"} & (
        columns_of("scan_records") | columns_of("phishing_reports") | columns_of("api_consumers"))
    assert script.main([]) == 0


def test_the_undo_leaves_the_admins(admin, account, script):  # noqa: F811
    assert script.main(UNDO) == 0
    assert count_rows("admins") == 1 and script.main([]) == 0
    assert admin.get("/").status_code == 200 and account.scan().status_code == 200
