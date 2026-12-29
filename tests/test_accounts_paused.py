"""The public app: paused accounts, limits that an admin set, and counting refused requests."""

import threading
import time

import pytest

from tests.accounts_help import OTHER_PASSWORD, Visitor, last_code
from tests.conftest import count_rows, run_sql

MESSAGE = ("Your account is paused, so you can't check links or report them. You can still see your scans, and "
           "delete them or your account.")


def pause():
    run_sql("UPDATE users SET paused_at = now()")


def unpause():
    run_sql("UPDATE users SET paused_at = NULL")


# --- With a session -----------------------------------------------------------------------------

def test_open_sessions_cannot_check_or_report(account, logs):
    scan = account.scan().get_json()["scan_id"]
    pause()
    for answer in (account.scan(), account.report(scan)):
        assert answer.status_code == 403 and answer.get_json() == {"error": MESSAGE}
    assert count_rows("scan_records") == 1 and count_rows("phishing_reports") == 0
    assert "ada@example.com" not in logs.text
    unpause()
    assert account.scan().status_code == 200 and account.report(scan).status_code == 201


def test_the_csrf_check_comes_first(account):
    pause()
    answer = account.client.post("/api/v1/scan", json={"url": "http://example.com/"})
    assert answer.status_code == 403 and "paused" not in answer.text


def test_everything_else_still_works(app, account):
    scan = account.scan().get_json()["scan_id"]
    token = account.new_token()
    pause()
    assert account.history().get_json()["scans"][0]["id"] == scan
    assert account.client.get("/api/v1/stats").status_code == 200
    for path in ("/account", "/check"):
        assert account.client.get(path).status_code == 200
    assert account.post(f"/account/tokens/{token.id}/turn-off").status_code in (302, 303)
    visitor = Visitor(app)
    assert visitor.sign_in().status_code == 302 and visitor.is_signed_in
    assert account.post("/sign-out").status_code == 302


def test_a_paused_account_can_be_deleted_by_its_owner(account):
    pause()
    page = account.client.get("/account/delete").text
    assert "form" in page
    account.post("/account/delete", password=account.password, sure="yes", confirm="yes")
    assert count_rows("users") == 0


def test_a_stranger_learns_nothing_of_a_pause(app, new_account):
    new_account(signed_in=False)
    seen = []
    for change in (unpause, pause):
        change()
        wrong = Visitor(app, "198.51.100.9").sign_in(password="not the password")
        forgot = Visitor(app, "198.51.100.10").forgot()
        seen.append((wrong.status_code, len(wrong.text), forgot.status_code, len(forgot.text), "paused" in wrong.text))
    assert seen[0] == seen[1]


def test_a_new_password_does_not_end_the_pause(app, account):
    visitor = Visitor(app)
    visitor.forgot()
    pause()
    visitor.reset(last_code(subject="password"))
    fresh = Visitor(app)
    fresh.sign_in(password=OTHER_PASSWORD)
    assert fresh.is_signed_in
    assert run_sql("SELECT paused_at IS NOT NULL AS paused FROM users") == [{"paused": True}]


def test_no_new_token_while_paused(account):
    pause()
    answer = account.post("/account/tokens", name="New", password=account.password)
    assert "paused" in answer.text and "make a token" in answer.text
    assert count_rows("api_consumers") == 0


def test_no_new_token_if_the_pause_comes_during_the_request(account, monkeypatch):
    from backend.accounts import pages

    real = pages._check_password
    monkeypatch.setattr(pages, "_check_password", lambda *values: (real(*values), pause())[0])
    account.post("/account/tokens", name="New", password=account.password)
    assert count_rows("api_consumers") == 0


# --- With a token --------------------------------------------------------------------------------------

def test_a_token_of_a_paused_account_is_like_an_unknown_one(app, account, logs):
    token = account.new_token()
    assert token.stats().status_code == 200
    pause()
    before = run_sql("SELECT total_requests, last_seen_at FROM api_consumers")
    unknown = type(token)(app.test_client(), "never-made-by-anybody-000000000000000", 0)
    seen = {}
    for name, user in (("paused", token), ("unknown", unknown)):
        logs.lines.clear()
        seen[name] = []
        for answer in (user.stats(), user.scan(url="http://example.com/"), user.history(), user.report(1)):
            headers = {key: value for key, value in answer.headers if key not in ("Date", "Retry-After")}
            seen[name].append((answer.status_code, answer.data, headers))
        seen[name].append([line.split("] ", 1)[1] for line in logs.lines])
    assert seen["paused"] == seen["unknown"] and seen["paused"][0][0] == 401
    assert run_sql("SELECT total_requests, last_seen_at FROM api_consumers") == before
    unpause()
    assert token.stats().status_code == 200


def test_tokens_of_a_paused_account_count_as_failed_ones(account):
    token = account.new_token()
    pause()
    statuses = [token.stats().status_code for _ in range(25)]
    assert statuses[0] == 401 and statuses[-1] == 429


# --- A pause in the middle of a check ----------------------------------------------------------------------

@pytest.fixture
def pause_during_a_check(monkeypatch):
    from backend.api import routes

    real = routes.combine_scores
    monkeypatch.setattr(routes, "combine_scores", lambda *values: (pause(), real(*values))[1])


def test_a_check_that_was_running_saves_nothing(account, pause_during_a_check):
    answer = account.scan()
    assert (answer.status_code, answer.get_json()) == (403, {"error": MESSAGE})
    assert count_rows("scan_records") == 0


def test_a_check_with_a_token_that_was_running(app, account, pause_during_a_check):
    token = account.new_token()
    answer = token.scan(url="http://example.com/")
    refused = type(token)(app.test_client(), "never-made-by-anybody-000000000000000", 0).scan(url="http://example.com/")
    assert (answer.status_code, answer.data) == (refused.status_code, refused.data) == (401, refused.data)
    assert count_rows("scan_records") == 0


def test_a_report_that_was_running_saves_nothing(account, monkeypatch):
    from backend.community_db import feedback

    scan, real = account.scan().get_json()["scan_id"], feedback.lock_owner
    monkeypatch.setattr(feedback, "lock_owner", lambda *values, **more: (pause(), real(*values, **more))[1])
    assert account.report(scan).status_code == 403
    assert count_rows("phishing_reports") == 0
    assert run_sql("SELECT reported_at FROM scan_records") == [{"reported_at": None}]


def test_a_pause_waits_for_a_check_that_is_being_saved(account):
    """After the pause is saved, no scan appears."""
    from backend.community_db.db_connector import get_db
    from backend.community_db.queries import is_paused_now

    done = threading.Event()
    with get_db() as session:
        assert is_paused_now(session, account.id) is False
        thread = threading.Thread(target=lambda: (pause(), done.set()))
        thread.start()
        assert not done.wait(0.3)
    thread.join()
    assert done.is_set()


def test_tokens_of_organisations_are_never_paused(user, account):
    pause()
    assert user.scan(url="http://example.com/").status_code == 200


# --- Limits that an admin set ----------------------------------------------------------------------------------

def scans_until_refused(user, most=60):
    for number in range(most):
        if user.scan(url="http://example.com/").status_code == 429:
            return number
    return most


@pytest.mark.parametrize("limit, expected", [(None, 10), (3, 3), (14, 14), (40, 40)])
def test_checks_per_minute(account, limit, expected):
    """40 is more than the general allowance of 30 requests, which grows with it."""
    run_sql("UPDATE users SET checks_per_minute = :limit", limit=limit)
    assert scans_until_refused(account, 50) == expected


def test_the_limit_counts_for_tokens_too_and_only_for_this_account(account, new_account):
    ben = new_account("ben@example.com")
    run_sql("UPDATE users SET checks_per_minute = 3 WHERE id = :id", id=account.id)
    account.scan()
    assert scans_until_refused(account.new_token()) == 2
    assert scans_until_refused(ben) == 10


def test_a_small_limit_does_not_block_reading(account):
    run_sql("UPDATE users SET checks_per_minute = 1")
    assert [account.history().status_code for _ in range(20)] == [200] * 20


def test_keys_of_organisations_keep_their_own_limit(new_user):
    assert scans_until_refused(new_user("Two", rpm=2)) == 2
    assert scans_until_refused(new_user("Twelve", rpm=12)) == 12
    assert scans_until_refused(new_user("Standard")) == 10


# --- Counting refusals ----------------------------------------------------------------------------------------------

def hits():
    from backend import limit_hits

    limit_hits.write_now()
    return {row["kind"]: row["count"] for row in run_sql("SELECT kind, count FROM limit_hits")}


def test_refused_requests_are_counted_by_kind(app, account):
    assert hits() == {}
    assert scans_until_refused(account) == 10
    account.scan()
    assert hits() == {"checks": 2}
    stranger = app.test_client()
    for _ in range(23):
        stranger.get("/api/v1/stats", headers={"Authorization": "Bearer nobody-has-this-token"},
                     environ_base={"REMOTE_ADDR": "203.0.113.7"})
    found = hits()
    assert found["checks"] == 2 and found["tokens"] == 3
    assert run_sql("SELECT day = (now() AT TIME ZONE 'UTC')::date AS today FROM limit_hits") == [{"today": True}] * 2


def test_kinds_of_every_address(app):
    from flask import g
    from backend import limit_hits

    for path, method, caller, kind in (
            ("/api/v1/scan", "POST", {"x": 1}, "checks"), ("/api/v1/history", "GET", {"x": 1}, "api"),
            ("/api/v1/scan", "POST", None, "tokens"), ("/api/v1/health", "GET", None, "api"),
            ("/sign-in", "POST", None, "sign-in"), ("/sign-up", "POST", None, "forms"), ("/sign-in", "GET", None, "pages"),
            ("/", "GET", None, "pages")):
        with app.test_request_context(path, method=method):
            g.api_consumer = caller
            assert limit_hits._kind() == kind, path
            assert kind in limit_hits.KINDS


def test_a_flood_costs_one_write(app, monkeypatch):
    from backend import limit_hits

    writes, real = [], limit_hits.get_db
    monkeypatch.setattr(limit_hits, "get_db", lambda: writes.append(1) or real())
    monkeypatch.setattr(limit_hits, "WRITE_EVERY", 0.3)
    for _ in range(500):
        limit_hits._note("pages")
    assert writes == []
    time.sleep(1)
    assert len(writes) == 1 and hits() == {"pages": 500}


def test_counting_is_never_a_reason_to_fail(app, account, monkeypatch, logs):
    from backend import limit_hits

    assert scans_until_refused(account) == 10
    real = limit_hits.get_db
    monkeypatch.setattr(limit_hits, "get_db", lambda: 1 / 0)
    limit_hits.write_now()
    assert "could not be written" in logs.text
    monkeypatch.setattr(limit_hits, "get_db", real)
    assert hits() == {"checks": 1}                  # it waited for the next time
    monkeypatch.setattr(limit_hits, "_kind", lambda: 1 / 0)
    assert account.scan().status_code == 429


def test_two_processes_add_up(app):
    from backend import limit_hits

    for _ in range(2):
        limit_hits._note("api")
        assert hits()["api"]
    assert hits() == {"api": 2}
