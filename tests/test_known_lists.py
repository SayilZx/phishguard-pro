"""
The check against Google's list: settings, counting, the call, results and what stays out of logs.

"Google" is a server on this computer here, see google_help.py.  Nothing can reach the real one.
"""

import json
import logging
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone

import pytest

from backend.known_lists import check, keeper, switch, tables, upkeep, wording
from backend.known_lists.google import CallFailed, Google, Match, read_answer
from backend.known_lists.switch import OFF, ON, STAND_IN, Switch, read_switch
from tests.conftest import GOOD_PASSWORD, LOGS, count_rows, run_sql
from tests.google_help import (  # noqa: F401
    KEY, check_of, choose, counts, fake_google, google_app, google_of, in_time, match_body, person, used,
)

LINK = "https://shop.example/login"
WARNING = "Suspected deceptive site"


# --- Settings -------------------------------------------------------------------------------

def test_off_is_the_standard_and_mistakes_turn_it_off():
    assert read_switch({}, True) == read_switch({"GOOGLE_WEB_RISK": "off"}, False) == Switch()
    good = {"GOOGLE_WEB_RISK": "on", "GOOGLE_WEB_RISK_KEY": KEY}
    assert read_switch(good, False) == Switch(ON, None, KEY, 40_000, 300, False)
    for change, problem in [
            ({"GOOGLE_WEB_RISK": "yes"}, "bad-mode"), ({"GOOGLE_WEB_RISK_KEY": ""}, "no-key"),
            ({"GOOGLE_WEB_RISK_KEY": f"{KEY[:20]} {KEY[20:]}"}, "bad-key"), ({"GOOGLE_WEB_RISK_KEY": "short"}, "bad-key"),
            ({"GOOGLE_WEB_RISK_MONTHLY_LIMIT": "45001"}, "bad-monthly-limit"),
            ({"GOOGLE_WEB_RISK_MONTHLY_LIMIT": "99"}, "bad-monthly-limit"),
            ({"GOOGLE_WEB_RISK_MONTHLY_LIMIT": "1e3"}, "bad-monthly-limit"),
            ({"GOOGLE_WEB_RISK_ACCOUNT_LIMIT": "0"}, "bad-account-limit"),
            ({"GOOGLE_WEB_RISK_ACCOUNT_LIMIT": "1001"}, "bad-account-limit"),
            ({"GOOGLE_WEB_RISK_SHOW_NO_MATCH": "maybe"}, "bad-show-no-match")]:
        found = read_switch(good | change, False)
        assert (found.mode, found.problem, found.key) == (OFF, problem, ""), change
        assert KEY not in repr(found)
    assert KEY not in repr(read_switch(good, False))


@pytest.mark.parametrize("key", ["", KEY])
def test_production_refuses_on_and_the_stand_in(key):
    found = read_switch({"GOOGLE_WEB_RISK": "on", "GOOGLE_WEB_RISK_KEY": key}, True)
    assert (found.mode, found.problem) == (OFF, "needs-service")
    found = read_switch({"GOOGLE_WEB_RISK": "stand-in"}, True)
    assert (found.mode, found.problem) == (OFF, "stand-in-live")


@pytest.mark.parametrize("mode, problem", [("on", "needs-service"), ("stand-in", "stand-in-live")])
def test_a_live_site_with_a_wrong_switch_works_as_if_it_were_off(app, monkeypatch, google_app, person, mode, problem):  # noqa: F811
    from config.settings import Settings

    monkeypatch.setattr(Settings, "is_production", property(lambda self: True))
    monkeypatch.setattr(switch.settings.__class__, "is_production", property(lambda self: True))
    monkeypatch.setenv("GOOGLE_WEB_RISK", mode)
    monkeypatch.setenv("GOOGLE_WEB_RISK_KEY", KEY)
    from flask import Flask

    small = Flask("small")
    check.init_app(small)
    assert check.of(small) is None and small.jinja_env.globals["google_check"] is None
    upkeep.run_once(*[small.extensions["google_check"][0], None])
    [state] = run_sql("SELECT state, problem FROM known_list_state")
    assert state == {"state": "off", "problem": problem}


# --- The call --------------------------------------------------------------------------------

def test_the_request_has_only_what_it_needs(fake_google):  # noqa: F811
    assert Google(KEY, fake_google.connect)("https://shop.example/a b&c=ü", 2) is None
    [asked] = fake_google.asked
    assert asked["path"] == "/v1/uris:search"
    assert asked["query"] == {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                              "uri": ["https://shop.example/a b&c=ü"]}
    assert asked["headers"]["X-Goog-Api-Key"] == KEY and KEY not in asked["line"]
    assert not {"Cookie", "Referer", "X-Forwarded-For"} & set(asked["headers"])


def test_answers():
    assert read_answer(b"{}") is None
    found = read_answer(match_body("UNWANTED_SOFTWARE", "MALWARE", "NEW_KIND").encode())
    assert found.kinds == ("MALWARE", "UNWANTED_SOFTWARE") and found.expires_at > datetime.now(timezone.utc)
    bad = ["", "[]", "null", "{", '{"error": {}}', '{"threat": {}}', '{"threat": []}', match_body("NEW_KIND"),
           '{"threat": {"threatTypes": ["MALWARE"]}}', '{"threat": {"threatTypes": "MALWARE", "expireTime": "x"}}',
           '{"threat": {"threatTypes": ["MALWARE"], "expireTime": "2027-13-45T99:00:00Z"}}', "[" * 20000,
           match_body("MALWARE", seconds=-5)]
    for body in bad:
        with pytest.raises(CallFailed, match="unreadable"):
            read_answer(body.encode())


@pytest.mark.parametrize("status, body, kind", [
    (302, "", "unreadable"), (400, "{}", "unreadable"), (400, '{"reason": "API_KEY_INVALID"}', "key-refused"),
    (401, "", "key-refused"), (403, "", "key-refused"), (404, "", "unreadable"), (429, "", "too-many"),
    (500, "", "unreachable"), (503, "", "unreachable"), (504, "", "slow"), (200, "x" * 70_000, "unreadable")])
def test_failures_have_a_kind_and_nothing_else(fake_google, status, body, kind):  # noqa: F811
    fake_google.status, fake_google.body = status, body
    with pytest.raises(CallFailed) as failed:
        Google(KEY, fake_google.connect)(LINK, 2)
    assert str(failed.value) == failed.value.kind == kind and len(fake_google.asked) == 1     # no second try
    assert failed.value.__context__ is None and failed.value.__cause__ is None
    assert LINK not in "".join(traceback.format_exception(failed.value))


def test_a_slow_answer_ends_in_time(fake_google):  # noqa: F811
    fake_google.wait = 3
    began = time.monotonic()
    with pytest.raises(CallFailed, match="slow"):
        Google(KEY, fake_google.connect)(LINK, 0.4)
    assert time.monotonic() - began < 1


def test_nobody_there():
    import http.client

    with pytest.raises(CallFailed, match="unreachable"):
        Google(KEY, lambda seconds: http.client.HTTPConnection("127.0.0.1", 1, timeout=seconds))(LINK, 1)


def test_an_attempt_to_reach_the_real_google_fails_a_test(tmp_path):
    """The app catches the error, so the test must fail for another reason: the list of attempts."""
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    inner = tmp_path / "test_reaches_google.py"
    inner.write_text("from backend.known_lists.google import CallFailed, Google\n\n\n"
                     "def test_it():\n    try:\n        Google('k' * 40)('https://shop.example/', 1)\n"
                     "    except CallFailed:\n        pass\n", encoding="utf-8")
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "tests.conftest", str(inner)],
                          cwd=root, capture_output=True, text=True, timeout=120)
    assert done.returncode == 1 and "tried to reach the outside network" in done.stdout
    assert "webrisk.googleapis.com" in done.stdout


# --- Counting ----------------------------------------------------------------------------------

def make_keeper(call=lambda address, seconds: None, site=100, account=50):
    return keeper.Keeper("google", call, site, account)


def ask(one, owner="ada", carried="nobody", address=LINK):
    return one.ask(address, tables.fingerprint_of(address), owner, carried, 2)


def test_the_last_calls_go_to_one_request_each(app):
    made = []
    one = make_keeper(lambda address, seconds: made.append(address), site=12)
    start = threading.Barrier(20)
    answers = []

    def run(number):
        start.wait()
        answers.append(ask(one, f"owner-{number}")["state"])

    threads = [threading.Thread(target=run, args=(number,)) for number in range(20)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert len(made) == answers.count("no_match") == used() == 12
    assert len(answers) == 20 and set(answers) <= {"no_match", "over_limit", "failed"}
    assert used("known_list_account_usage") == 12               # nobody pays for a call that was not made


def test_an_account_has_its_own_limit(app):
    one = make_keeper(account=2)
    assert [ask(one)["state"] for _ in range(3)] == ["no_match", "no_match", "over_limit"]
    assert ask(one)["reason"] == "account" and ask(one, "ben")["state"] == "no_match"
    assert used() == 3 and counts() == {"over-account": 2}


def test_it_is_counted_and_saved_before_the_call(app):
    seen = []

    def call(address, seconds):
        seen.append(used())
        raise SystemExit            # the app stops halfway

    with pytest.raises(SystemExit):
        ask(make_keeper(call))
    assert seen == [1] and used() == 1


def test_without_a_count_there_is_no_call(app):
    made = []
    one = make_keeper(lambda address, seconds: made.append(address))
    run_sql("ALTER TABLE known_list_usage RENAME TO hidden")
    try:
        assert ask(one) == {"state": "failed", "reason": "not-counted"}
    finally:
        run_sql("ALTER TABLE hidden RENAME TO known_list_usage")
    assert not made and used("known_list_account_usage") == 0


def test_a_held_row_does_not_hold_up_a_check(app):
    from sqlalchemy import text

    from backend.community_db.db_connector import engine

    one = make_keeper()
    ask(one)
    with engine.begin() as connection:
        connection.execute(text("SELECT * FROM known_list_usage FOR UPDATE"))
        began = time.monotonic()
        assert ask(one)["state"] == "failed" and time.monotonic() - began < 2


def test_an_outage_does_not_use_up_the_month(app, monkeypatch):
    def call(address, seconds):
        raise CallFailed("unreachable")

    one = make_keeper(call)
    assert [ask(one)["reason"] for _ in range(7)] == ["unreachable"] * 5 + ["paused"] * 2
    assert used() == 5 and counts() == {"unreachable": 5, "paused": 2}
    one._paused_until = 0
    one._call = lambda address, seconds: None
    assert ask(one)["state"] == "no_match" and one._failures == 0 and one.last_ok_at


def test_a_refused_key_pauses_at_once_and_is_told_to_the_admin(app):
    def call(address, seconds):
        raise CallFailed("key-refused")

    one = make_keeper(call)
    assert [ask(one)["reason"] for _ in range(2)] == ["key-refused", "paused"] and one.problem == "key-refused"
    assert one._paused_until - time.monotonic() > 800


def test_a_new_month_begins_at_0(app):
    run_sql("INSERT INTO known_list_usage VALUES ('google', '2026-01-01', 100)")
    assert ask(make_keeper())["state"] == "no_match"


# --- Results -----------------------------------------------------------------------------------

def scan(person_, link=LINK, **more):
    from backend.extensions import limiter

    limiter.reset()
    response = person_.scan(url=link, **more)
    assert response.status_code == 200, response.get_data(as_text=True)
    return response


def low_score(application, score=0.1):
    application.config["XGB_MODEL"].score = score


def test_a_match(google_app, person, fake_google):  # noqa: F811
    application = google_app()
    low_score(application)
    ada = person(application)
    fake_google.body = match_body()
    answer = scan(ada).get_json()
    google = answer["known_lists"]["google"]
    assert answer["verdict"] == "HIGH_RISK" and answer["combined_score"] == pytest.approx(0.1)
    assert answer["guidance"]["title"] == "Don't open this link" and google["after_expiry"]["guidance"] is None
    assert (google["state"], google["title"], google["is_test"], google["label"]) == ("match", WARNING, False, None)
    assert "possibly unsafe" in google["text"] and google["links"][0] == wording.CREDIT
    assert 3500 < google["expires_in"] <= 3600
    assert google["after_expiry"]["verdict"] == "LOW_RISK"
    assert fake_google.addresses == ["https://shop.example/login"]
    [saved] = run_sql("SELECT combined_score, url_score FROM scan_records")
    assert saved["combined_score"] == pytest.approx(0.1)            # our own result is what is saved
    # The history has it until it ends, and asks nobody
    [row] = ada.history().get_json()["scans"]
    assert row["risk_level"] == "HIGH_RISK" and row["known_lists"]["google"]["title"] == WARNING
    run_sql("UPDATE known_list_matches SET expires_at = now() - interval '1 second'")
    [row] = ada.history().get_json()["scans"]
    assert row["risk_level"] == "LOW_RISK" and row["guidance"] == google["after_expiry"]["guidance"]
    assert row["known_lists"]["google"]["state"] == "not_saved" and len(fake_google.asked) == 1


def test_a_match_helps_others_who_agreed_and_costs_nothing(google_app, person, fake_google):  # noqa: F811
    application = google_app()
    fake_google.body = match_body("MALWARE")
    scan(person(application), LINK + "?token=ada-1")
    for name, choice, state in (("ben", True, "match"), ("cleo", False, "not_checked"), ("dan", None, "not_checked")):
        someone = person(application, f"{name}@example.com", choice)
        assert google_of(scan(someone))["state"] == state
        assert someone.history().get_json()["scans"][0]["known_lists"]["google"]["state"] == state
    assert len(fake_google.asked) == used() == 1


def test_no_match_does_not_show_and_nobody_can_tell(google_app, person, fake_google, lookups):  # noqa: F811
    application = google_app(GOOGLE_WEB_RISK_ACCOUNT_LIMIT="1")
    ada = person(application)
    found = [google_of(scan(ada, link)) for link in (
        LINK, "https://shop.example/verify", "https://bit.ly/3InvEnt", "http://192.168.1.20/admin", "http://intranet/login",
        "https://9f3kq7vt2mxw8lpzab.files.example/view")]
    assert all(each == found[0] for each in found)
    assert found[0]["state"] == "nothing_to_show" and found[0]["text"] == wording.NOTHING and found[0]["reason"] is None
    assert fake_google.addresses == [LINK]
    assert counts() == {"over-account": 1, "not-sent-short-link": 1, "not-sent-private": 2, "not-sent-code-in-name": 1}
    assert count_rows("known_list_matches") == 0


def test_with_the_answer_of_google_it_may_be_told(google_app, person, fake_google):  # noqa: F811
    application = google_app(GOOGLE_WEB_RISK_SHOW_NO_MATCH="on", GOOGLE_WEB_RISK_ACCOUNT_LIMIT="3")
    ada = person(application)
    found = google_of(scan(ada))
    assert found["state"] == "no_match" and found["text"] == wording.NO_MATCH
    assert google_of(scan(ada, LINK + "/Xy7"))["text"] == f"{wording.NO_MATCH} {wording.CUT}"
    found = google_of(scan(ada, "https://bit.ly/3InvEnt"))
    assert (found["state"], found["reason"]) == ("not_checked", "short-link")
    found = google_of(scan(ada, "https://evil.example\\@192.168.1.20/admin"))
    assert found["state"] == "no_match" and [(each["site"], each["reason"]) for each in found["not_sent"]] == [
        ("192.168.1.20", "private")]
    found = google_of(scan(ada))
    assert (found["state"], found["reason"], found["text"]) == ("over_limit", "account", wording.OVER["account"])


@pytest.mark.parametrize("link, browser, other", [
    ("https://paypal.com\\@evil.example/login", "https://paypal.com/", "https://evil.example/login"),
    ("https://evil.example\\@paypal.com/login", "https://evil.example/", "https://paypal.com/login")])
def test_links_that_programs_read_differently(google_app, person, fake_google, link, browser, other):  # noqa: F811
    application = google_app()
    ada = person(application)
    scan(ada, link)
    assert fake_google.addresses == [browser, other] and used() == used("known_list_account_usage") == 2
    fake_google.by_address[other] = match_body()
    found = google_of(scan(ada, link))
    assert found["state"] == "match" and "which some programs open" in found["text"]
    fake_google.by_address[browser] = match_body("MALWARE", minutes=5)
    run_sql("DELETE FROM known_list_matches")
    found = google_of(scan(ada, link))
    assert found["kinds"] == ["SOCIAL_ENGINEERING", "MALWARE"] and found["text"].endswith(
        f" This is about {browser.split('/')[2]}, which a browser opens, and {other.split('/')[2]}, which some programs open instead.")
    assert found["expires_in"] <= 300                       # the one that ends first


@pytest.mark.parametrize("records", [{}, {"A": ["10.0.0.5"]}, {"A": ["8.8.8.8"], "AAAA": ["::ffff:10.0.0.5"]},
                                     {"A": ["8.8.8.8", "192.168.0.1"]}])
def test_only_public_sites_are_sent(google_app, person, fake_google, lookups, records):  # noqa: F811
    application = google_app()
    lookups.records = records
    assert google_of(scan(person(application), "https://www.shop.example/login"))["state"] == "nothing_to_show"
    assert not fake_google.asked and used() == 0 and sum(counts().values()) == 1
    assert "www.shop.example." in lookups.dns_hosts                 # the exact name, nothing added to it


def test_a_failed_lookup_sends_nothing(google_app, person, fake_google, lookups):  # noqa: F811
    application = google_app()
    lookups.dns_error = TimeoutError()
    scan(person(application))
    assert not fake_google.asked and counts() == {"not-sent-no-address": 1}


def test_slow_and_broken(google_app, person, fake_google):  # noqa: F811
    application = google_app()
    ada = person(application)
    fake_google.wait = 5
    began = time.monotonic()
    answer = scan(ada).get_json()
    assert time.monotonic() - began < 4.6
    assert answer["known_lists"]["google"]["text"] == wording.SLOW and answer["partial"] is False
    fake_google.wait, fake_google.status = 0, 500
    answer = scan(ada).get_json()
    assert answer["known_lists"]["google"]["text"] == wording.FAILED and answer["partial"] is False
    assert counts() == {"slow": 1, "unreachable": 1} and used() == 2


def test_tokens_never_get_or_cause_anything(google_app, person, fake_google, new_user):  # noqa: F811
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    application = google_app()
    ada = person(application)
    fake_google.body = match_body()
    scan(ada)
    with get_db() as session:
        _, token = store.add_token(session, ada.id, "ada's token")
    client = application.test_client()
    bearer = {"Authorization": f"Bearer {token}"}
    answer = client.post("/api/v1/scan", json={"url": LINK}, headers=bearer).get_json()
    assert answer["known_lists"]["google"]["reason"] == "token" and "Google lists" not in json.dumps(answer)
    rows = client.get("/api/v1/history", headers=bearer).get_json()["scans"]
    assert rows and {row["known_lists"]["google"]["state"] for row in rows} == {"not_checked"}
    other = new_user().with_client(client).scan(url=LINK).get_json()
    assert other["known_lists"]["google"]["reason"] == "token"
    assert client.post("/api/v1/google-check", json={"ask": True}, headers=bearer).status_code == 401
    assert len(fake_google.asked) == 1


def test_messages_and_the_header(google_app, person, fake_google):  # noqa: F811
    application = google_app()
    ada = person(application)
    found = ada.api_post("scan", {"message": "Open https://shop.example/login now"}).get_json()["known_lists"]["google"]
    assert found["reason"] == "no-link" and not fake_google.asked
    ada.scan(message="Open https://other.example/login now", url=LINK)
    assert fake_google.addresses == [LINK]
    token = ada.csrf
    answer = ada.client.post("/api/v1/scan", json={"url": LINK}, headers={"X-CSRF-Token": token, "X-Google-Check": "no"})
    assert google_of(answer)["reason"] == "not-this-time" and len(fake_google.asked) == 1
    choose(ada, False)
    answer = ada.client.post("/api/v1/scan", json={"url": LINK}, headers={"X-CSRF-Token": token, "X-Google-Check": "yes"})
    assert google_of(answer)["reason"] == "declined" and len(fake_google.asked) == 1


@pytest.mark.parametrize("kind, after", [("phishing", "HIGH_RISK"), ("reviewed", "LOW_RISK")])
def test_a_correction_does_not_silence_google(google_app, person, fake_google, kind, after):  # noqa: F811
    application = google_app()
    low_score(application)
    ada = person(application)
    run_sql("INSERT INTO site_corrections (kind, host, expires_at) VALUES (:kind, 'shop.example',"
            " CASE WHEN :kind = 'reviewed' THEN now() + interval '9 days' END)", kind=kind)
    fake_google.body = match_body()
    answer = scan(ada).get_json()
    assert answer["verdict"] == "HIGH_RISK" and answer["correction"]["kind"] == kind
    assert answer["known_lists"]["google"]["state"] == "match"
    assert answer["known_lists"]["google"]["after_expiry"]["verdict"] == after


# --- The choice -----------------------------------------------------------------------------------

def post_choice(someone, body, **headers):
    return someone.client.post("/api/v1/google-check", json=body, headers={"X-CSRF-Token": someone.csrf, **headers})


def test_nothing_is_sent_until_somebody_agrees(google_app, person, fake_google):  # noqa: F811
    application = google_app()
    ada = person(application, choice=None)
    assert 'data-choice=""' in ada.client.get("/check").get_data(as_text=True)
    assert google_of(scan(ada))["reason"] == "not-chosen"
    for ask_google, shown in ((False, "no"), (True, "yes")):
        assert post_choice(ada, {"ask": ask_google}).get_json() == {"ask": ask_google}
        assert f'data-choice="{shown}"' in ada.client.get("/check").get_data(as_text=True)
    assert not fake_google.asked
    scan(ada)
    assert len(fake_google.asked) == 1
    for body in ({}, {"ask": "yes"}, {"ask": 1}, [], {"ask": True, "more": 1}):
        assert post_choice(ada, body).status_code == 422
    assert post_choice(ada, {"ask": False}, **{"X-CSRF-Token": "x"}).status_code == 403
    assert application.test_client().post("/api/v1/google-check", json={"ask": True}).status_code in (401, 403)
    assert run_sql("SELECT google_check FROM users") == [{"google_check": True}]


def test_a_choice_that_cannot_be_saved(google_app, person, monkeypatch):  # noqa: F811
    from sqlalchemy.exc import OperationalError

    from backend.known_lists import pages

    ada = person(google_app())

    def fail(*_):
        raise OperationalError("UPDATE users", {}, Exception("gone"))

    monkeypatch.setattr(pages, "save_choice", fail)
    assert post_choice(ada, {"ask": False}).status_code == 503
    assert scan(ada).status_code == 200


# --- Nothing here stops a check ------------------------------------------------------------------------

@pytest.mark.parametrize("module, name", [
    ("check", "read_choice"), ("check", "who_is"), ("address", "readings"), ("check", "why_not_public"),
    ("tables", "fingerprint_of"), ("tables", "find_matches"), ("tables", "this_month"), ("tables", "count"),
    ("tables", "save_match"), ("tables", "do_not_wait"), ("tables", "match_answer")])
def test_whatever_breaks_the_check_goes_on(google_app, person, fake_google, monkeypatch, module, name):  # noqa: F811
    import importlib

    application = google_app()
    ada = person(application)
    fake_google.body = match_body()

    def fail(*arguments, **more):
        raise RuntimeError(f"invented {LINK}")

    monkeypatch.setattr(importlib.import_module(f"backend.known_lists.{module}"), name, fail)
    LOGS.lines.clear()
    answer = scan(ada).get_json()
    assert answer["own_verdict"] == "HIGH_RISK" if "own_verdict" in answer else answer["combined_score"] > 0
    assert ada.history().status_code == 200 and ada.client.get("/check").status_code == 200
    assert answer["known_lists"]["google"]["state"] in ("failed", "match")
    assert LINK not in "\n".join(LOGS.lines)


def test_no_thread_and_too_many(google_app, person, monkeypatch):  # noqa: F811
    application = google_app()
    ada = person(application)
    one = check_of(application)
    taken = [one._free.acquire(blocking=False) for _ in range(check.MAX_RUNNING)]
    assert all(taken) and google_of(scan(ada))["state"] == "failed"
    for _ in taken:
        one._free.release()


def test_tables_that_are_gone(google_app, person, fake_google):  # noqa: F811
    application = google_app()
    ada = person(application)
    names = ("known_list_matches", "known_list_usage", "known_list_counts", "known_list_account_usage")
    for name in names:
        run_sql(f"ALTER TABLE {name} RENAME TO gone_{name}")
    try:
        assert google_of(scan(ada))["state"] == "failed" and not fake_google.asked
        assert ada.history().status_code == 200
    finally:
        for name in names:
            run_sql(f"ALTER TABLE gone_{name} RENAME TO {name}")


def test_a_broken_setup_leaves_it_off(monkeypatch, make_app):
    monkeypatch.setattr(check, "read_switch", lambda: 1 / 0)
    application = make_app(GOOGLE_WEB_RISK="stand-in")
    assert check_of(application) is None and application.test_client().get("/").status_code == 200


# --- The stand-in ----------------------------------------------------------------------------------------

def test_the_stand_in_never_passes_for_google(google_app, person, fake_google):  # noqa: F811
    application = google_app("stand-in", GOOGLE_WEB_RISK_SHOW_NO_MATCH="on")
    ada = person(application)
    for name, state in (("deceptive", "match"), ("malware", "match"), ("unwanted", "match"), ("short", "match"),
                        ("slow", "slow"), ("broken", "failed"), ("other", "no_match")):
        found = google_of(scan(ada, f"https://{name}.example/login"))
        assert found["state"] == state and found["label"] == "Test result, not from Google" and found["is_test"]
        assert "Advisory" not in json.dumps(found) and not found["links"]
        assert "Google lists" not in found["text"] and "Google didn't" not in found["text"]
    for row in ada.history().get_json()["scans"]:
        found = row["known_lists"]["google"]
        assert found["is_test"] and found["label"] and "Advisory" not in json.dumps(found)
    assert {row["list"] for table in ("usage", "matches", "counts", "account_usage")
            for row in run_sql(f"SELECT list FROM known_list_{table}")} == {"google-test"}
    assert not fake_google.asked
    # The real check never finds them
    real = google_app()
    assert google_of(scan(person(real, "ben@example.com"), "https://deceptive.example/login"))["state"] == "nothing_to_show"


# --- Keeping and deleting -----------------------------------------------------------------------------------

ACTIVE = Switch(ON, None, KEY)


def owners():
    return {row["owner_hash"]: row["used"] for row in run_sql("SELECT owner_hash, used FROM known_list_account_usage")}


def test_what_has_run_out_goes(app):
    run_sql("INSERT INTO known_list_matches VALUES ('google', 'old', 'MALWARE', now()), ('google', 'new', 'MALWARE', now() + interval '1 h')")
    run_sql("INSERT INTO known_list_account_usage VALUES ('google', '2026-01-01', 'x', 5)")
    ask(make_keeper())
    upkeep.run_once(ACTIVE, None)
    assert [row["fingerprint"] for row in run_sql("SELECT fingerprint FROM known_list_matches")] == ["new"]
    assert owners() == {"ada": 1}
    for off in (Switch(), Switch(problem="no-key")):
        upkeep.run_once(off, None)
    assert count_rows("known_list_matches") == count_rows("known_list_account_usage") == 0 and used() == 1


def delete(someone):
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    with get_db() as session:
        store.delete_user(session, store.lock_user(session, someone.id))


@pytest.mark.parametrize("days_later", [0, 1, 5])
def test_a_new_account_with_the_address_goes_on_with_the_count(google_app, person, days_later):  # noqa: F811
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    application = google_app(GOOGLE_WEB_RISK_ACCOUNT_LIMIT="3")
    ada = person(application)
    for _ in range(2):
        scan(ada)
    [before] = owners()
    delete(ada)
    upkeep.run_once(ACTIVE, None)
    [left] = owners().items()
    assert left[0] != before and left[1] == 2               # one number, under another hash, and nothing else
    if days_later:
        run_sql("UPDATE given_up_addresses SET expires_at = expires_at - make_interval(days => :days)", days=days_later)
        with get_db() as session:
            store.purge(session)
        upkeep.run_once(ACTIVE, None)
        assert owners() == dict([left])
    again = person(application)
    assert again.id != ada.id
    states = [(scan(again), used("known_list_account_usage"))[1] for _ in range(3)]
    assert states[0] == 3 and used() == 3 and counts() == {"over-account": 2}
    run_sql("UPDATE known_list_account_usage SET month = month - interval '1 month'")
    upkeep.run_once(ACTIVE, None)
    assert owners() == {}                                   # gone with the month


def test_somebody_else_does_not_get_the_count(google_app, person):  # noqa: F811
    application = google_app(GOOGLE_WEB_RISK_ACCOUNT_LIMIT="1")
    ada = person(application)
    scan(ada)
    delete(ada)
    upkeep.run_once(ACTIVE, None)
    scan(person(application, "ben@example.com"))
    assert used() == 2


def test_the_state_for_the_admin(app):
    one = make_keeper()
    upkeep.run_once(ACTIVE, one)
    ask(one)
    one.problem = "key-refused"
    upkeep.run_once(ACTIVE, one)
    [row] = run_sql("SELECT * FROM known_list_state")
    assert (row["state"], row["problem"], row["monthly_limit"]) == ("on", "key-refused", 40_000) and row["last_ok_at"]
    upkeep.run_once(Switch(problem="no-key"), None)
    [row] = run_sql("SELECT * FROM known_list_state")
    assert (row["state"], row["problem"]) == ("off", "no-key") and row["last_ok_at"]


def test_the_timer_runs_at_once_and_survives_a_failure(app, monkeypatch):
    ran = []
    monkeypatch.setattr(upkeep, "EVERY_SECONDS", 0.02)
    monkeypatch.setattr(upkeep, "run_once", lambda *given: ran.append(1) or 1 / 0)
    LOGS.lines.clear()
    thread = upkeep.start(Switch(), None)
    time.sleep(0.3)
    upkeep.stop()
    thread.join(2)
    assert len(ran) > 2 and not thread.is_alive()
    assert sum("could not be tidied up" in line for line in LOGS.lines) == 1


# --- Logs ------------------------------------------------------------------------------------------------------

def test_nothing_private_in_logs_or_errors(google_app, person, fake_google, monkeypatch, capfd):  # noqa: F811
    """Every outcome, with logs at their most talkative: of the app, the libraries and the database."""
    monkeypatch.setattr(logging.getLogger(), "level", logging.DEBUG)
    LOGS.lines.clear()
    application = google_app()
    ada = person(application)
    full = "https://shop.example/login/9f3kQ7vT2mXw8LpZ?email=ada@mail.example#x"
    sent = "https://shop.example/login/"
    fake_google.body = match_body()
    scan(ada, full)
    fake_google.by_address[sent] = "{}"
    run_sql("DELETE FROM known_list_matches")
    bodies = [scan(ada, full).get_data(as_text=True)]
    for status in (302, 400, 403, 429, 500):
        fake_google.status = status
        check_of(application).keeper._paused_until = 0
        bodies.append(scan(ada, full).get_data(as_text=True))
    fake_google.status, check_of(application).keeper._paused_until = 200, 0
    fake_google.wait = 3
    scan(ada, full)
    fake_google.wait = 0
    for table in ("known_list_matches", "known_list_usage", "known_list_account_usage", "known_list_counts"):
        check_of(application).keeper._paused_until = 0
        run_sql(f"ALTER TABLE {table} RENAME TO gone")
        try:
            bodies += [scan(ada, full).get_data(as_text=True), ada.history().get_data(as_text=True)]
        finally:
            run_sql(f"ALTER TABLE gone RENAME TO {table}")
    monkeypatch.setattr(keeper.Keeper, "_reserve", lambda *given: (_ for _ in ()).throw(ValueError(repr(given))))
    bodies.append(scan(ada, full).get_data(as_text=True))
    upkeep.run_once(ACTIVE, check_of(application).keeper)
    check_of(application).wait_until_idle()
    printed = "".join(capfd.readouterr())
    who = check.who_is(type("Account", (), {"user_id": ada.id, "limit_key": f"user:{ada.id}", "email": ada.email}))
    private = {"full link": full, "address that was sent": sent, "its path": "/login/", "fingerprint": tables.fingerprint_of(sent),
               "scrambled account": who.owner, "scrambled address": who.carried, "key": KEY, "start of the key": KEY[:12]}
    written = "\n".join(LOGS.lines) + printed
    assert "could not be counted" in written            # the failures did reach the log
    for name, text in private.items():
        assert text not in written, name
        if name not in ("full link", "address that was sent", "its path"):
            assert text not in "\n".join(bodies), name
    assert sent not in repr(who) and who.owner not in repr(who)


# --- Off ---------------------------------------------------------------------------------------------------------

def test_while_it_is_off_it_is_not_there(app, account, fake_google):  # noqa: F811
    choose(account, True)
    run_sql("INSERT INTO known_list_matches VALUES ('google', :print, 'MALWARE', now() + interval '1 hour')",
            print=tables.fingerprint_of(LINK))
    answer = account.scan(url=LINK).get_json()
    assert "known_lists" not in answer and "known_lists" not in account.history().get_json()["scans"][0]
    response = account.client.post("/api/v1/google-check", json={"ask": True})
    nowhere = account.client.post("/api/v1/nowhere", json={"ask": True})
    assert (response.status_code, response.get_data()) == (nowhere.status_code, nowhere.get_data())
    for path in ("/", "/check", "/history", "/result", "/privacy", "/account", "/about"):
        html = account.client.get(path).get_data(as_text=True)
        assert "oogle" not in html, path
    assert used() == 0
