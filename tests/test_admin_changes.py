"""What admins can change: every change has its entry in the log, or it does not happen."""

import re
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy.exc import DBAPIError

from admin.models import AdminBase
from tests.admin_help import REASON, entries
from tests.conftest import count_rows, mails_to, run_sql

FAIL_LOG = "ALTER TABLE admin_log ADD CONSTRAINT refuse CHECK (false) NOT VALID"
PUBLIC_TABLES = ("users", "user_sessions", "api_consumers", "scan_records", "phishing_reports", "genuine_reports",
                 "site_corrections", "given_up_addresses", "invitations",
                 "email_links", "known_browsers")


def everything():
    """Every row that a change could touch."""
    return {table: run_sql(f"SELECT to_jsonb(t) AS row FROM {table} t ORDER BY 1")
            for table in (*PUBLIC_TABLES, *AdminBase.metadata.tables)}


@pytest.fixture
def world(admin, account):
    """An account with a scan and a token, a key, a report, and an admin who has the account open."""
    account.scan()
    token = account.new_token()
    run_sql("INSERT INTO api_consumers (id, token_hash, org_name, is_active, total_requests)"
            " VALUES (900, 'x', 'Kiwi Ltd', TRUE, 0)")
    run_sql("INSERT INTO phishing_reports (id, url, attack_types, confidence, report_count, source)"
            " VALUES (800, 'http://bad.example/login', '[]', 0.9, 3, 'community')")
    run_sql("INSERT INTO genuine_reports (id, url, report_count) VALUES (700, 'good.example/', 2)")
    run_sql("INSERT INTO site_corrections (id, kind, host) VALUES (600, 'phishing', 'wrong.example')")
    run_sql("INSERT INTO invitations (id, code_hash, expires_at) VALUES (500, 'x', now() + interval '7 days')")
    admin.open()
    return {"account": str(account.id), "token": str(token.id), "raw": token, "person": account}


# endpoint -> (address, fields besides reason, needs a fresh code, action in the log)
CHANGES = {
    "admin.sign_out": ("/sign-out", (), False, "sign-out"),
    "admin.users": ("/users", ("email",), False, "search"),
    "admin.pause": ("/account/pause", ("account",), False, "pause"),
    "admin.unpause": ("/account/unpause", ("account",), False, "unpause"),
    "admin.sign_out_everywhere": ("/account/sign-out-everywhere", ("account",), False, "sign-out-all"),
    "admin.turn_off_token": ("/account/tokens/turn-off", ("account", "token"), False, "token-off"),
    "admin.account_limit": ("/account/limit", ("account", "checks_per_minute"), True, "account-limit"),
    "admin.delete_account": ("/account/delete", ("account", "sure"), True, "account-delete"),
    "admin.keys": ("/keys", ("name",), True, "key-create"),
    "admin.key_limit": ("/keys/900/limit", ("limit",), True, "key-limit"),
    "admin.turn_off_key": ("/keys/900/turn-off", (), False, "key-off"),
    "admin.account_day_limit": ("/account/day-limit", ("account", "checks_per_day"), True, "account-day-limit"),
    "admin.key_day_limit": ("/keys/900/day-limit", ("day_limit",), True, "key-day-limit"),
    "admin.review_report": ("/reports/800/reviewed", (), False, "feedback-reviewed"),
    "admin.remove_report": ("/reports/800/remove", (), False, "report-remove"),
    "admin.all_corrections": ("/corrections", ("kind", "address"), True, "correction-make"),
    "admin.end_correction": ("/corrections/600/end", (), True, "correction-end"),
    "admin.invitations": ("/invitations", (), True, "invite-create"),
    "admin.cancel_invitation": ("/invitations/500/cancel", (), True, "invite-cancel"),
}
each_change = pytest.mark.parametrize("endpoint", CHANGES)


def request_for(endpoint, admin, world, with_code=True):
    """(address, fields) of a request that works."""
    address, names, needs_code, _ = CHANGES[endpoint]
    values = {"account": world["account"], "token": world["token"], "email": "ada@example.com", "sure": "yes",
              "checks_per_minute": "25", "limit": "25", "name": "Fig Ltd",
              "checks_per_day": "250", "day_limit": "250", "kind": "phishing", "address": "worse.example"}
    fields = {name: values[name] for name in names}
    if endpoint != "admin.sign_out":
        fields["reason"] = REASON
    if needs_code and with_code:
        fields["code"] = admin.code()
    if endpoint == "admin.unpause":
        run_sql("UPDATE users SET paused_at = now()")
    return address, fields


def test_no_route_was_forgotten(admin_app):
    """A new route that changes something must be added to CHANGES, and with it to the tests below."""
    posts = {rule.endpoint for rule in admin_app.url_map.iter_rules() if "POST" in rule.methods}
    assert posts == {*CHANGES, "admin.sign_in"}
    others = {method for rule in admin_app.url_map.iter_rules() for method in rule.methods}
    assert others == {"GET", "HEAD", "OPTIONS", "POST"}


def test_every_page_needs_a_session(admin):
    """Loops over the routes, so a new one is private or this test fails."""
    stranger = admin.other_browser()
    for rule in admin.app.url_map.iter_rules():
        if rule.endpoint in ("static", "admin.sign_in"):
            continue
        address = re.sub(r"<[^>]+>", "1", rule.rule)
        for method in rule.methods:
            answer = stranger.client.open(address, method=method, base_url=admin.host)
            assert answer.status_code == 303 and answer.headers["Location"] == "/sign-in", (method, address)


@each_change
def test_a_change_writes_exactly_one_entry(admin, world, endpoint):
    address, fields = request_for(endpoint, admin, world)
    before, log_before = everything(), entries()
    answer = admin.post(address, **fields)
    assert answer.status_code == (200 if endpoint in ("admin.keys", "admin.invitations") else 303), answer.text
    after, log = everything(), entries()
    assert log[:-1] == log_before and log[-1]["action"] == CHANGES[endpoint][3]
    assert log[-1]["admin_id"] == admin.id
    assert log[-1]["reason"] == (None if endpoint == "admin.sign_out" else REASON)
    changed = {table for table in after if after[table] != before[table]}
    assert changed - {"admin_log", "admin_authenticators"}, "nothing was changed"


@each_change
def test_a_request_from_elsewhere_changes_nothing(admin, world, new_admin, endpoint):
    address, fields = request_for(endpoint, admin, world)
    good, other = admin.csrf, new_admin("ben").signed_in().csrf
    before = everything()
    for browser, token, headers, status in (
            (admin.other_browser(), good, {}, 303), (admin, "", {}, 400), (admin, "x" * 64, {}, 400),
            (admin, other, {}, 400), (admin, good, {"Origin": "https://evil.example"}, 403),
            (admin, good, {"Origin": "null"}, 403), (admin, good, {"Sec-Fetch-Site": "cross-site"}, 403)):
        answer = browser.raw_post(address, {**fields, "csrf_token": token}, headers=headers)
        assert answer.status_code == status, (token[:3], headers)
        assert everything() == before


@each_change
def test_no_entry_no_change(admin, world, endpoint):
    address, fields = request_for(endpoint, admin, world)
    before = everything()
    run_sql(FAIL_LOG)
    answer = admin.post(address, **fields)
    assert answer.status_code == 503 and "new-key-value" not in answer.text
    assert everything() == before           # the code is not used up either
    assert mails_to("ada@example.com") == []


def test_no_entry_no_sign_in(new_admin):
    admin = new_admin()
    run_sql(FAIL_LOG)
    assert admin.sign_in().status_code == 503 and not admin.session_id
    assert admin.sign_in(admin.recovery_codes[0]).status_code == 503
    assert count_rows("admin_sessions") == 0
    assert run_sql("SELECT count(*) AS n FROM admin_recovery_codes WHERE used_at IS NOT NULL") == [{"n": 0}]


@each_change
def test_a_session_that_ended_changes_nothing(admin, world, endpoint):
    address, fields = request_for(endpoint, admin, world)
    token = admin.csrf
    run_sql("UPDATE admin_sessions SET last_used_at = now() - interval '31 minutes'")
    before = everything()
    answer = admin.raw_post(address, {"csrf_token": token, **fields})
    assert answer.status_code == 303 and answer.headers["Location"].startswith("/sign-in")
    assert {**everything(), "admin_sessions": 0} == {**before, "admin_sessions": 0}


def test_a_session_that_ends_during_the_request_changes_nothing(admin, world, monkeypatch):
    """The session is checked again under a lock, in the transaction of the change."""
    from admin import sessions

    real = sessions.lock

    def turned_off_first(session, signed_in):
        run_sql("UPDATE admins SET is_active = FALSE")
        return real(session, signed_in)

    monkeypatch.setattr(sessions, "lock", turned_off_first)
    answer = admin.post("/account/pause", account=world["account"], reason=REASON)
    assert answer.headers["Location"].startswith("/sign-in")
    assert run_sql("SELECT paused_at FROM users") == [{"paused_at": None}]


# --- Fresh codes ---------------------------------------------------------------------------------

NEED_CODE = [endpoint for endpoint, change in CHANGES.items() if change[2]]


@pytest.mark.parametrize("endpoint", NEED_CODE)
@pytest.mark.parametrize("kind", ["wrong", "used", "recovery", "empty"])
def test_changes_need_a_fresh_code(admin, world, endpoint, kind):
    address, fields = request_for(endpoint, admin, world)
    if kind == "used":
        assert admin.other_browser().sign_in(fields["code"]).status_code == 303
    else:
        fields["code"] = {"wrong": admin.wrong_code(), "recovery": admin.recovery_codes[0], "empty": ""}[kind]
    before = {table: rows for table, rows in everything().items() if table in PUBLIC_TABLES}
    log_before = len(entries())
    answer = admin.post(address, **fields)
    assert answer.status_code == 422
    if fields["code"]:
        assert fields["code"] not in answer.text
    assert {table: rows for table, rows in everything().items() if table in PUBLIC_TABLES} == before
    assert [row["action"] for row in entries()[log_before:]] == ([] if kind == "empty" else ["wrong-code"])


def test_a_mistake_elsewhere_does_not_use_up_the_code(admin, world):
    code = admin.code()
    for wrong in ({"reason": "x"}, {"checks_per_minute": "101"}, {"account": "999"}):
        fields = {"account": world["account"], "checks_per_minute": "20", "reason": REASON, "code": code, **wrong}
        assert admin.post("/account/limit", **fields).status_code == 422
    assert admin.post("/account/limit", account=world["account"], checks_per_minute="20", reason=REASON,
                      code=code).status_code == 303


def test_five_wrong_codes_end_the_session(admin, world):
    def attempt(code):
        return admin.post("/account/limit", account=world["account"], checks_per_minute="20", reason=REASON, code=code)

    assert [attempt(admin.wrong_code()).status_code for _ in range(4)] == [422] * 4
    assert attempt(admin.wrong_code()).headers["Location"] == "/sign-in?done=session-ended"
    assert not admin.session_id and len(entries("wrong-code")) == 5
    # A new session does not give more tries
    admin.signed_in().open()
    answer = attempt(admin.code())
    assert answer.status_code == 429 and int(answer.headers["Retry-After"]) > 0
    assert run_sql("SELECT checks_per_minute FROM users") == [{"checks_per_minute": None}]


def test_one_code_for_two_changes_at_once_works_once(admin, world):
    token, code = admin.csrf, admin.code()
    browsers = []
    for _ in range(4):
        browser = admin.other_browser()
        browser.client.set_cookie("tabbas_admin_session", admin.session_id, domain="127.0.0.1")
        browsers.append(browser)

    def send(pair):
        number, browser = pair
        return browser.raw_post("/keys", {"csrf_token": token, "name": f"Org {number}", "reason": REASON,
                                          "code": code}).status_code

    with ThreadPoolExecutor(4) as pool:
        assert sorted(pool.map(send, enumerate(browsers))) == [200, 422, 422, 422]
    assert len(entries("key-create")) == 1
    assert len(run_sql("SELECT 1 FROM api_consumers WHERE org_name LIKE 'Org %'")) == 1


# --- Reasons -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("reason", ["", "    ", "abcd", "x" * 201, "ask ada@example.com", "ada＠example", "see http://x.example",
                                    "see www.x.example", "WWW.x", "ada at example.com is a spammer",
                                    "ben [at] example dot org asked", "See evil.example.com/login?x=1", "from 192.0.2.7",
                                    "key RAym-XMySK6704uRsIjYl7EGC_X3mBlMOE8hAuI1sm4", "code ABCD-2345-EFGH-67AB", "code abcd-2345-efgh-67ab", "code ABCD2345EFGH67AB", "saw shop24.com", "two\nlines", "tab\there", "hidden \u202e text",
                                    "zero\u200bwidth"])
def test_reasons_that_are_refused(admin, world, reason):
    before = everything()
    answer = admin.post("/account/pause", account=world["account"], reason=reason)
    assert answer.status_code == 422 and everything() == before


@pytest.mark.parametrize("reason", ["mary.jones called", "Mary.Jones", "about MARYJONES", "example.org asks",
                                    "wants help mary jones"])
def test_a_reason_must_not_say_who_was_searched_for(admin, reason):
    answer = admin.post("/users", email="mary.jones@example.org", reason=reason)
    assert answer.status_code == 422 and len(entries()) == 1


@pytest.mark.parametrize("path, fields", [("pause", {}), ("sign-out-everywhere", {}), ("limit", {"checks_per_minute": "20"}),
                                          ("delete", {"sure": "yes"})])
def test_a_reason_must_not_say_whose_account_it_is(admin, new_account, path, fields):
    mary = new_account("mary.jones@example.org")
    admin.open("mary.jones@example.org")
    code, before = admin.code(), everything()
    answer = admin.post(f"/account/{path}", account=mary.id, reason="Mary Jones wrote to us", code=code, **fields)
    assert answer.status_code == 422 and "any part of it" in answer.text and everything() == before
    # The code was not used up by the mistake
    assert admin.post(f"/account/{path}", account=mary.id, reason=REASON, code=code, **fields).status_code == 303


CODE = "Zk3vR9_xQ2mLw8TbYc-7NfHs5JdPa1GeUoKi4VrXq6E"


@pytest.mark.parametrize("reason", [
    f"Sent {CODE}", f"Sent {CODE[:22]} {CODE[22:]}", f"Code starts {CODE[:25]}", f"Ends with {CODE[-20:]}",
    "Sent kqZvTmWbXcRnYpLsDhGf", "Sent abcdefghij0123456789"])
def test_a_code_cut_in_two_is_no_reason(app, reason):
    from admin.forms import reason_problem

    assert "Leave out keys, tokens and codes" in reason_problem(reason)


@pytest.mark.parametrize("reason", [
    "Follow-up-with-customer-2026-12", "Internationalisierung der Seite", "Donaudampfschifffahrtsgesellschaft",
    "Ticket_2026_000123_Example-School", "INTERNATIONALISATION", "Order 20261229000123456789", "----------------------",
    "For the second-semester-workshop in Room 5b", "Test group of the class 10b, asked by phone on 28.12.2026",
    "Version 3.1 and rules 1.1 give another result", "Paused: 1500 checks in 20 minutes"])
def test_ordinary_reasons_pass(app, reason):
    from admin.forms import reason_problem

    assert reason_problem(reason) is None


def test_random_codes_are_noticed_also_in_two_pieces(app):
    from admin.forms import reason_problem
    from backend.accounts.keyed import new_secret

    codes = [new_secret() for _ in range(2000)]
    assert all(reason_problem(f"Sent {code[:22]} {code[22:]}") and reason_problem(f"Sent {code[:25]}") for code in codes)


def test_a_reason_may_be_ordinary_text(admin, world):
    for reason in ("Called us.", "Since 28.12.2026, version 3.1", "Donaudampfschifffahrtsgesellschaft wrote", "e.g. too many", "Am 28.Dezember angerufen",
                   "3.Mahnung ohne Antwort", "Kunden-Anfrage-2026-12-28", "Polka dot spam campaign", "x" * 200, "Frau Müller’s request #12, see letter 3/4"):
        assert admin.post("/account/sign-out-everywhere", account=world["account"], reason=reason).status_code == 303


# --- Searching and the open account --------------------------------------------------------------------------

def test_a_search_for_nobody_is_logged_without_the_address(admin):
    answer = admin.post("/users", email="nobody@example.com", reason=REASON)
    assert answer.status_code == 422 and "No account has this address" in answer.text
    [entry] = entries("search-none")
    assert (entry["target_type"], entry["target_id"], entry["detail"]) == (None, None, None)
    assert "nobody" not in str(entries())


@pytest.mark.parametrize("email", ["", "ada", "ada@", "%@example.com", "ada@example.com' OR '1'='1", "a" * 300 + "@example.com"])
def test_only_a_whole_address_is_searched_for(admin, account, email):
    assert admin.post("/users", email=email, reason=REASON).status_code == 422
    assert admin.get("/account").headers["Location"] == "/users"


def test_a_failed_search_closes_the_open_account(admin, world):
    admin.post("/users", email="nobody@example.com", reason=REASON)
    assert admin.get("/account").headers["Location"] == "/users"


def test_an_account_is_open_for_10_minutes(admin, world):
    assert run_sql("SELECT round(extract(epoch FROM open_until - now()) / 60) AS n FROM admin_sessions") == [{"n": 10}]
    assert admin.get("/account").status_code == 200
    run_sql("UPDATE admin_sessions SET open_until = now() - interval '1 second'")
    assert admin.get("/account").headers["Location"] == "/users"
    before = everything()
    admin.post("/account/pause", account=world["account"], reason=REASON)
    assert everything() == before


ACCOUNT_CHANGES = [endpoint for endpoint, change in CHANGES.items() if "account" in change[1]]


@pytest.mark.parametrize("endpoint", ACCOUNT_CHANGES)
def test_the_number_in_the_form_must_be_the_open_account(admin, world, new_account, endpoint):
    ben = new_account("ben@example.com")
    address, fields = request_for(endpoint, admin, world)
    before = everything()
    for sent in (str(ben.id), "", "0", "-1", "x", " 1 1", "9" * 50):
        answer = admin.post(address, **{**fields, "account": sent})
        assert answer.status_code == 422 and "another account" in answer.text, sent
        assert everything() == before


def test_a_second_tab_with_another_account(admin, world, new_account):
    ben = new_account("ben@example.com")
    admin.open("ben@example.com")               # the second tab
    assert admin.post("/account/pause", account=world["account"], reason=REASON).status_code == 422
    assert run_sql("SELECT id FROM users WHERE paused_at IS NOT NULL") == []
    assert admin.post("/account/pause", account=ben.id, reason=REASON).status_code == 303
    assert run_sql("SELECT id FROM users WHERE paused_at IS NOT NULL") == [{"id": ben.id}]


def test_the_account_page_takes_no_number_from_the_address(admin, world, new_account):
    new_account("ben@example.com")
    for query in ("?id=2", "?account=2", "?user_id=2"):
        assert "ben@example.com" not in admin.get(f"/account{query}").text
    assert admin.get(f"/account/{world['account']}").status_code == 404


def test_an_account_that_is_gone(admin, world):
    run_sql("DELETE FROM users")
    assert admin.get("/account").headers["Location"] == "/users"
    answer = admin.post("/account/pause", account=world["account"], reason=REASON)
    assert answer.headers["Location"] == "/users" and entries("pause") == []


# --- Accounts ----------------------------------------------------------------------------------------------

def test_a_token_of_somebody_else_stays_on(admin, world, new_account):
    other = new_account("ben@example.com").new_token().id
    for token in (other, 900, 99999, "x", ""):
        assert admin.post("/account/tokens/turn-off", account=world["account"], token=token, reason=REASON).status_code == 422
    assert run_sql("SELECT count(*) AS n FROM api_consumers WHERE is_active") == [{"n": 3}]
    assert entries("token-off") == []


def test_sign_out_everywhere(admin, world):
    person = world["person"]
    admin.post("/account/sign-out-everywhere", account=world["account"], reason=REASON)
    assert person.history().status_code == 401 and world["raw"].stats().status_code == 200


@pytest.mark.parametrize("limit, works", [("1", True), ("100", True), ("0", False), ("101", False), ("-5", False),
                                          ("1.5", False), ("1e1", False), ("٣", False), ("", False), ("9" * 400, False)])
def test_bounds_of_the_account_limit(admin, world, limit, works):
    answer = admin.post("/account/limit", account=world["account"], checks_per_minute=limit, reason=REASON, code=admin.code())
    assert answer.status_code == (303 if works else 422)         # empty = the standard, which it is already


def test_an_empty_limit_gives_back_the_standard(admin, world):
    run_sql("UPDATE users SET checks_per_minute = 40")
    admin.post("/account/limit", account=world["account"], checks_per_minute="", reason=REASON, code=admin.code())
    assert run_sql("SELECT checks_per_minute FROM users") == [{"checks_per_minute": None}]
    assert entries()[-1]["detail"] == "40 to standard"


def test_deleting_an_account(admin, world):
    answer = admin.post("/account/delete", account=world["account"], reason=REASON, code=admin.code())
    assert answer.status_code == 422 and count_rows("users") == 1               # the box was not ticked
    answer = admin.post("/account/delete", account=world["account"], reason=REASON, code=admin.code(), sure="yes")
    assert answer.headers["Location"] == "/users?done=account-deleted"
    assert count_rows("users") == count_rows("scan_records") == count_rows("user_sessions") == 0
    assert len(run_sql("SELECT id FROM api_consumers")) == 1
    from backend.accounts import background
    background.wait_until_idle()
    assert len(mails_to("ada@example.com")) == 1
    assert admin.get("/account").headers["Location"] == "/users"
    assert world["person"].history().status_code == 401


def test_two_admins_delete_one_account(world, admin, new_admin):
    ben = new_admin("ben").signed_in().open()
    fields = [{"csrf_token": one.csrf, "account": world["account"], "reason": REASON, "code": one.code(), "sure": "yes"}
              for one in (admin, ben)]
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda pair: pair[0].raw_post("/account/delete", pair[1]), zip((admin, ben), fields)))
    assert count_rows("users") == 0 and len(entries("account-delete")) == 1


# --- Keys -------------------------------------------------------------------------------------------------------

def test_a_new_key_works_and_is_shown_once(admin, client):
    answer = admin.post("/keys", name=" Kiwi  Ltd ", contact_note="Room 5", limit="7", reason=REASON, code=admin.code())
    raw = re.search(r'id="new-key-value"[^>]*>([\w-]+)<', answer.text).group(1)
    assert answer.headers["Cache-Control"] == "no-store" and "Location" not in answer.headers
    assert client.get("/api/v1/stats", headers={"Authorization": f"Bearer {raw}"}).status_code == 200
    [row] = run_sql("SELECT * FROM api_consumers")
    assert (row["rate_limit_rpm"], row["contact_note"], row["user_id"]) == (7, "Room 5", None)
    assert raw not in str(row) and raw not in str(entries())
    for path in ("/keys", f"/keys/{row['id']}", "/log"):
        assert raw not in admin.get(path).text
    admin.post(f"/keys/{row['id']}/turn-off", reason=REASON)
    assert client.get("/api/v1/stats", headers={"Authorization": f"Bearer {raw}"}).status_code == 401
    assert admin.post(f"/keys/{row['id']}/turn-off", reason=REASON).status_code == 422
    assert admin.post(f"/keys/{row['id']}/limit", limit="9", reason=REASON, code=admin.code()).status_code == 422


@pytest.mark.parametrize("fields", [{"name": ""}, {"name": "x" * 101}, {"name": "a\u202eb"}, {"contact_note": "x" * 201},
                                    {"contact_note": "a\nb"}, {"limit": "0"}, {"limit": "1001"}, {"limit": "x"}])
def test_mistakes_in_a_new_key(admin, fields):
    answer = admin.post("/keys", **{"name": "Kiwi", "reason": REASON, "code": admin.code(), **fields})
    assert answer.status_code == 422 and count_rows("api_consumers") == 0


def test_the_token_of_an_account_is_not_a_key(admin, world):
    token = world["token"]
    assert admin.get(f"/keys/{token}").status_code == 404
    assert f"/keys/{token}\"" not in admin.get("/keys").text
    before = {table: rows for table, rows in everything().items() if table in PUBLIC_TABLES}
    for path, fields in (("turn-off", {}), ("limit", {"limit": "5", "code": admin.code()})):
        assert admin.post(f"/keys/{token}/{path}", reason=REASON, **fields).status_code in (404, 422)
    assert {table: rows for table, rows in everything().items() if table in PUBLIC_TABLES} == before
    for number in (0, 2 ** 31, 10 ** 30):
        assert admin.get(f"/keys/{number}").status_code == admin.get(f"/reports/{number}").status_code == 404
        assert admin.post(f"/reports/{number}/remove", reason=REASON).status_code in (404, 422)


# --- Reports ------------------------------------------------------------------------------------------------------

def test_removing_a_report_while_it_is_reported_again(admin, new_account):
    """Neither crashes, and what is left is one whole row or none."""
    link = "http://bad.example/login"
    people = [new_account(f"p{n}@example.com") for n in range(4)]
    scans = [person.scan(link).get_json()["scan_id"] for person in people]
    people[0].report(scans[0])
    [row] = run_sql("SELECT id FROM phishing_reports")
    token, results = admin.csrf, []

    def remove():
        results.append(admin.raw_post(f"/reports/{row['id']}/remove", {"csrf_token": token, "reason": REASON}).status_code)

    threads = [threading.Thread(target=remove)] + [
        threading.Thread(target=lambda n=n: results.append(people[n].report(scans[n]).status_code)) for n in (1, 2, 3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [201, 201, 201, 303]
    left = run_sql("SELECT id, report_count FROM phishing_reports")
    assert len(left) <= 1 and row["id"] not in [one["id"] for one in left]
    [entry] = entries("report-remove")
    assert int(re.search(r"phishing: (\d+)", entry["detail"]).group(1)) + sum(one["report_count"] for one in left) == 4
    assert admin.get(f"/reports/{row['id']}").status_code == 404


def test_old_reports_show_no_more_than_new_ones(admin):
    run_sql("INSERT INTO phishing_reports (id, url, message_text, attack_types, confidence, report_count, source) VALUES"
            " (1, 'http://ada:pw@bad.example/a?token=5#x', 'private text', '[]', 0.5, 1, 'seed'),"
            " (2, NULL, 'private text', '[]', 0.5, 1, 'seed')")
    for path in ("/reports", "/reports/1", "/reports/2"):
        page = admin.get(path).text
        assert "token=5" not in page and "ada:pw" not in page and "private text" not in page
    assert "bad.example/a" in admin.get("/reports/1").text


# --- Overview -------------------------------------------------------------------------------------------------------

def test_overview_counts(admin, new_account, monkeypatch):
    from admin import lookups
    from backend.community_db.db_connector import get_db

    new_account("ada@example.com"), new_account("ben@example.com")
    run_sql("UPDATE users SET paused_at = now() WHERE email = 'ben@example.com'")
    for score, days in ((0.1, 0), (0.5, 0), (0.9, 0), (0.9, 6), (0.9, 7), (0.9, 29), (0.9, 30)):
        run_sql("INSERT INTO scan_records (combined_score, verdict, cues_detected, scan_type, scanned_at)"
                " VALUES (:score, 'x', '[]', 'url', now() - make_interval(days => :days))", score=score, days=days)
    run_sql("INSERT INTO limit_hits VALUES ((now() AT TIME ZONE 'UTC')::date, 'checks', 5),"
            " ((now() AT TIME ZONE 'UTC')::date - 10, 'checks', 100)")
    with get_db() as session:
        week, month = lookups.overview(session, 7), lookups.overview(session, 30)
    assert week["accounts"] == {"total": 2, "confirmed": 2, "new": 2, "paused": 1}
    assert len(week["checks"]) == 7 and len(month["checks"]) == 30
    assert week["totals"] == {"total": 4, "low": 1, "medium": 1, "high": 2}
    assert month["totals"]["total"] == 6
    assert {row["kind"]: row["count"] for row in week["limits"]} == {
        "checks": 5, "api": 0, "tokens": 0, "sign-in": 0, "forms": 0, "pages": 0}
    assert {row["kind"]: row["count"] for row in month["limits"]}["checks"] == 105


# --- The log can only grow ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("statement", [
    "UPDATE admin_log SET reason = 'x'", "DELETE FROM admin_log", "TRUNCATE admin_log", "TRUNCATE admin_log CASCADE",
    "INSERT INTO admin_log (id, action) VALUES (1, 'x') ON CONFLICT (id) DO UPDATE SET action = 'x'"])
@pytest.mark.parametrize("role", ["origin", "replica"])
def test_the_log_cannot_be_changed(admin, statement, role):
    from backend.community_db.db_connector import engine

    before = entries()
    with pytest.raises(DBAPIError, match="can only grow"), engine.begin() as connection:
        connection.exec_driver_sql(f"SET LOCAL session_replication_role = {role}")
        connection.exec_driver_sql(statement)
    assert entries() == before


def test_deleting_an_admin_leaves_the_log(admin):
    run_sql("DELETE FROM admins")
    assert len(entries()) == 1


HARM = {
    "off": "ALTER TABLE admin_log DISABLE TRIGGER admin_log_no_change",
    "truncate off": "ALTER TABLE admin_log DISABLE TRIGGER admin_log_no_truncate",
    "all off": "ALTER TABLE admin_log DISABLE TRIGGER ALL",
    "not in a replica": "ALTER TABLE admin_log ENABLE TRIGGER admin_log_no_change",
    "gone": "DROP TRIGGER admin_log_no_change ON admin_log",
    "function": "CREATE OR REPLACE FUNCTION admin_log_only_grows() RETURNS trigger LANGUAGE plpgsql"
                " AS 'BEGIN RETURN NULL; END'",
    "only updates": "CREATE OR REPLACE TRIGGER admin_log_no_change BEFORE UPDATE ON admin_log FOR EACH ROW"
                    " EXECUTE FUNCTION admin_log_only_grows(); ALTER TABLE admin_log ENABLE ALWAYS TRIGGER admin_log_no_change",
    "condition": "CREATE OR REPLACE TRIGGER admin_log_no_change BEFORE UPDATE OR DELETE ON admin_log FOR EACH ROW"
                 " WHEN (false) EXECUTE FUNCTION admin_log_only_grows();"
                 " ALTER TABLE admin_log ENABLE ALWAYS TRIGGER admin_log_no_change",
    "swallowed": "CREATE FUNCTION swallow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END';"
                 " CREATE TRIGGER a_swallow BEFORE INSERT ON admin_log FOR EACH ROW EXECUTE FUNCTION swallow()",
    "rule": "CREATE RULE nothing AS ON INSERT TO admin_log DO INSTEAD NOTHING",
    "table gone": "DROP TABLE admin_log",
}


@pytest.mark.parametrize("harm", HARM.values(), ids=HARM.keys())
def test_without_the_protection_of_the_log_nothing_works(admin, world, harm):
    from scripts import migrate_database

    code, csrf = admin.code(), admin.csrf
    run_sql(harm)
    try:
        for path in ("/", "/users", "/account", "/keys", "/reports", "/log"):
            assert admin.get(path).status_code == 503, path
        before = {table: run_sql(f"SELECT * FROM {table}") for table in PUBLIC_TABLES}
        assert admin.raw_post("/account/pause", {"csrf_token": csrf, "account": world["account"],
                                                 "reason": REASON}).status_code == 503
        assert admin.other_browser().sign_in(code).status_code == 503
        assert {table: run_sql(f"SELECT * FROM {table}") for table in PUBLIC_TABLES} == before
    finally:
        run_sql("DROP TRIGGER IF EXISTS a_swallow ON admin_log" if harm != HARM["table gone"] else "SELECT 1")
        run_sql("DROP FUNCTION IF EXISTS swallow()")
        if harm == HARM["rule"]:
            run_sql("DROP RULE nothing ON admin_log")
    assert migrate_database.main([]) == 0           # puts the triggers back
    assert admin.get("/").status_code == 200


def test_the_public_app_works_without_the_admin_tables(admin, account):
    from admin.models import drop_admin_tables
    from backend.community_db.db_connector import engine

    with engine.begin() as connection:
        drop_admin_tables(connection)
    assert account.scan().status_code == 200 and account.client.get("/account").status_code == 200
    assert admin.get("/").status_code == 503
