"""Signing in to the admin site: codes, limits, sessions and forms."""

import re
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.admin_help import ADMIN_PASSWORD, csrf_in, entries
from tests.conftest import count_rows, run_sql


# --- Codes -----------------------------------------------------------------------------------

@pytest.mark.parametrize("moment, code", [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
                                          (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130")])
def test_codes_are_those_of_the_standard(moment, code):
    """Appendix B of RFC 6238, the last 6 digits."""
    from admin import codes

    assert codes.code_at(b"12345678901234567890", moment // 30) == code


def test_a_code_works_one_step_either_way(monkeypatch):
    from admin import codes

    secret, now = codes.new_secret(), codes.step_now()
    monkeypatch.setattr(codes, "step_now", lambda: now)
    found = [codes.matching_step(secret, codes.code_at(secret, now + shift)) for shift in range(-3, 4)]
    assert found[2:5] == [now - 1, now, now + 1]
    assert codes.matching_step(secret, "") is None


def test_a_secret_is_bound_to_its_admin_and_the_key(new_admin, monkeypatch):
    from admin import codes
    from admin.settings import admin_settings
    from backend.accounts.errors import Unavailable

    ada, ben = new_admin(), new_admin("ben")
    stored = {row["admin_id"]: row["secret_encrypted"] for row in run_sql("SELECT * FROM admin_authenticators")}
    assert codes.decrypt(stored[ada.id], ada.id) == ada.secret
    assert codes.encrypt(ada.secret, ada.id) != codes.encrypt(ada.secret, ada.id)
    for wrong in ((stored[ada.id], ben.id, "totp"), (stored[ada.id], ada.id, "other"),
                  (stored[ada.id][:-8] + "AAAAAAA=", ada.id, "totp"), ("", ada.id, "totp"), ("%", ada.id, "totp")):
        with pytest.raises(Unavailable):
            codes.decrypt(*wrong)
    monkeypatch.setattr(admin_settings, "ADMIN_CODE_KEY", "another key")
    assert ada.sign_in().status_code == 503
    assert not ada.session_id


def test_codes_may_have_spaces(new_admin):
    admin = new_admin()
    code = admin.code()
    assert admin.sign_in(f" {code[:3]} {code[3:]} ").status_code == 303


def test_a_code_works_once(new_admin):
    admin = new_admin()
    code = admin.code()
    assert admin.sign_in(code).status_code == 303
    assert admin.other_browser().sign_in(code).status_code == 401


def test_an_older_code_does_not_work_after_a_newer_one(new_admin):
    from admin import codes

    admin = new_admin()
    run_sql("UPDATE admin_authenticators SET last_step = 0")
    now = codes.step_now()
    assert admin.sign_in(codes.code_at(admin.secret, now + 1)).status_code == 303
    assert admin.other_browser().sign_in(codes.code_at(admin.secret, now)).status_code == 401


@pytest.mark.parametrize("kind", ["app", "recovery"])
def test_one_code_from_two_browsers_at_once_signs_in_one(new_admin, kind):
    admin = new_admin()
    browsers = [admin.other_browser(f"198.51.100.{n}") for n in range(6)]
    tokens = [csrf_in(browser.get("/sign-in").text) for browser in browsers]
    code = admin.code() if kind == "app" else admin.recovery_codes[0]

    def send(pair):
        browser, token = pair
        return browser.raw_post("/sign-in", {"csrf_token": token, "name": "ada", "password": ADMIN_PASSWORD,
                                             "code": code}).status_code

    with ThreadPoolExecutor(6) as pool:
        assert sorted(pool.map(send, zip(browsers, tokens))) == [303] + [401] * 5
    assert count_rows("admin_sessions") == 1


def test_a_recovery_code_works_once_and_only_to_sign_in(new_admin, new_account):
    admin = new_admin()
    code, other = admin.recovery_codes[:2]
    assert re.fullmatch(r"([A-Z2-7]{4}-){3}[A-Z2-7]{4}", code) and len(set(admin.recovery_codes)) == 10
    assert admin.sign_in(code.lower().replace("-", " ")).status_code == 303
    assert entries()[-1]["action"] == "sign-in-recovery" and entries()[-1]["detail"].endswith(" 9")
    assert admin.other_browser().sign_in(code).status_code == 401
    account = new_account()
    admin.open()
    answer = admin.post("/account/delete", account=account.id, reason="Asked for it", sure="yes", code=other)
    assert answer.status_code == 422 and count_rows("users") == 1
    assert admin.other_browser().sign_in(other).status_code == 303           # it was not used up
    assert code not in str(run_sql("SELECT * FROM admin_recovery_codes"))


def test_a_recovery_code_of_another_admin_does_not_work(new_admin):
    ada, ben = new_admin(), new_admin("ben")
    assert ada.sign_in(ben.recovery_codes[0]).status_code == 401


# --- One answer for every failure -----------------------------------------------------------------

def failures(admin, ben):
    """What can go wrong -> the fields of the form."""
    used = admin.code()
    admin.sign_in(used)
    return {
        "unknown name": {"name": "nobody", "code": "123456"},
        "impossible name": {"name": "a@b.example\x00", "code": "123456"},
        "no name": {"name": "", "code": "123456"},
        "wrong password": {"password": "wrong", "code": "keep"},
        "long password": {"password": ADMIN_PASSWORD + "x" * 2000, "code": "keep"},
        "wrong code": {"code": admin.wrong_code()},
        "no code": {"code": ""},
        "strange code": {"code": "１２３４５６"},
        "used code": {"code": used},
        "turned off": {"name": ben.name, "password": ben.password, "code": ben.code()},
    }


def test_every_failure_looks_the_same(new_admin, monkeypatch):
    """Text, status, headers, the statements and the number of password checks."""
    from sqlalchemy import event
    from backend.community_db.db_connector import engine
    from werkzeug import security
    from backend.accounts import passwords
    from admin import tries
    from limits import parse

    monkeypatch.setattr(tries, "SIGN_IN_NAME", parse("1000 per minute"))
    admin, ben = new_admin(), new_admin("ben", is_active=False)
    cases, seen, statements, checks = failures(admin, ben), {}, [], []
    real = security.check_password_hash
    monkeypatch.setattr(passwords, "check_password_hash", lambda *values: checks.append(1) or real(*values))
    event.listen(engine, "before_cursor_execute", note := lambda c, cursor, text, *_: statements.append(text))
    try:
        for number, (name, fields) in enumerate(cases.items()):
            browser = admin.other_browser(f"203.0.113.{number}")
            token = csrf_in(browser.get("/sign-in").text)
            form = {"csrf_token": token, "name": "ada", "password": ADMIN_PASSWORD, **fields}
            run_sql("SELECT 1")
            statements.clear(), checks.clear()
            answer = browser.raw_post("/sign-in", form)
            text = answer.text.replace(token, "TOKEN")
            text = re.sub(r'(id="name"[^>]*?) value="[^"]*"', r"\1", text)
            headers = {key: value for key, value in answer.headers if key != "Content-Length"}
            seen[name] = answer.status_code, text, headers, tuple(statements), len(checks)
    finally:
        event.remove(engine, "before_cursor_execute", note)
    expected = seen["unknown name"]
    assert expected[0] == 401 and expected[4] == 1 and len(expected[3]) > 5
    for name, found in seen.items():
        assert found == expected, name
    assert count_rows("admin_sessions") == 1


def test_failures_are_in_the_log_without_what_was_typed(new_admin):
    admin = new_admin()
    admin.sign_in(name="mallory", password="typed by mistake")
    admin.sign_in(password="wrong")
    admin.sign_in(admin.wrong_code())
    found = entries("sign-in-failed")
    assert [row["admin_id"] for row in found] == [None, admin.id, admin.id]
    assert [row["detail"] for row in found] == [None, None, "right password, wrong code"]
    assert "mallory" not in str(found) and "typed" not in str(found)


def test_a_right_code_is_not_used_up_by_a_wrong_password(new_admin):
    admin = new_admin()
    code = admin.code()
    assert admin.sign_in(code, password="wrong").status_code == 401
    assert admin.sign_in(code).status_code == 303


def test_unknown_names_cannot_fill_the_log(new_admin, monkeypatch):
    from admin import changes

    monkeypatch.setattr(changes, "UNKNOWN_NAMES_PER_DAY", 2)
    admin = new_admin()
    for number in range(4):
        assert admin.other_browser(f"203.0.113.{number}").sign_in(name=f"n{number}", code="1").status_code == 401
    admin.sign_in(password="wrong")
    assert [row["admin_id"] for row in entries("sign-in-failed")] == [None, None, admin.id]


def test_names_do_not_care_about_capital_letters(new_admin):
    assert new_admin().sign_in(name=" ADA ").status_code == 303


# --- Limits ------------------------------------------------------------------------------------------

def test_one_network_gets_10_tries(new_admin):
    admin = new_admin()
    answers = [admin.sign_in(name=f"n{n}", code="1") for n in range(12)]
    assert [answer.status_code for answer in answers] == [401] * 10 + [429] * 2
    assert 0 < int(answers[-1].headers["Retry-After"]) <= 900
    assert admin.sign_in().status_code == 429                   # also with everything right
    assert admin.other_browser().sign_in().status_code == 303


def test_one_name_gets_10_tries_from_everywhere(new_admin, monkeypatch):
    admin = new_admin()
    seen = [admin.other_browser(f"203.0.113.{n}").sign_in(name=name, password="x").status_code
            for n, name in enumerate(["ada", "ADA", " Ada"] * 4)]
    assert seen == [401] * 10 + [429] * 2
    assert not re.search(r"\bada\b", str(admin.app.extensions["admin_tries"].storage.storage))
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 901)
    assert admin.sign_in().status_code == 303


def test_refused_tries_cost_no_password_check_and_no_entry(new_admin, monkeypatch):
    from backend.accounts import passwords

    admin = new_admin()
    for _ in range(10):
        admin.sign_in(name="x1", code="1")
    before = count_rows("admin_log")
    monkeypatch.setattr(passwords, "is_right", lambda *_: 1 / 0)
    assert admin.sign_in().status_code == 429
    assert count_rows("admin_log") == before


@pytest.fixture
def store_down(admin_app, monkeypatch):
    from limits.storage import storage_from_string
    from limits.strategies import FixedWindowRateLimiter
    from backend.extensions import storage_options

    uri = "redis://127.0.0.1:1/0"
    return lambda: monkeypatch.setitem(admin_app.extensions, "admin_tries",
                                       FixedWindowRateLimiter(storage_from_string(uri, **storage_options(uri))))


def test_without_the_store_nobody_signs_in_and_no_code_is_used(new_admin, store_down, new_account):
    admin, account = new_admin().signed_in(), new_account()
    admin.open()
    before = count_rows("admin_log")
    store_down()
    code = admin.code()
    assert admin.other_browser().sign_in(code).status_code == 503
    assert admin.post("/account/delete", account=account.id, reason="Asked for it", sure="yes", code=code).status_code == 503
    assert count_rows("users") == 1 and count_rows("admin_log") == before
    assert run_sql("SELECT last_step FROM admin_authenticators") == [{"last_step": 0}]


def test_without_the_database_nobody_signs_in(new_admin, broken_database):
    admin = new_admin()
    token, code = csrf_in(admin.get("/sign-in").text), admin.code()
    broken_database()
    answer = admin.raw_post("/sign-in", {"csrf_token": token, "name": "ada", "password": ADMIN_PASSWORD, "code": code})
    assert answer.status_code == 503 and not admin.session_id


# --- Sessions ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("change, works", [
    ("last_used_at = now() - interval '29 minutes'", True),
    ("last_used_at = now() - interval '30 minutes 1 second'", False),
    ("expires_at = now() - interval '1 second'", False)])
def test_idle_and_total_end(admin, change, works):
    run_sql(f"UPDATE admin_sessions SET {change}")
    answer = admin.get("/")
    assert answer.status_code == (200 if works else 303)
    if not works:
        assert answer.headers["Location"] == "/sign-in?done=session-ended" and not admin.session_id


def test_use_moves_the_idle_end_but_not_the_total_one(admin):
    query = "SELECT extract(epoch FROM expires_at - created_at) AS life, last_used_at FROM admin_sessions"
    run_sql("UPDATE admin_sessions SET last_used_at = now() - interval '20 minutes'")
    [before] = run_sql(query)
    admin.get("/")
    [after] = run_sql(query)
    assert before["life"] == after["life"] == 8 * 3600 and after["last_used_at"] > before["last_used_at"]


def test_sign_in_gives_a_new_session_and_ends_the_old_one(admin):
    first = admin.session_id
    assert first not in str(run_sql("SELECT * FROM admin_sessions")) and len(first) >= 43
    admin.client.set_cookie("tabbas_admin_session", "planted", domain="127.0.0.1")
    admin.signed_in()
    second = admin.session_id
    assert second not in ("planted", first)
    # The form of another window, sent while this session is still open
    window = admin.other_browser()
    token = csrf_in(window.get("/sign-in").text)
    window.client.set_cookie("tabbas_admin_session", second, domain="127.0.0.1")
    answer = window.raw_post("/sign-in", {"csrf_token": token, "name": "ada", "password": ADMIN_PASSWORD,
                                          "code": admin.code()})
    assert answer.status_code == 303 and window.session_id not in (first, second)
    assert count_rows("admin_sessions") == 2
    thief = admin.other_browser()
    thief.client.set_cookie("tabbas_admin_session", second, domain="127.0.0.1")
    assert not thief.is_signed_in


def test_cookies(new_admin):
    admin = new_admin()
    page, answer = admin.get("/sign-in"), admin.sign_in()
    for cookie in (page.headers["Set-Cookie"], answer.headers.getlist("Set-Cookie")[0]):
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/" in cookie
        assert "Max-Age" not in cookie and "Expires" not in cookie and "Domain" not in cookie


def test_sign_out_ends_the_session_on_the_server(admin):
    stolen = admin.session_id
    answer = admin.post("/sign-out")
    assert answer.headers["Location"] == "/sign-in?done=signed-out" and not admin.session_id
    admin.client.set_cookie("tabbas_admin_session", stolen, domain="127.0.0.1")
    assert not admin.is_signed_in
    assert [row["action"] for row in entries()] == ["sign-in", "sign-out"]


def test_a_turned_off_admin_is_out_at_once(admin):
    run_sql("UPDATE admins SET is_active = FALSE")
    assert not admin.is_signed_in


def test_somebody_signed_in_does_not_see_the_sign_in_page(admin):
    assert admin.get("/sign-in").headers["Location"] == "/"


def test_only_known_words_become_a_message(new_admin):
    admin = new_admin()
    plain = csrf_free(admin.get("/sign-in").text)
    assert csrf_free(admin.get("/sign-in?done=evil").text) == plain
    assert csrf_free(admin.get("/sign-in?done=signed-out").text) != plain


def csrf_free(html):
    return re.sub(r'name="csrf_token" value="[^"]*"', "", html)


# --- Forms from elsewhere -------------------------------------------------------------------------------

def test_sign_in_needs_the_token_of_this_browser(new_admin):
    admin = new_admin()
    other = csrf_in(admin.other_browser().get("/sign-in").text)
    admin.get("/sign-in")
    for token in ("", "x", other):
        answer = admin.raw_post("/sign-in", {"csrf_token": token, "name": "ada", "password": ADMIN_PASSWORD,
                                             "code": admin.code()})
        assert answer.status_code == 400 and not admin.session_id
        assert "ada" in answer.text and ADMIN_PASSWORD not in answer.text
    assert entries() == []


@pytest.mark.parametrize("headers, works", [
    ({}, True), ({"Origin": "http://127.0.0.1:5002"}, True),
    ({"Origin": "http://127.0.0.1:5002", "Sec-Fetch-Site": "same-origin"}, True),
    ({"Sec-Fetch-Site": "none"}, True), ({"Origin": "null"}, False), ({"Origin": ""}, False),
    ({"Origin": "http://127.0.0.1:5000"}, False), ({"Origin": "http://localhost:5002"}, False),
    ({"Origin": "https://127.0.0.1:5002"}, False), ({"Origin": "http://evil.example"}, False),
    ({"Origin": "http://127.0.0.1:5002.evil.example"}, False),
    ({"Sec-Fetch-Site": "cross-site"}, False), ({"Sec-Fetch-Site": "same-site"}, False),
    ({"Origin": "http://127.0.0.1:5002", "Sec-Fetch-Site": "cross-site"}, False)])
def test_forms_must_come_from_this_site(new_admin, headers, works):
    admin = new_admin()
    token = csrf_in(admin.get("/sign-in").text)
    answer = admin.raw_post("/sign-in", {"csrf_token": token, "name": "ada", "password": ADMIN_PASSWORD,
                                         "code": admin.code()}, headers=headers)
    assert answer.status_code == (303 if works else 403)
    assert bool(admin.session_id) is works
