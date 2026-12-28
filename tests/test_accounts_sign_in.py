"""Signing in and out, sessions, cookies, CSRF and redirects."""

import re

import pytest

from tests.accounts_help import ADA, BEN, OTHER_PASSWORD, Visitor, last_code, subjects, user_row
from tests.conftest import GOOD_PASSWORD, count_rows, mails_to, run_sql
from tests.test_config import SAFE_PRODUCTION


@pytest.fixture
def ada(app, new_account):
    """Has an account and is signed out."""
    new_account(signed_in=False)
    return Visitor(app)


def session_of(client):
    return client.get_cookie("tabbas_session").value


# --- Sessions -------------------------------------------------------------------

def test_session_id_is_new_and_only_its_hash_is_stored(ada):
    ada.client.set_cookie("tabbas_session", "planted-by-somebody-else")
    assert ada.sign_in().status_code == 302
    first = session_of(ada.client)
    assert first != "planted-by-somebody-else" and len(first) >= 43
    assert first not in str(run_sql("SELECT * FROM user_sessions"))
    ada.client.post("/sign-out", data={"csrf_token": ada.token("/account")})
    ada.sign_in()
    assert session_of(ada.client) != first


@pytest.mark.parametrize("change, works", [
    ("last_used_at = now() - interval '6 days 23 hours'", True),
    ("last_used_at = now() - interval '7 days 1 minute'", False),
    ("expires_at = now() - interval '1 second'", False)])
def test_idle_and_total_expiry(account, change, works):
    run_sql(f"UPDATE user_sessions SET {change}")
    assert account.history().status_code == (200 if works else 401)
    assert account.client.get("/account").status_code == (200 if works else 302)


def test_total_life_is_30_days_and_use_does_not_make_it_longer(account):
    query = "SELECT extract(epoch FROM expires_at - created_at) AS life, last_used_at FROM user_sessions"
    run_sql("UPDATE user_sessions SET last_used_at = now() - interval '1 day'")
    [before] = run_sql(query)
    account.history()
    [after] = run_sql(query)
    assert before["life"] == after["life"] == 30 * 24 * 3600
    assert after["last_used_at"] > before["last_used_at"]


def test_sign_out_ends_the_session_on_the_server(account):
    stolen = session_of(account.client)
    assert account.post("/sign-out").location == "/"
    assert account.client.get_cookie("tabbas_session") is None
    account.client.set_cookie("tabbas_session", stolen)
    assert account.history().status_code == 401


def test_sign_out_everywhere(app, ada):
    other = Visitor(app)
    other.sign_in()
    ada.sign_in()
    assert ada.client.post("/sign-out-everywhere", data={"csrf_token": ada.token("/account")}).status_code == 302
    assert not ada.is_signed_in and not other.is_signed_in


def test_an_unconfirmed_account_has_no_session(account):
    run_sql("UPDATE users SET confirmed_at = NULL")
    assert account.history().status_code == 401


@pytest.mark.parametrize("production", [False, True])
def test_cookies(make_app, monkeypatch, new_account, production):
    from backend.extensions import limiter

    new_account(signed_in=False)
    app = make_app(**{**SAFE_PRODUCTION, "FLASK_ENV": "production" if production else "development"})
    monkeypatch.setattr(limiter, "enabled", False)
    client = app.test_client()
    base = {"base_url": "https://tabbas.example.com" if production else "http://localhost"}
    page = client.get("/sign-in", **base)
    token = re.search(r'name="csrf_token" value="(\w+)"', page.text).group(1)
    answer = client.post("/sign-in", data={"csrf_token": token, "email": ADA, "password": GOOD_PASSWORD}, **base)
    assert answer.status_code == 302
    cookies = page.headers.getlist("Set-Cookie") + answer.headers.getlist("Set-Cookie")
    assert len(cookies) == 3
    for cookie in cookies:
        assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Path=/" in cookie
        assert "Domain" not in cookie
        assert ("Secure" in cookie) is production
        assert cookie.startswith("__Host-tabbas_") is production


def test_pages_without_a_form_set_no_cookie(client):
    for path in ("/", "/privacy"):
        assert "Set-Cookie" not in client.get(path).headers


def test_answers_with_personal_data_are_never_cached(account):
    for path in ("/account", "/check", "/history", "/sign-in", "/api/v1/history", "/account/delete"):
        assert account.client.get(path).headers["Cache-Control"] == "no-store", path


def test_account_pages_have_the_same_strict_headers(client, account):
    plain = client.get("/privacy").headers
    for path in ("/account", "/sign-in", "/reset-password"):
        found = Visitor(account.client.application).get(path).headers if path != "/account" else account.client.get(path).headers
        for name in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"):
            assert found[name] == plain[name]
    assert "unsafe" not in plain["Content-Security-Policy"]


# --- Password changed while somebody signs in ---------------------------------

def test_sign_in_with_the_old_password_loses_against_a_password_change(app, ada, monkeypatch):
    """The password is right when it is checked, and is changed before the session is made."""
    from backend.accounts import passwords
    check = passwords.is_right

    def check_then_change(password, stored):
        result = check(password, stored)
        run_sql("UPDATE users SET password_hash = 'scrypt:32768:8:3$x$00'")
        return result

    token = ada.token("/sign-in")
    monkeypatch.setattr(passwords, "is_right", check_then_change)
    answer = ada.client.post("/sign-in", data={"csrf_token": token, "email": ADA, "password": GOOD_PASSWORD})
    assert answer.status_code == 422
    assert count_rows("user_sessions") == 0


# --- CSRF ------------------------------------------------------------------------

FORMS = ["/sign-up", "/sign-in", "/forgot-password", "/resend-confirmation", "/confirm-email",
         "/reset-password", "/change-email", "/sign-out", "/sign-out-everywhere", "/account/password",
         "/account/email", "/account/tokens",
         "/account/tokens/1/turn-off", "/account/delete-scans", "/account/delete"]


def test_the_list_of_forms_is_complete(app):
    rules = {rule.rule.replace("<int:token_id>", "1") for rule in app.url_map.iter_rules()
             if "POST" in rule.methods and not rule.rule.startswith("/api/")}
    assert rules == set(FORMS)


@pytest.mark.parametrize("path", FORMS)
@pytest.mark.parametrize("attack", ["none", "wrong", "of another session", "of a visitor"])
def test_a_form_without_the_right_token_does_nothing(app, account, new_account, path, attack):
    ben = new_account(BEN)
    account.scan()
    api = account.new_token()
    path = path.replace("/1/", f"/{api.id}/")
    token = {"none": None, "wrong": "0" * 64, "of another session": ben.csrf,
             "of a visitor": Visitor(app).token("/sign-in")}[attack]
    tables = ("users", "user_sessions", "email_links", "scan_records", "api_consumers")
    before = [run_sql(f"SELECT * FROM {table} ORDER BY id") for table in tables]
    # Both as a signed-in and as a signed-out person
    for client in (account.client, app.test_client()):
        fields = {"email": ADA, "password": GOOD_PASSWORD, "current_password": GOOD_PASSWORD,
                  "new_password": OTHER_PASSWORD, "name": "x", "code": "x",
                  "new_email": "new@example.com", "email_password": GOOD_PASSWORD}
        if token:
            fields["csrf_token"] = token
        answer = client.post(path, data=fields)
        assert answer.status_code in (302, 400)
        assert "Set-Cookie" not in answer.headers or "tabbas_session" not in answer.headers["Set-Cookie"]
    assert mails_to(ADA) == []
    after = [run_sql(f"SELECT * FROM {table} ORDER BY id") for table in tables]
    assert after == before


@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "http://localhost:81"},
    {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}])
def test_other_websites_are_refused_even_with_the_token(account, headers):
    answer = account.client.post("/account/delete", headers=headers,
                                 data={"csrf_token": account.csrf, "password": GOOD_PASSWORD})
    assert answer.status_code == 400 and user_row()
    api = account.client.post("/api/v1/scan", json={"url": "http://example.com/"},
                              headers={"X-CSRF-Token": account.csrf, **headers})
    assert api.status_code == 403 and count_rows("scan_records") == 0


def test_an_old_form_can_be_sent_again(app, ada):
    answer = ada.client.post("/sign-in", data={"csrf_token": "old", "email": ADA, "password": GOOD_PASSWORD})
    assert answer.status_code == 400
    assert ADA in answer.text and GOOD_PASSWORD not in answer.text
    from tests.conftest import csrf_of
    again = ada.client.post("/sign-in", data={
        "csrf_token": csrf_of(answer.text), "email": ADA, "password": GOOD_PASSWORD})
    assert again.status_code == 302


# --- API with a session ---------------------------------------------------------

def test_api_with_a_session(account):
    scan = account.scan()
    assert scan.status_code == 200
    assert account.report(scan.get_json()["scan_id"]).status_code == 201
    assert account.history().get_json()["count"] == 1
    assert account.client.get("/api/v1/stats").status_code == 200


@pytest.mark.parametrize("token", [None, "wrong"])
def test_api_changes_need_the_csrf_token(account, token):
    headers = {"X-CSRF-Token": token} if token else {}
    for path, body in (("scan", {"url": "http://example.com/"}), ("report", {"scan_id": 1, "confirmed": True})):
        assert account.client.post(f"/api/v1/{path}", json=body, headers=headers).status_code == 403
        # Not from the body either, which a form on another website could send
        assert account.client.post(f"/api/v1/{path}", data={"csrf_token": account.csrf}).status_code == 403
    assert count_rows("scan_records") == 0


@pytest.mark.parametrize("header", ["Bearer wrong", "Bearer", "", "Basic abc"])
def test_a_bearer_header_never_falls_back_to_the_cookie(account, header):
    answer = account.client.get("/api/v1/history", headers={"Authorization": header})
    assert answer.status_code == 401


def test_bearer_requests_do_not_look_at_cookies(app, user, account):
    account.scan(url="http://ada.example/")
    user.scan(url="http://script.example/")
    [scan] = user.with_client(account.client).history().get_json()["scans"]
    assert scan["url_scanned"] == "http://script.example/"
    assert user.with_client(account.client).scan(url="http://x.example/").status_code == 200   # no CSRF


# --- Redirects --------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/check", "/history", "/result", "/account"])
def test_sign_in_leads_back_to_the_page(ada, path):
    answer = ada.get(path)
    assert answer.status_code == 302
    assert answer.location == f"/sign-in?next=%2F{path[1:]}" or answer.location == f"/sign-in?next={path}"
    assert f'name="next" value="{path}"' in ada.get(answer.location).text
    assert ada.sign_in(next=path).location == path


@pytest.mark.parametrize("target", [
    "https://evil.example/", "//evil.example", "/\\evil.example", "/check/../..//evil.example", "javascript:alert(1)",
    "/check?x=//evil.example", "/api/v1/history", "/sign-out", "check", "/check\n", " /check"])
def test_sign_in_never_leads_anywhere_else(ada, target):
    page = ada.client.get("/sign-in", query_string={"next": target})
    assert "evil" not in page.text and page.status_code == 200
    assert ada.sign_in(next=target).location == "/check"


def test_signed_in_people_do_not_see_the_sign_in_page(account):
    for path in ("/sign-in", "/sign-up", "/sign-in?next=https://evil.example"):
        assert account.client.get(path).location == "/check"


# --- Forgotten password -------------------------------------------------------------

def test_reset(app, new_account):
    ada = new_account()
    token = ada.new_token()
    assert token.stats().status_code == 200
    visitor = Visitor(app)
    visitor.forgot()
    code = last_code(subject="new")
    assert visitor.reset(code, "short").status_code == 422              # does not use the link
    answer = visitor.reset(code)
    assert answer.location == "/sign-in?done=password-reset"
    assert not visitor.is_signed_in
    # Every session has ended and every token is off, and the owner is told both
    assert ada.history().status_code == 401
    assert token.stats().status_code == 401
    assert run_sql("SELECT is_active FROM api_consumers") == [{"is_active": False}]
    notice = mails_to(ADA)[-1]
    assert "was reset" in notice["Subject"] and "API tokens were turned off" in notice.get_content()
    assert "turns off all your API tokens" in mails_to(ADA)[0].get_content()
    assert visitor.reset(code).status_code == 422
    assert visitor.sign_in().status_code == 422
    assert visitor.sign_in(password=OTHER_PASSWORD).status_code == 302


def test_reset_leaves_tokens_of_others_alone(app, new_account, user):
    new_account()
    bens = new_account(BEN).new_token()
    visitor = Visitor(app)
    visitor.forgot()
    visitor.reset(last_code(subject="new"))
    assert bens.stats().status_code == user.stats().status_code == 200


def test_no_email_for_an_unknown_address(app):
    Visitor(app).forgot("nobody@example.com")
    Visitor(app).send("/resend-confirmation", email="nobody@example.com")
    assert subjects("nobody@example.com") == [] and count_rows("users") == 0


def test_old_reset_link_stops_after_a_new_one_and_after_a_reset(app, account):
    """A password change on the account page leaves the newest one alone, see store.set_password()."""
    visitor = Visitor(app)
    visitor.forgot()
    old = last_code(subject="new")
    visitor.forgot()
    new = last_code(subject="new")
    assert visitor.reset(old).status_code == 422
    account.post("/account/password", current_password=GOOD_PASSWORD, new_password=OTHER_PASSWORD)
    assert visitor.reset(new, "a third long password").status_code == 302
    assert visitor.reset(new, "a fourth long password").status_code == 422
