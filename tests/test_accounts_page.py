"""The account page, API tokens of accounts, deleting, and that people never reach each other's data."""

import re
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.accounts_help import ADA, BEN, OTHER_PASSWORD, Visitor, subjects, user_row
from tests.conftest import GOOD_PASSWORD, count_rows, mails_to, run_sql


# --- Changing the password --------------------------------------------------------

def test_change_password(app, account):
    other = Visitor(app)
    other.sign_in()
    token = account.new_token()
    before = account.session_id
    answer = account.post("/account/password", current_password=GOOD_PASSWORD, new_password=OTHER_PASSWORD)
    assert answer.location == "/account?done=password-changed"
    assert account.session_id != before and account.history().status_code == 200
    assert not other.is_signed_in
    assert token.stats().status_code == 200                     # tokens stay on
    assert subjects() == ["Your Tabbas password was changed"]
    account.client.set_cookie("tabbas_session", before)
    assert account.history().status_code == 401                 # the old id is worth nothing
    assert Visitor(app).sign_in().status_code == 422


@pytest.mark.parametrize("current, new", [("wrong password here", OTHER_PASSWORD), ("", OTHER_PASSWORD),
                                          (GOOD_PASSWORD, "short"), (GOOD_PASSWORD, "tabbas tabbas 1")])
def test_change_password_refused(account, current, new):
    before = user_row()
    answer = account.post("/account/password", current_password=current, new_password=new)
    assert answer.status_code == 422
    assert user_row() == before and mails_to(ADA) == []


# --- API tokens ---------------------------------------------------------------------

def make_token(account, name="My script", password=GOOD_PASSWORD):
    return account.post("/account/tokens", name=name, password=password)


def shown_token(answer):
    return re.search(r'id="new-token-value"[^>]*value="([\w-]{43})"', answer.text).group(1)


def test_token_is_shown_once_and_works(app, account):
    raw = shown_token(make_token(account))
    page = account.client.get("/account").text
    assert "My script" in page and raw not in page
    assert raw not in str(run_sql("SELECT * FROM api_consumers"))
    headers = {"Authorization": f"Bearer {raw}"}
    assert app.test_client().get("/api/v1/history", headers=headers).status_code == 200


def test_token_and_website_scans_are_one_history(account):
    script = account.new_token()
    account.scan("http://website.example/")
    script.scan(url="http://script.example/")
    found = {scan["url_scanned"] for scan in account.history().get_json()["scans"]}
    assert found == {"http://website.example/", "http://script.example/"}
    assert script.history().get_json()["count"] == 2
    for row in run_sql("SELECT user_id, consumer_id FROM scan_records"):
        assert row == {"user_id": account.id, "consumer_id": None}
    # Turning the token off does not take its scans away
    run_sql("UPDATE api_consumers SET is_active = FALSE")
    assert account.history().get_json()["count"] == 2


def test_turn_off(account):
    token = account.new_token()
    answer = account.post(f"/account/tokens/{token.id}/turn-off")
    assert answer.location == "/account?done=token-off"
    assert token.stats().status_code == 401
    assert "My script" not in account.client.get("/account").text
    assert account.post(f"/account/tokens/{token.id}/turn-off").status_code == 404
    assert account.post("/account/tokens/99999999999999/turn-off").status_code == 404


@pytest.mark.parametrize("name, password", [("", GOOD_PASSWORD), ("x" * 101, GOOD_PASSWORD),
                                            ("a\nb", GOOD_PASSWORD), ("Good", "wrong password")])
def test_token_refused(account, name, password):
    assert make_token(account, name, password).status_code == 422
    assert count_rows("api_consumers") == 0


def test_token_name_is_shown_as_text(account):
    make_token(account, "<script>alert(1)</script>")
    assert "<script>alert" not in account.client.get("/account").text


def test_no_more_than_ten_tokens_also_when_asked_at_once(account):
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    for _ in range(8):
        account.new_token()

    def add(_):
        with get_db() as session:
            store.lock_signed_in(session, account.session_id, account.id, store.password_hash_of(session, account.id))
            return store.add_token(session, account.id, "x") is not None

    with ThreadPoolExecutor(6) as pool:
        assert sum(pool.map(add, range(6))) == 2
    assert make_token(account).status_code == 422
    assert count_rows("api_consumers") == 10


# --- Deleting -------------------------------------------------------------------------

def test_delete_all_scans(account, user):
    script = account.new_token()
    account.scan()
    script.scan(url="http://example.com/")
    user.scan(url="http://example.com/")
    assert account.post("/account/delete-scans", password="wrong password").status_code == 422
    assert account.history().get_json()["count"] == 2
    answer = account.post("/account/delete-scans", password=GOOD_PASSWORD)
    assert answer.location == "/account?done=scans-deleted"
    assert account.history().get_json()["count"] == 0
    assert user.history().get_json()["count"] == 1 and script.stats().status_code == 200


def test_delete_account_removes_everything(app, account, new_account):
    ben = new_account(BEN)
    ben.scan()
    token = account.new_token("Adas own script")
    account.report(account.scan("http://bad.example/").get_json()["scan_id"])
    account.answer(account.scan("http://good.example/").get_json()["scan_id"], "genuine")
    Visitor(app).forgot()
    mails_to(ADA)
    assert account.post("/account/delete", password="wrong password").status_code == 422
    answer = account.post("/account/delete", password=GOOD_PASSWORD)
    assert answer.location == "/sign-in?done=account-deleted"
    assert account.cookies.keys() <= {"tabbas_form"}
    assert token.stats().status_code == 401
    everything = ""
    for table in ("users", "user_sessions", "email_links", "known_browsers", "api_consumers", "scan_records"):
        rows = run_sql(f"SELECT * FROM {table}")
        everything += str(rows)
        for row in rows:
            assert row.get("user_id", ben.id) == ben.id
    assert ADA not in everything and "Adas own script" not in everything
    assert count_rows("phishing_reports") == count_rows("genuine_reports") == 0      # nobody else said so
    assert subjects()[-1] == "Your Tabbas account was deleted"
    assert ben.history().get_json()["count"] == 1
    assert Visitor(app).sign_in().status_code == 422


def test_scan_that_ends_after_the_account_is_gone_is_not_saved(app, account, monkeypatch):
    import backend.api.routes as routes
    save = routes.save_scan_record

    def delete_first(session, **values):
        run_sql("DELETE FROM users")
        return save(session, **values)

    monkeypatch.setattr(routes, "save_scan_record", delete_first)
    assert account.scan().status_code == 503
    assert count_rows("scan_records") == 0


@pytest.mark.parametrize("path, fields", [
    ("/account/delete", {}), ("/account/delete-scans", {}), ("/account/tokens", {"name": "x"}),
    ("/account/password", {"current_password": GOOD_PASSWORD, "new_password": OTHER_PASSWORD})])
@pytest.mark.parametrize("meanwhile", ["UPDATE users SET password_hash = 'scrypt:32768:8:3$x$00'",
                                       "DELETE FROM user_sessions"], ids=["new password", "signed out"])
def test_nothing_happens_if_the_password_or_session_ends_during_the_check(
        account, monkeypatch, path, fields, meanwhile):
    from backend.accounts import passwords
    check = passwords.is_right

    def check_then_change(password, stored):
        result = check(password, stored)
        run_sql(meanwhile)
        return result

    account.scan()
    monkeypatch.setattr(passwords, "is_right", check_then_change)
    assert account.post(path, **{"password": GOOD_PASSWORD, **fields}).location.startswith("/sign-in")
    assert user_row() and count_rows("scan_records") == 1 and count_rows("api_consumers") == 0
    assert mails_to(ADA) == []


# --- Other people's data ----------------------------------------------------------------

@pytest.fixture
def two(new_account):
    return new_account(ADA), new_account(BEN)


def test_nobody_reads_or_reports_the_scans_of_another(two, user):
    ada, ben = two
    owners = {"ada": ada, "ben": ben, "script": user}
    ids = {"ada": ada.scan("http://ada.example/").get_json()["scan_id"],
           "ben": ben.scan("http://ben.example/").get_json()["scan_id"],
           "script": user.scan(url="http://script.example/").get_json()["scan_id"]}
    for name, owner in owners.items():
        assert [scan["id"] for scan in owner.history("?limit=100").get_json()["scans"]] == [ids[name]]
        for other, scan_id in ids.items():
            if other != name:
                assert owner.report(scan_id).status_code == 404
    assert run_sql("SELECT count(*) AS n FROM scan_records WHERE reported_at IS NOT NULL") == [{"n": 0}]


def test_same_number_for_an_account_and_a_token_is_not_the_same_owner(app, account, user):
    """users.id and api_consumers.id are counted apart, so they can be equal."""
    run_sql("UPDATE api_consumers SET id = :id", id=account.id)
    user.id = account.id
    user.scan(url="http://script.example/")
    account.scan("http://ada.example/")
    assert [s["url_scanned"] for s in account.history().get_json()["scans"]] == ["http://ada.example/"]
    assert [s["url_scanned"] for s in user.history().get_json()["scans"]] == ["http://script.example/"]


def test_nobody_turns_off_the_token_of_another(two, user):
    ada, ben = two
    token = ben.new_token("Bens script")
    for token_id in (token.id, user.id):
        assert ada.post(f"/account/tokens/{token_id}/turn-off").status_code == 404
    assert token.stats().status_code == user.stats().status_code == 200
    assert "Bens script" not in ada.client.get("/account").text


def test_deleting_and_changing_touch_only_the_own_account(two):
    ada, ben = two
    token = ben.new_token()
    ben.scan()
    ada.scan()
    ada.post("/account/delete-scans", password=GOOD_PASSWORD)
    ada.post("/account/password", current_password=GOOD_PASSWORD, new_password=OTHER_PASSWORD)
    ada.post("/sign-out-everywhere")
    assert ben.history().get_json()["count"] == 1 and token.stats().status_code == 200
    # An id in the form changes nothing
    ben.post("/account/delete", password=GOOD_PASSWORD, user_id=ada.id, email=ADA)
    assert user_row(ADA) and not user_row(BEN)


def test_an_account_counts_once_for_a_reported_link(account):
    script = account.new_token()
    for scan in (account.scan("http://bad.example/"), script.scan(url="http://bad.example/")):
        assert account.report(scan.get_json()["scan_id"]).status_code == 201
    assert run_sql("SELECT report_count FROM phishing_reports") == [{"report_count": 1}]


def test_queries_without_an_owner_find_nothing(app):
    from backend.community_db.db_connector import get_db
    from backend.community_db.queries import get_owned_scan, get_recent_scans, save_scan_record
    from tests.conftest import insert_ownerless_scan

    scan_id = insert_ownerless_scan()
    with get_db() as session:
        assert get_recent_scans(session) == [] and get_owned_scan(session, scan_id) is None
        with pytest.raises(ValueError):
            save_scan_record(session, consumer_id=1, user_id=1)
