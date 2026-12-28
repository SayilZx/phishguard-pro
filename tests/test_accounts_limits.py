"""Limits on the forms and emails, and refusing safely when something is down."""

import re
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.accounts_help import ADA, BEN, OTHER_PASSWORD, Visitor, last_code, subjects, user_row
from tests.conftest import GOOD_PASSWORD, count_rows, mails_to, run_sql


@pytest.fixture
def stranger(app):
    return Visitor(app, "203.0.113.9")


def test_guessing_one_address_from_many_places_is_stopped(app, new_account):
    new_account(signed_in=False)
    answers = [Visitor(app, f"203.0.113.{n}").sign_in(password="wrong").status_code for n in range(12)]
    assert answers == [422] * 10 + [429] * 2
    late = Visitor(app, "203.0.113.99").sign_in()           # also with the right password
    assert late.status_code == 429 and int(late.headers["Retry-After"]) > 0
    assert "Forgot password" in late.text


def test_unknown_addresses_are_limited_in_the_same_way(app):
    answers = [Visitor(app, f"203.0.113.{n}").sign_in("nobody@example.com").status_code for n in range(12)]
    assert answers == [422] * 10 + [429] * 2


def test_guessing_many_addresses_from_one_place_is_stopped(app, stranger):
    token = stranger.token("/sign-in")
    answers = [stranger.client.post("/sign-in", environ_base=stranger.ip, data={
        "csrf_token": token, "email": f"p{n}@example.com", "password": "x"}).status_code for n in range(32)]
    assert answers == [422] * 30 + [429] * 2


def test_simultaneous_guesses_do_not_get_past_the_limit(app, new_account):
    new_account(signed_in=False)
    visitors = [Visitor(app, f"203.0.113.{n}") for n in range(20)]
    tokens = [visitor.token("/sign-in") for visitor in visitors]

    def guess(pair):
        visitor, token = pair
        return visitor.client.post("/sign-in", environ_base=visitor.ip, data={
            "csrf_token": token, "email": ADA, "password": "wrong"}).status_code

    with ThreadPoolExecutor(10) as pool:
        assert sorted(pool.map(guess, zip(visitors, tokens))) == [422] * 10 + [429] * 10


def test_a_stranger_cannot_lock_the_owner_out(app, new_account):
    """Not on a browser the owner used before, not from the same network, and not on a new device."""
    owner = Visitor(app, "203.0.113.9")
    new_account(signed_in=False)
    owner.sign_in()
    owner.client.delete_cookie("tabbas_session")
    stranger = Visitor(app, "203.0.113.9")                  # shares the owner's internet address
    token = stranger.token("/sign-in")
    answers = [stranger.client.post("/sign-in", environ_base=stranger.ip, data={
        "csrf_token": token, "password": "wrong", "email": ADA if n < 12 else f"p{n}@example.com"}).status_code
        for n in range(36)]
    assert answers[-1] == 429                               # the whole network is held back
    assert owner.sign_in().status_code == 302
    new_device = Visitor(app, "198.51.100.77")
    assert new_device.sign_in().status_code == 429
    new_device.forgot()
    assert new_device.reset(last_code(subject="new")).status_code == 302
    assert new_device.sign_in(password=OTHER_PASSWORD).status_code == 302


def test_a_known_browser_is_limited_too_and_known_for_one_account_only(app, new_account):
    new_account(signed_in=False)
    new_account(BEN, signed_in=False)
    visitor = Visitor(app)
    visitor.sign_in()
    visitor.client.delete_cookie("tabbas_session")
    assert [visitor.sign_in(password="wrong").status_code for _ in range(11)] == [422] * 10 + [429]
    # Ben's account does not know this browser: strangers' tries for him count
    for n in range(10):
        Visitor(app, f"203.0.113.{n}").sign_in(BEN, "wrong")
    assert visitor.sign_in(BEN).status_code == 429


@pytest.mark.parametrize("path, fields", [
    ("/sign-up", {"password": GOOD_PASSWORD}), ("/forgot-password", {}), ("/resend-confirmation", {})])
def test_forms_that_send_emails_are_limited(app, path, fields):
    one_place = [Visitor(app, "203.0.113.9").send(path, email=f"p{n}@example.com", **fields).status_code
                 for n in range(12)]
    assert one_place == [200] * 10 + [429] * 2
    # Not by address: a stranger could keep the owner away from the form
    one_address = [Visitor(app, f"192.0.2.{n}").send(path, email=ADA, **fields).status_code for n in range(12)]
    assert one_address == [200] * 12
    assert len(mails_to(ADA)) <= 3


@pytest.mark.parametrize("owner_first", [False, True])
def test_a_stranger_who_fills_in_every_form_cannot_block_an_address(app, owner_first):
    owner, stranger = Visitor(app), Visitor(app, "203.0.113.9")
    for _ in range(10):
        stranger.forgot()                                   # no account yet, so no email
    if owner_first:
        owner.sign_up()
    for _ in range(10):
        stranger.sign_up(password=OTHER_PASSWORD)
    for _ in range(10):
        stranger.send("/resend-confirmation", email=ADA)
    assert owner.sign_up().status_code == 200               # the newest password is the owner's again
    assert owner.confirm(last_code()).status_code == 302
    assert owner.is_signed_in
    assert Visitor(app).sign_in(password=OTHER_PASSWORD).status_code == 422


def test_a_reset_always_works_after_a_stranger_took_an_address(app):
    owner, stranger = Visitor(app), Visitor(app, "203.0.113.9")
    owner.sign_up()
    for _ in range(9):
        stranger.sign_up(password=OTHER_PASSWORD)
        stranger.forgot()
    assert owner.confirm(last_code()).status_code == 422
    assert owner.forgot().status_code == 200
    assert owner.reset(last_code(subject="new"), "my own long password").status_code == 302
    assert owner.sign_in(password="my own long password").status_code == 302


def test_one_ipv6_network_counts_as_one_place(app):
    answers = [Visitor(app, f"2001:db8:1:2:{n:x}::1").sign_up(f"p{n}@example.com").status_code for n in range(12)]
    assert answers == [200] * 10 + [429] * 2
    assert Visitor(app, "2001:db8:1:3::1").sign_up("p50@example.com").status_code == 200


def test_ipv6_does_not_change_ipv4(app):
    from backend.extensions import client_network

    for address, expected in (("192.0.2.7", "192.0.2.7"), ("::ffff:192.0.2.7", "192.0.2.7"),
                              ("2001:db8::5", "2001:db8::/64"), ("fe80::1%en0", "fe80::/64"), ("", "unknown")):
        with app.test_request_context(environ_base={"REMOTE_ADDR": address}):
            assert client_network() == expected


def test_password_guesses_with_a_stolen_link_or_session_are_limited(app, account):
    assert [account.post("/account/delete", password="wrong").status_code for _ in range(12)] == [422] * 10 + [429] * 2
    assert user_row()
    Visitor(app, "192.0.2.50").sign_up(BEN)
    code = last_code(BEN)
    answers = [Visitor(app, f"192.0.2.{n}").confirm(code, "wrong").status_code for n in range(11)]
    assert answers == [422] * 10 + [429]


# --- Emails --------------------------------------------------------------------------

def test_each_kind_of_email_has_its_own_limit(app, account, stranger):
    """Notes and confirmations cannot use up the resets, and notices are never held back."""
    for n in range(5):
        stranger.sign_up()                                  # "you already have an account"
    assert subjects() == ["You already have a Tabbas account"] * 3
    for _ in range(5):
        stranger.forgot()
    assert subjects()[3:] == ["Choose a new Tabbas password"] * 3
    # The last reset link still works, although two more were asked for
    account.post("/account/password", current_password=GOOD_PASSWORD, new_password=OTHER_PASSWORD)
    assert subjects()[6:] == ["Your Tabbas password was changed"]


def test_last_reset_link_works_after_the_limit(app, new_account, stranger):
    new_account(signed_in=False)
    for _ in range(6):
        stranger.forgot()
    assert len(mails_to(ADA)) == 3
    assert Visitor(app).reset(last_code(subject="new")).status_code == 302


def test_security_notices_are_never_limited(account):
    passwords = [GOOD_PASSWORD, OTHER_PASSWORD]
    for n in range(8):
        answer = account.post("/account/password", current_password=passwords[n % 2],
                              new_password=passwords[(n + 1) % 2])
        assert answer.status_code == 302
    assert subjects() == ["Your Tabbas password was changed"] * 8
    account.post("/account/delete", password=GOOD_PASSWORD)
    assert subjects()[-1] == "Your Tabbas account was deleted"


# --- One allowance for an account -----------------------------------------------------

def test_more_tokens_give_no_more_checks(account):
    scripts = [account.new_token(f"Script {n}") for n in range(3)]
    answers = [account.scan().status_code for _ in range(4)]
    answers += [scripts[n % 3].scan(url="http://example.com/").status_code for n in range(8)]
    assert answers == [200] * 10 + [429] * 2
    assert account.scan().status_code == 429


def test_an_own_limit_on_a_token_does_not_apply_to_accounts(account):
    script = account.new_token()
    run_sql("UPDATE api_consumers SET rate_limit_rpm = 1000")
    assert [script.scan(url="http://example.com/").status_code for _ in range(12)].count(200) == 10


def test_accounts_and_other_tokens_do_not_share(account, new_account, user):
    ben = new_account(BEN)
    for _ in range(11):
        account.scan()
    assert ben.scan().status_code == user.scan(url="http://example.com/").status_code == 200


def test_deleting_the_account_does_not_reset_its_limits(app, account):
    for _ in range(11):
        account.scan()
    account.post("/account/delete", password=GOOD_PASSWORD)
    assert count_rows("users") == 0
    again = Visitor(app)
    again.sign_up()
    again.confirm(last_code())
    assert user_row()["id"] != account.id
    assert again.client.post("/api/v1/scan", json={"url": "http://example.com/"},
                             headers={"X-CSRF-Token": again.token("/account")}).status_code == 429


def test_the_store_holds_no_address_and_forgets_within_a_day(app, account, stranger):
    from backend.extensions import limiter

    account.scan()
    account.history()
    for form in (stranger.sign_up, stranger.forgot, stranger.sign_in):
        form()
    account.post("/account/delete", password=GOOD_PASSWORD)
    mails_to(ADA)
    store = limiter.limiter.storage
    keys = list(store.storage)
    assert any("account:" in key for key in keys) and any("email-exists" in key for key in keys)
    for key in keys:
        # Not just "ada": the letters of a hash can spell that by chance
        assert "@" not in key and "example" not in key.lower() and not re.search(r"(?<![0-9a-z])ada(?![0-9a-z])", key.lower())
        assert store.expirations[key] - time.time() <= 86400
    # Without the secret key the address cannot be found by trying addresses out
    import hashlib
    for guess in (ADA, f"limits\n{ADA}"):
        assert not any(hashlib.sha256(guess.encode()).hexdigest() in key for key in keys)


# --- Something is down -------------------------------------------------------------------

@pytest.fixture
def broken_store(monkeypatch):
    from limits.errors import StorageError
    from backend.extensions import limiter

    def refuse(*args, **kwargs):
        raise StorageError(ConnectionError("no store"))

    return lambda: monkeypatch.setattr(limiter.limiter, "hit", refuse)


FORMS = {"/sign-up": {"email": BEN, "password": GOOD_PASSWORD}, "/sign-in": {"email": ADA, "password": GOOD_PASSWORD},
         "/forgot-password": {"email": ADA}, "/resend-confirmation": {"email": ADA},
         "/confirm-email": {"code": "x", "password": "x"}, "/change-email": {"code": "x", "password": "x"},
         "/reset-password": {"code": "x", "password": "x"}}


@pytest.mark.parametrize("path", FORMS)
@pytest.mark.parametrize("what", ["store", "database"])
def test_forms_refuse_when_something_is_down(app, new_account, broken_store, broken_database, path, what):
    new_account(signed_in=False)
    visitor = Visitor(app)
    token = visitor.token(path)
    (broken_store if what == "store" else broken_database)()
    fields = dict(FORMS[path])
    if path == "/reset-password":
        fields["password"] = OTHER_PASSWORD
    answer = visitor.client.post(path, data={"csrf_token": token, **fields})
    assert answer.status_code == 503 and "text/html" in answer.content_type
    assert "tabbas_session" not in answer.headers.get("Set-Cookie", "")


@pytest.mark.parametrize("path", FORMS)
def test_forms_refuse_while_the_database_is_not_updated(app, monkeypatch, path):
    """Otherwise a sign-up would be answered with "check your email" and be lost."""
    from backend.api import auth
    from backend.community_db.db_connector import SchemaOutdatedError

    def outdated():
        raise SchemaOutdatedError("Table api_consumers is out of date.")

    visitor = Visitor(app)
    token = visitor.token(path)
    monkeypatch.setitem(app.config, "DB_READY", False)
    monkeypatch.setattr(auth, "init_db", outdated)
    assert visitor.client.post(path, data={"csrf_token": token, **FORMS[path]}).status_code == 503
    assert count_rows("users") == 0


@pytest.mark.parametrize("path", ["/account/delete", "/account/delete-scans", "/account/password", "/account/tokens",
                                  "/account/email"])
def test_account_forms_refuse_without_the_store(account, broken_store, path):
    account.scan()
    csrf = account.csrf
    broken_store()
    answer = account.client.post(path, data={"csrf_token": csrf, "password": GOOD_PASSWORD, "name": "x",
                                             "current_password": GOOD_PASSWORD, "new_password": OTHER_PASSWORD,
                                             "new_email": BEN, "email_password": GOOD_PASSWORD})
    assert answer.status_code == 503 and mails_to(ADA) == mails_to(BEN) == []
    assert count_rows("scan_records") == 1 and count_rows("api_consumers") == 0


def test_signed_in_pages_refuse_without_the_database(account, broken_database):
    broken_database()
    for path in ("/account", "/check", "/history", "/account/delete"):
        assert account.client.get(path).status_code == 503, path
    assert account.client.get("/api/v1/history").status_code == 503
    assert account.client.post("/account/delete", data={"csrf_token": account.csrf}).status_code == 503
    assert account.client.get("/").status_code == 200           # needs no account


def test_too_many_passwords_at_once_are_refused(app, new_account, monkeypatch):
    from backend.accounts import passwords

    new_account(signed_in=False)
    monkeypatch.setattr(passwords, "WAIT_SECONDS", 0.05)
    for _ in range(passwords.AT_ONCE):
        passwords._slots.acquire()
    try:
        assert Visitor(app).sign_in().status_code == 503
    finally:
        for _ in range(passwords.AT_ONCE):
            passwords._slots.release()
    assert Visitor(app).sign_in().status_code == 302


def test_too_much_waiting_work_is_refused(app, monkeypatch):
    from backend.accounts import background

    monkeypatch.setattr(background, "MAX_WAITING", 0)
    assert Visitor(app).sign_up().status_code == 503


def test_a_full_mail_queue_stops_neither_notices_nor_sign_ups(app, account, monkeypatch):
    """What has happened already must not be answered with "nothing was changed"."""
    import threading
    from backend.accounts import background

    release = threading.Event()
    monkeypatch.setattr(background, "MAX_WAITING", 5)
    try:
        for _ in range(20):
            background.send_later(release.wait, 20)
        answer = account.post("/account/password", current_password=GOOD_PASSWORD, new_password=OTHER_PASSWORD)
        assert answer.status_code == 302
        assert Visitor(app, "192.0.2.9").sign_up(BEN).status_code == 200
        assert account.post("/account/delete", password=OTHER_PASSWORD).status_code == 302
        assert user_row() is None
    finally:
        release.set()
    assert subjects() == ["Your Tabbas password was changed", "Your Tabbas account was deleted"]


def test_password_changes_are_counted_for_the_account(app, account):
    """Each change starts a new session, so a count for the session alone would never end."""
    words = [GOOD_PASSWORD, OTHER_PASSWORD]
    answers = [account.post("/account/password", current_password=words[n % 2],
                            new_password=words[(n + 1) % 2]).status_code for n in range(11)]
    assert answers == [302] * 10 + [429]
    assert len(subjects()) == 10
    assert account.post("/account/delete", password=GOOD_PASSWORD).status_code == 302


def test_wrong_passwords_do_not_use_up_the_password_changes(app, account, monkeypatch):
    from backend.accounts import limits

    monkeypatch.setattr(limits, "SESSION_PASSWORD", "100 per hour")
    for _ in range(12):
        account.post("/account/password", current_password="not my password", new_password=OTHER_PASSWORD)
    assert account.post("/account/password", current_password=GOOD_PASSWORD,
                        new_password=OTHER_PASSWORD).status_code == 302


def test_emails_leave_in_the_order_they_were_asked_for():
    import time
    from backend.accounts import background

    sent = []

    def send(number):
        time.sleep(0.2 if number == 0 else 0)
        sent.append(number)

    for number in range(4):
        background.send_later(send, number)
    background.wait_until_idle()
    assert sent == [0, 1, 2, 3]


def test_a_failure_does_not_claim_that_nothing_was_changed(account, monkeypatch):
    """The database can fail after the token was saved."""
    from backend.accounts import pages
    from backend.accounts.errors import Unavailable

    def fail(*args, **kwargs):
        raise Unavailable("lost")

    monkeypatch.setattr(pages, "_account_page", fail)
    answer = account.post("/account/tokens", name="My script", password=GOOD_PASSWORD)
    assert answer.status_code == 503
    assert count_rows("api_consumers") == 1
    assert "Nothing was changed" not in answer.text and "whether it was saved" in answer.text


def test_a_notice_that_cannot_be_queued_does_not_change_the_answer(account, monkeypatch, logs):
    from backend.accounts import background

    def refuse(*args):
        raise RuntimeError("no more threads")

    monkeypatch.setattr(background, "_submit", refuse)
    answer = account.post("/account/delete", password=GOOD_PASSWORD)
    assert answer.status_code == 302 and user_row() is None
    assert "security notice could not be sent" in logs.text and ADA not in logs.text
