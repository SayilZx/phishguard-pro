"""Signing up, confirming, and what a stranger can do with somebody else's address."""

import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.accounts_help import (
    ADA, BEN, OTHER_PASSWORD, Visitor, last_code, same_page, subjects, user_row,
)
from tests.conftest import GOOD_PASSWORD, count_rows, mails_to, run_sql


@pytest.fixture
def ada(app):
    return Visitor(app)


@pytest.fixture
def stranger(app):
    return Visitor(app, "203.0.113.9")


def test_sign_up_confirm_and_check_a_link(ada):
    assert ada.sign_up().status_code == 200
    assert not ada.is_signed_in
    answer = ada.confirm(last_code())
    assert (answer.status_code, answer.location) == (302, "/check")
    assert ada.is_signed_in and ada.get("/check").status_code == 200


def test_address_is_stored_in_one_spelling(ada, stranger):
    ada.sign_up("  Ada@Example.COM ")
    stranger.sign_up(ADA)
    mails_to(ADA)
    assert run_sql("SELECT email FROM users") == [{"email": ADA}]


@pytest.mark.parametrize("address", [
    "", "ada", "ada@", "@example.com", "ada@example", "a b@example.com", "ada@example.com\nBcc: x@example.com",
    "ada@example.com,ben@example.com", "ada@-example.com", "a" * 250 + "@example.com", "adä@example.com",
    "ada..x@example.com", "ada@example.com\x00",
    "=?utf-8?q?=61da?=@example.com", "=?utf-8?b?ywrh?=@example.com"])
def test_unusable_address(ada, address):
    answer = ada.sign_up(address)
    assert answer.status_code == 422
    mails_to(ADA)
    assert count_rows("users") == 0


@pytest.mark.parametrize("password", [
    "", "elevenchars", "password1234", "PASSWORD1234", "aaaaaaaaaaaaaaaa", "121212121212",
    "my ada@example.com password", "i love TABBAS so much", "x" * 5 + "yz ab" * 300])
def test_refused_passwords(ada, password):
    answer = ada.sign_up(password=password)
    assert answer.status_code == 422
    if password:
        assert password not in answer.get_data(as_text=True)
    mails_to(ADA)
    assert count_rows("users") == 0


def test_password_may_not_contain_the_name_before_the_at(ada):
    assert ada.sign_up("violetta@example.com", "dear violetta says hello").status_code == 422
    assert ada.sign_up("vi@example.com", "dear violetta says hello").status_code == 200


@pytest.mark.parametrize("password", [
    "twelve chars", "   spaces around it   ", "ein Haus für Jürgen", "long " * 200, "ordinary lower case words"])
def test_accepted_passwords_work_exactly_as_typed(ada, password):
    ada.sign_up(password=password)
    assert ada.confirm(last_code(), password).status_code == 302
    ada.client.delete_cookie("tabbas_session")
    assert ada.sign_in(password=password.strip() + "x").status_code == 422
    assert ada.sign_in(password=password).status_code == 302


def test_passwords_are_stored_with_scrypt_at_owasp_strength(ada):
    ada.sign_up()
    mails_to(ADA)
    stored = user_row()["password_hash"]
    assert stored.startswith("scrypt:32768:8:3$") and GOOD_PASSWORD not in stored


# --- The same answer for every address ----------------------------------------

@pytest.mark.parametrize("form", ["sign_up", "forgot", "resend"])
def test_answer_does_not_tell_whether_there_is_an_account(app, new_account, form):
    new_account(ADA, signed_in=False)
    Visitor(app, "192.0.2.1").sign_up("cleo@example.com")       # not confirmed
    answers = []
    for address in (ADA, BEN, "cleo@example.com"):
        visitor = Visitor(app)
        send = {"sign_up": visitor.sign_up, "forgot": visitor.forgot,
                "resend": lambda email: visitor.send("/resend-confirmation", email=email)}[form]
        response = send(address)
        answers.append((*same_page(response, address), sorted(response.headers.keys())))
    assert answers[0] == answers[1] == answers[2] and answers[0][0] == 200


def test_owner_of_a_confirmed_address_gets_a_note_and_nothing_changes(new_account, stranger):
    new_account()
    before = user_row()
    stranger.sign_up(password=OTHER_PASSWORD)
    assert subjects() == ["You already have a Tabbas account"]
    assert user_row() == before
    assert "#" not in mails_to(ADA)[0].get_content()


def test_the_database_work_happens_after_the_answer(app, ada, monkeypatch):
    """Whatever the lookup finds, it cannot make the answer slower."""
    from backend.accounts import store

    slow = store.save_sign_up
    monkeypatch.setattr(store, "save_sign_up", lambda *a: (time.sleep(1.5), slow(*a))[1])
    monkeypatch.setattr(store, "find_user", lambda *a: time.sleep(1.5))
    token = ada.token("/sign-up")
    for path, fields in (("/sign-up", {"password": GOOD_PASSWORD}), ("/forgot-password", {}),
                         ("/resend-confirmation", {})):
        start = time.monotonic()
        response = ada.client.post(path, data={"csrf_token": token, "email": ADA, **fields},
                                   environ_base=ada.ip)
        assert response.status_code == 200
        assert time.monotonic() - start < 1.2


def test_sign_in_does_the_same_work_for_every_address(app, new_account, monkeypatch):
    from backend.accounts import passwords

    new_account(ADA, signed_in=False)
    Visitor(app, "192.0.2.1").sign_up("cleo@example.com")
    mails_to("cleo@example.com")
    hashed = []
    check = passwords.check_password_hash
    monkeypatch.setattr(passwords, "check_password_hash", lambda h, p: hashed.append(h.split("$")[0]) or check(h, p))
    pages = set()
    for address, password in ((ADA, OTHER_PASSWORD), (BEN, OTHER_PASSWORD), ("not an address", "x"),
                              ("cleo@example.com", OTHER_PASSWORD), ("cleo@example.com", GOOD_PASSWORD)):
        visitor = Visitor(app)
        response = visitor.sign_in(address, password)
        text = response.get_data(as_text=True).replace(address, "ADDRESS")
        token = visitor.token("/sign-in")
        pages.add((response.status_code, text.replace(token, "TOKEN")))
    assert len(pages) == 1
    assert hashed == ["scrypt:32768:8:3"] * 5


# --- Links ---------------------------------------------------------------------

def test_opening_the_link_does_not_use_it(ada, app):
    ada.sign_up()
    code = last_code()
    for _ in range(3):
        assert Visitor(app).get("/confirm-email").status_code == 200
        assert Visitor(app).get(f"/confirm-email?code={code}").status_code == 200
    assert user_row()["confirmed_at"] is None
    assert ada.confirm(code).status_code == 302


def test_link_works_once(ada, app):
    ada.sign_up()
    code = last_code()
    assert ada.confirm(code).status_code == 302
    again = Visitor(app)
    assert again.confirm(code).status_code == 422 and not again.is_signed_in


def test_link_expires(ada):
    ada.sign_up()
    code = last_code()
    run_sql("UPDATE email_links SET expires_at = now() - interval '1 second'")
    assert ada.confirm(code).status_code == 422
    assert user_row()["confirmed_at"] is None


def test_links_live_one_hour_and_only_their_hash_is_stored(ada):
    ada.sign_up()
    code = last_code()
    [row] = run_sql("SELECT *, extract(epoch FROM expires_at - created_at) AS life FROM email_links")
    assert row["life"] == 3600
    assert code not in str(row)


def test_new_link_cancels_the_old_one(ada):
    ada.sign_up()
    old = last_code()
    assert ada.send("/resend-confirmation", email=ADA).status_code == 200
    new = last_code()
    assert new != old
    assert ada.confirm(old).status_code == 422
    assert ada.confirm(new).status_code == 302


def test_a_link_works_only_for_its_purpose(ada):
    ada.sign_up()
    confirm = last_code()
    ada.forgot()
    reset = last_code(subject="new")
    assert ada.reset(confirm).status_code == 422
    assert ada.confirm(reset).status_code == 422
    assert user_row()["confirmed_at"] is None


def test_of_many_simultaneous_clicks_one_wins(app, ada):
    ada.sign_up()
    code = last_code()
    visitors = [Visitor(app) for _ in range(6)]
    tokens = [visitor.token("/confirm-email") for visitor in visitors]

    def click(pair):
        visitor, token = pair
        return visitor.client.post("/confirm-email", data={
            "csrf_token": token, "code": code, "password": GOOD_PASSWORD}).status_code

    with ThreadPoolExecutor(6) as pool:
        assert sorted(pool.map(click, zip(visitors, tokens))) == [302] + [422] * 5
    assert count_rows("user_sessions") == 1


@pytest.mark.parametrize("host", ["evil.example", "localhost.evil.example"])
def test_links_never_use_the_host_header(ada, host):
    token = ada.token("/sign-up")
    ada.client.post("/sign-up", environ_base=ada.ip, headers={"X-Forwarded-Host": host}, data={
        "csrf_token": token, "email": ADA, "password": GOOD_PASSWORD})
    ada.client.set_cookie("tabbas_form", "x" * 43, domain=host)
    response = ada.client.get("/sign-up", headers={"Host": host})
    from tests.conftest import csrf_of
    ada.client.post("/sign-up", headers={"Host": host}, data={
        "csrf_token": csrf_of(response.get_data(as_text=True)), "email": BEN, "password": GOOD_PASSWORD})
    texts = [mail.get_content() for mail in mails_to(ADA) + mails_to(BEN)]
    assert len(texts) == 2
    for text in texts:
        assert "evil" not in text and "http://localhost/confirm-email#" in text


# --- Somebody else signs up with my address -----------------------------------

def test_stranger_first_then_owner(ada, stranger):
    stranger.sign_up(password=OTHER_PASSWORD)
    strangers_link = last_code()
    ada.sign_up()
    assert ada.confirm(strangers_link).status_code == 422           # replaced by the newest
    assert ada.confirm(last_code()).status_code == 302
    assert stranger.sign_in(password=OTHER_PASSWORD).status_code == 422
    ada.client.delete_cookie("tabbas_session")
    assert ada.sign_in().status_code == 302


def test_owner_first_then_stranger(ada, stranger):
    ada.sign_up()
    owners_link = last_code()
    stranger.sign_up(password=OTHER_PASSWORD)
    newest = last_code()
    assert ada.confirm(owners_link).status_code == 422
    answer = ada.confirm(newest)                                    # not the stranger's password
    assert answer.status_code == 422 and "Forgot password" in answer.get_data(as_text=True)
    assert user_row()["confirmed_at"] is None                       # and nothing was switched on
    # Way out 1: sign up again
    ada.sign_up()
    assert ada.confirm(last_code()).status_code == 302
    assert stranger.sign_in(password=OTHER_PASSWORD).status_code == 422


def test_owner_can_also_get_in_with_a_reset(ada, stranger):
    ada.sign_up()
    stranger.sign_up(password=OTHER_PASSWORD)
    ada.forgot()
    assert ada.reset(last_code(subject="new"), "a third long password").status_code == 302
    assert user_row()["confirmed_at"] is not None
    assert ada.sign_in(password="a third long password").status_code == 302
    assert stranger.sign_in(password=OTHER_PASSWORD).status_code == 422


@pytest.mark.parametrize("stranger_uses", ["sign-up", "resend"])
def test_stranger_who_uses_up_the_emails_cannot_block_the_owner(app, ada, stranger, stranger_uses):
    """The owner's sign-up sends no email any more, but the last link works with the owner's password."""
    stranger.sign_up(password=OTHER_PASSWORD)
    for _ in range(4):
        if stranger_uses == "sign-up":
            stranger.sign_up(password=OTHER_PASSWORD)
        else:
            stranger.send("/resend-confirmation", email=ADA)
    assert len(mails_to(ADA)) == 3
    ada.sign_up()
    assert len(mails_to(ADA)) == 3
    assert ada.confirm(last_code()).status_code == 302


def test_many_sign_ups_for_one_address_at_once_make_one_account(app):
    visitors = [Visitor(app, f"192.0.2.{n}") for n in range(6)]
    with ThreadPoolExecutor(6) as pool:
        assert set(pool.map(lambda v: v.sign_up().status_code, visitors)) == {200}
    mails_to(ADA)
    assert count_rows("users") == 1
    assert run_sql("SELECT count(*) AS n FROM email_links")[0]["n"] == 1


def test_store_makes_one_account_also_from_several_processes(app):
    """Two web workers have two queues, so the database must sort it out."""
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    def save(number):
        with get_db() as session:
            return store.save_sign_up(session, ADA, f"hash-{number}")[1]

    with ThreadPoolExecutor(6) as pool:
        assert all(pool.map(save, range(6)))
    assert count_rows("users") == 1


# --- Cleaning up ----------------------------------------------------------------

def test_unconfirmed_accounts_go_after_a_week_and_confirmed_ones_stay(ada, new_account):
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    ada.sign_up(ADA)
    ada.sign_up(BEN)
    mails_to(BEN)
    cleo = new_account("cleo@example.com")
    run_sql("UPDATE users SET created_at = now() - interval '7 days 1 minute' WHERE email <> :ben", ben=BEN)
    run_sql("UPDATE user_sessions SET last_used_at = now() - interval '7 days'")
    with get_db() as session:
        store.purge(session)
    assert {row["email"] for row in run_sql("SELECT email FROM users")} == {BEN, cleo.email}
    assert count_rows("user_sessions") == 0
