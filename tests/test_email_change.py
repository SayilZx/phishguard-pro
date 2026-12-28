"""Changing the email address: the two forms, the emails, what it could open, and whose limits count."""

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.accounts_help import ADA, BEN, OTHER_PASSWORD, Visitor, last_code, same_page, subjects, user_row
from tests.conftest import GOOD_PASSWORD, code_in, count_rows, mails_to, run_sql

NEW, THIRD = "ada.new@example.com", "ada.third@example.com"
ASKED = "Someone asked to change the email address of your Tabbas account"
CHANGED = "The email address of your Tabbas account was changed"
TAKEN = "Your Tabbas address was entered for another account"
LINK = "Confirm your new email address for Tabbas"
BAD_LINK = "This link doesn&#39;t work any more."


def ask(account, new=NEW, password=GOOD_PASSWORD):
    return account.post("/account/email", new_email=new, email_password=password)


def code_for(address=NEW):
    return last_code(address, "new email address")


def complete(visitor, code, password=GOOD_PASSWORD):
    return visitor.send("/change-email", code=code, password=password)


def change(app, account, new=NEW, password=GOOD_PASSWORD):
    """The whole way, in the browser of the account."""
    assert ask(account, new, password).status_code == 200
    answer = account.post("/change-email", code=code_for(new), password=password)
    assert answer.location == "/account?done=email-changed"
    account.email = new


def everything():
    """Every row of every table as text."""
    tables = run_sql("SELECT tablename AS name FROM pg_tables WHERE schemaname = current_schema()")
    return {table["name"]: sorted(row["row"] for row in run_sql(f"SELECT t::text AS row FROM {table['name']} t"))
            for table in tables}


def purge():
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    with get_db() as session:
        store.purge(session)


@pytest.fixture
def visitor(app):
    return Visitor(app, "198.51.100.7")


# --- The normal way -----------------------------------------------------------------

def test_change_in_the_same_browser(app, account, visitor):
    visitor.sign_in()
    token, before = account.new_token(), account.session_id
    account.scan()
    page = ask(account)
    assert page.status_code == 200 and NEW in page.text
    assert user_row(ADA) and not user_row(NEW)                  # nothing has changed yet
    code = code_for()
    assert visitor.get("/change-email").status_code == 200      # opening it changes nothing
    assert user_row(ADA) and account.history().status_code == 200
    answer = account.post("/change-email", code=code, password=GOOD_PASSWORD)
    assert (answer.status_code, answer.location) == (302, "/account?done=email-changed")
    assert user_row(NEW)["id"] == account.id and not user_row(ADA)
    assert account.session_id != before and count_rows("user_sessions") == 1
    assert account.history().get_json()["count"] == 1 and NEW in account.client.get("/account").text
    assert not visitor.is_signed_in
    assert token.stats().status_code == 200
    assert subjects(ADA) == [ASKED, CHANGED] and subjects(NEW) == [LINK]
    assert visitor.sign_in(ADA).status_code == 422
    assert visitor.sign_in(NEW).status_code == 302
    account.client.set_cookie("tabbas_session", before)
    assert account.history().status_code == 401


def test_change_in_a_browser_that_is_not_signed_in(app, account, visitor):
    ask(account)
    answer = complete(visitor, code_for())
    assert answer.location == "/sign-in?done=email-changed"
    assert not visitor.is_signed_in and count_rows("user_sessions") == 0
    assert visitor.get("/sign-in?done=email-changed").status_code == 200


def test_change_in_the_browser_of_somebody_else_leaves_their_session_alone(app, account, new_account):
    ben = new_account(BEN)
    ask(account)
    before = ben.session_id
    answer = ben.post("/change-email", code=code_for(), password=GOOD_PASSWORD)
    assert answer.status_code == 200 and "Your email address was changed" in answer.text
    assert ben.session_id == before and ben.history().status_code == 200
    assert user_row(NEW)["id"] == account.id and user_row(BEN)["id"] == ben.id


def test_a_session_that_ended_meanwhile_is_not_made_anew(app, account, monkeypatch):
    from backend.accounts import passwords
    check = passwords.is_right

    def check_then_sign_out(*arguments):
        result = check(*arguments)
        run_sql("DELETE FROM user_sessions")
        return result

    ask(account)
    code, csrf = code_for(), account.csrf
    monkeypatch.setattr(passwords, "is_right", check_then_sign_out)
    answer = account.client.post("/change-email", data={"csrf_token": csrf, "code": code, "password": GOOD_PASSWORD})
    assert answer.location == "/sign-in?done=email-changed" and count_rows("user_sessions") == 0


# --- Refused forms --------------------------------------------------------------------

@pytest.mark.parametrize("new, password, text", [
    ("not an address", GOOD_PASSWORD, "Enter an email address"), ("x@example.com\nBcc: y@example.com", GOOD_PASSWORD, "Enter an email"),
    ("  ADA@example.com ", GOOD_PASSWORD, "already your email address"), (NEW, "wrong password", "your current password"),
    (NEW, "", "your current password")])
def test_refused_requests(account, new, password, text):
    answer = ask(account, new, password)
    assert answer.status_code == 422 and text in answer.text.replace("&#39;", "'")
    assert count_rows("email_links") == 0 and mails_to(ADA) == mails_to(NEW) == []


def test_wrong_password_on_the_link_page_does_not_use_the_link(app, account, visitor):
    ask(account)
    code = code_for()
    answer = complete(visitor, code, OTHER_PASSWORD)
    assert answer.status_code == 422 and "That isn&#39;t your current password." in answer.text
    assert code in answer.text and OTHER_PASSWORD not in answer.text
    assert complete(visitor, code).status_code == 302


def test_guessing_the_password_with_a_link_is_limited(app, account):
    ask(account)
    code = code_for()
    answers = [complete(Visitor(app, f"192.0.2.{n}"), code, "wrong").status_code for n in range(11)]
    assert answers == [422] * 10 + [429]


def test_requests_have_a_limit_of_their_own(account, monkeypatch):
    from backend.accounts import limits

    monkeypatch.setattr(limits, "SESSION_PASSWORD", "100 per hour")
    answers = [ask(account, f"p{n}@example.com").status_code for n in range(11)]
    assert answers == [200] * 10 + [429]
    assert account.post("/account/password", current_password=GOOD_PASSWORD,
                        new_password=OTHER_PASSWORD).status_code == 302


def test_wrong_passwords_do_not_use_up_the_requests(account, monkeypatch):
    from backend.accounts import limits

    monkeypatch.setattr(limits, "SESSION_PASSWORD", "100 per hour")
    for _ in range(12):
        ask(account, password="wrong password")
    assert ask(account).status_code == 200


# --- Nothing tells whether an address is taken -------------------------------------------

def test_answer_and_notice_are_the_same_in_every_case(app, account, new_account):
    new_account(BEN, signed_in=False)
    Visitor(app).sign_up("cleo@example.com")                # not confirmed
    answers, notices = [], []
    for address in (NEW, BEN, "cleo@example.com"):
        answer = ask(account, address)
        answers.append((*same_page(answer, address), sorted(answer.headers.keys())))
        notices.append(mails_to(ADA)[-1].get_content())
    for _ in range(4):                                      # more than the 3 emails that BEN and NEW may get
        for address in (BEN, NEW):
            answers.append((*same_page(ask(account, address), address), answers[0][2]))
            notices.append(mails_to(ADA)[-1].get_content()) if answers[-1][0] == 200 else answers.pop()
    assert len(set(map(str, answers))) == 1 and answers[0][0] == 200 and len(answers) == 10
    assert len(notices) == 10 and set(notices) == {notices[0]} and subjects(ADA) == [ASKED] * 10
    for address in (NEW, BEN):
        assert address not in notices[0]
    assert subjects(BEN) == [TAKEN] * 3 and subjects(NEW) == [LINK] * 3


def test_the_work_happens_after_the_answer(account, monkeypatch):
    from backend.accounts import store

    find = store.find_user
    monkeypatch.setattr(store, "find_user", lambda *a: (time.sleep(1.5), find(*a))[1])
    start = time.monotonic()
    assert ask(account).status_code == 200
    assert time.monotonic() - start < 1.2
    assert subjects(NEW) == [LINK]


def test_a_taken_address_gets_a_note_and_no_link(app, account, new_account, visitor):
    new_account(BEN, signed_in=False)
    before = user_row(BEN)
    ask(account, BEN)
    [note] = mails_to(BEN)
    assert note["Subject"] == TAKEN
    assert "#" not in note.get_content() and ADA not in note.get_content() and "nothing has changed" in note.get_content()
    assert count_rows("email_links") == 0 and user_row(BEN) == before


def test_what_the_emails_say(app, account):
    ask(account)
    link = mails_to(NEW)[0].get_content()
    assert "http://localhost/change-email#" in link and "current password" in link and "1 hour" in link
    assert ADA not in link and "If it wasn't you, ignore this email" in link
    asked = mails_to(ADA)[0].get_content()
    assert "http://localhost/forgot-password" in asked and 'choose "Forgot password" now' in asked
    assert "Choosing a new password cancels the change, signs everyone out and turns off all API tokens." in asked
    assert "Nothing has changed yet" in asked
    account.post("/change-email", code=code_for(), password=GOOD_PASSWORD)
    done = mails_to(ADA)[-1].get_content()
    assert "no longer works with this address" in done and "API tokens stay as they are" in done
    assert NEW not in asked + done


# --- Which link works ------------------------------------------------------------------------

def test_the_newest_request_wins(app, account, new_account, visitor):
    new_account(BEN, signed_in=False)
    ask(account)
    first = code_for()
    ask(account, THIRD)
    second = code_for(THIRD)
    assert complete(visitor, first).status_code == 422
    ask(account, BEN)                                       # taken, but it was asked for last
    mails_to(BEN)
    answer = complete(visitor, second)
    assert answer.status_code == 422 and BAD_LINK in answer.text
    assert user_row(ADA)


def test_the_last_link_works_when_the_new_address_got_enough_emails(app, account, visitor):
    for _ in range(5):
        ask(account)
    assert len(mails_to(NEW)) == 3
    assert complete(visitor, code_for()).status_code == 302


def test_a_link_to_another_address_stops_also_when_no_email_may_be_sent(app, account, new_account, visitor):
    ben = new_account(BEN)
    for _ in range(3):
        ask(ben)
    ask(account, THIRD)
    code = code_for(THIRD)
    ask(account)                                            # NEW got its 3 emails already
    mails_to(NEW)
    assert complete(visitor, code).status_code == 422
    assert count_rows("email_links") == 1                   # Ben's


@pytest.mark.parametrize("ending", ["used", "expired", "unknown", "deleted account", "another kind"])
def test_links_that_do_not_work_change_nothing(app, account, visitor, ending):
    ask(account)
    code = code_for()
    if ending == "used":
        complete(visitor, code)
    elif ending == "expired":
        run_sql("UPDATE email_links SET expires_at = now()")
    elif ending == "unknown":
        code = "x" * 43
    elif ending == "deleted account":
        account.post("/account/delete", password=GOOD_PASSWORD)
        assert count_rows("email_links") == 0
    else:
        visitor.forgot()
        code = last_code(subject="new")
    mails_to(ADA)
    before = everything()
    answer = complete(visitor, code)
    assert answer.status_code == 422 and BAD_LINK in answer.text
    assert everything() == before
    if ending == "another kind":                            # and the other way round
        assert visitor.reset(code_for()).status_code == 422


def test_only_hashes_of_codes_are_stored_and_nothing_comes_from_the_request(app, account):
    answer = account.client.post("/account/email", headers={"Host": "localhost:81"},
                                 data={"csrf_token": account.csrf, "new_email": NEW, "email_password": GOOD_PASSWORD})
    assert answer.status_code == 200
    code = code_for()
    assert "http://localhost/change-email#" in mails_to(NEW)[0].get_content()
    assert len(code) >= 43 and code not in str(everything())


def test_all_other_links_are_dead_after_a_change(app, account, visitor):
    visitor.forgot()
    reset = last_code(subject="new")
    ask(account)
    code = code_for()
    complete(visitor, code)
    assert visitor.reset(reset).status_code == 422 and complete(visitor, code).status_code == 422
    assert count_rows("email_links") == 0
    assert visitor.sign_in(NEW).status_code == 302


# --- Somebody else on the new address ------------------------------------------------------------

def test_an_unconfirmed_sign_up_does_not_block_the_address(app, account, visitor):
    stranger = Visitor(app, "203.0.113.9")
    stranger.sign_up(NEW, OTHER_PASSWORD)
    strangers = last_code(NEW)
    ask(account)
    assert complete(visitor, code_for()).status_code == 302
    assert count_rows("users") == 1 and user_row(NEW)["id"] == account.id
    assert stranger.confirm(strangers, OTHER_PASSWORD).status_code == 422
    assert stranger.sign_in(NEW, OTHER_PASSWORD).status_code == 422


def test_the_address_was_taken_meanwhile(app, account, visitor):
    ask(account)
    code = code_for()
    visitor.sign_up(NEW, OTHER_PASSWORD)
    visitor.confirm(last_code(NEW, "Confirm your email for"), OTHER_PASSWORD)
    before = everything()
    answer = complete(Visitor(app), code)
    assert answer.status_code == 422 and BAD_LINK in answer.text
    assert everything() == before and CHANGED not in subjects(ADA)


def test_losing_the_address_in_the_last_moment_changes_nothing(app, account, new_account, visitor, monkeypatch):
    """Somebody confirms it after it was looked up: only the database notices."""
    from backend.accounts import store

    visitor.sign_up(NEW, OTHER_PASSWORD)
    ask(account)
    code = code_for()
    run_sql("UPDATE users SET confirmed_at = now() WHERE email = :new", new=NEW)
    before = everything()
    find = store.find_user

    def not_there(session, email):
        return None if email == NEW else find(session, email)

    monkeypatch.setattr(store, "find_user", not_there)
    answer = complete(Visitor(app), code)
    assert answer.status_code == 422 and BAD_LINK in answer.text
    assert everything() == before


def at_once(*calls):
    start = threading.Barrier(len(calls))

    def run(call):
        start.wait(timeout=5)
        return call()

    with ThreadPoolExecutor(len(calls)) as pool:
        return [future.result() for future in [pool.submit(run, call) for call in calls]]


def ready(app, code, ip, password=GOOD_PASSWORD):
    """A browser with the form open: calling it sends the form."""
    visitor = Visitor(app, ip)
    token = visitor.token("/change-email")
    return lambda: visitor.client.post("/change-email", environ_base=visitor.ip, data={
        "csrf_token": token, "code": code, "password": password}).status_code


def test_one_link_works_once_also_when_sent_many_times_at_once(app, account):
    ask(account)
    code = code_for()
    answers = at_once(*(ready(app, code, f"192.0.2.{n}") for n in range(4)))
    assert sorted(answers) == [302, 422, 422, 422]
    assert subjects(ADA).count(CHANGED) == 1 and count_rows("given_up_addresses") == 1


@pytest.mark.parametrize("with_sign_up", [False, True])
def test_two_accounts_and_one_new_address(app, new_account, with_sign_up):
    for attempt in range(4):
        run_sql("TRUNCATE users, given_up_addresses CASCADE")
        new = f"wanted{attempt}@example.com"
        codes = []
        if with_sign_up:
            Visitor(app, f"203.0.113.{attempt}").sign_up(new, OTHER_PASSWORD)
        for email in (ADA, BEN):
            ask(new_account(email), new)
            codes.append(code_for(new))
        answers = at_once(*(ready(app, code, f"192.0.2.{10 * attempt + n}") for n, code in enumerate(codes)))
        assert sorted(answers) == [302, 422]
        assert count_rows("users") == 2 and count_rows("given_up_addresses") == 1
        assert count_rows("user_sessions") == 1             # only the winner was signed out


def test_two_accounts_that_want_each_others_address(app, account, new_account):
    ben = new_account(BEN)
    codes = []
    for owner, new in ((account, "x@example.com"), (ben, "y@example.com")):
        ask(owner, new)
        codes.append(code_for(new))
    # As if both had been free when they asked
    run_sql("UPDATE email_links SET new_email = CASE new_email WHEN 'x@example.com' THEN :ben ELSE :ada END",
            ada=ADA, ben=BEN)
    before = everything()
    assert at_once(*(ready(app, code, f"192.0.2.{n}") for n, code in enumerate(codes))) == [422, 422]
    assert everything() == before


# --- What the feature could open ---------------------------------------------------------------------

def test_a_password_reset_stops_an_open_change(app, account, visitor):
    """What the notice to the old address promises, from end to end."""
    token = account.new_token()
    ask(account)                                            # by somebody who knows the password
    code = code_for()
    assert "/forgot-password" in mails_to(ADA)[0].get_content()
    visitor.forgot()
    assert visitor.reset(last_code(subject="new")).status_code == 302
    for password in (GOOD_PASSWORD, OTHER_PASSWORD):
        answer = complete(Visitor(app), code, password)
        assert answer.status_code == 422 and BAD_LINK in answer.text
    assert user_row(ADA) and not user_row(NEW)
    assert account.history().status_code == 401 and token.stats().status_code == 401
    assert visitor.sign_in(password=OTHER_PASSWORD).status_code == 302


def test_a_password_change_stops_an_open_change(app, account, visitor):
    ask(account)
    code = code_for()
    account.post("/account/password", current_password=GOOD_PASSWORD, new_password=OTHER_PASSWORD)
    for password in (GOOD_PASSWORD, OTHER_PASSWORD):
        assert complete(visitor, code, password).status_code == 422
    assert user_row(ADA)


def test_forgot_password_works_even_if_a_stranger_used_up_its_emails(app, account, visitor):
    """Three resets are the limit of an hour.  Changing the password must not make the last one useless."""
    for _ in range(4):
        visitor.forgot()
    code = last_code(subject="new")
    account.post("/account/password", current_password=GOOD_PASSWORD, new_password=OTHER_PASSWORD)
    ask(account, password=OTHER_PASSWORD)
    waiting = code_for()
    assert visitor.reset(code, "a third long password 9").status_code == 302
    assert complete(visitor, waiting, "a third long password 9").status_code == 422
    assert user_row(ADA) and account.history().status_code == 401


@pytest.mark.parametrize("meanwhile", ["reset", "password", "sign out", "address"])
def test_a_change_that_still_waits_in_the_queue_is_stopped_too(app, account, visitor, meanwhile):
    from backend.accounts import background

    visitor.forgot()
    reset = last_code(subject="new")
    release = threading.Event()
    background.later(release.wait, 20)
    try:
        assert ask(account).status_code == 200
        if meanwhile == "reset":
            assert visitor.reset(reset).status_code == 302
        elif meanwhile == "password":
            account.post("/account/password", current_password=GOOD_PASSWORD, new_password=OTHER_PASSWORD)
        elif meanwhile == "sign out":
            account.post("/sign-out")
        else:
            run_sql("UPDATE users SET email = :third", third=THIRD)
    finally:
        release.set()
    assert mails_to(NEW) == [] and count_rows("email_links WHERE purpose = 'change'") == 0
    assert ASKED in subjects(ADA)


@pytest.mark.parametrize("job", ["forgot_password", "resend_confirmation"])
def test_no_link_goes_to_an_address_that_was_just_given_up(app, account, monkeypatch, job):
    """The account is found by the old address, and the change is completed before it is locked."""
    from backend.accounts import jobs, store

    if job == "resend_confirmation":
        run_sql("UPDATE users SET confirmed_at = NULL")
    find = store.find_user

    def find_then_change(session, email):
        found = find(session, email)
        run_sql("UPDATE users SET email = :new", new=NEW)
        return found

    monkeypatch.setattr(store, "find_user", find_then_change)
    getattr(jobs, job)(ADA)
    assert mails_to(ADA) == mails_to(NEW) == [] and count_rows("email_links") == 0


def test_signing_in_with_the_old_address_loses_against_a_change(app, new_account, visitor, monkeypatch):
    from backend.accounts import passwords

    new_account(signed_in=False)
    check = passwords.is_right

    def check_then_change(*arguments):
        result = check(*arguments)
        run_sql("UPDATE users SET email = :new", new=NEW)
        return result

    monkeypatch.setattr(passwords, "is_right", check_then_change)
    assert visitor.sign_in().status_code == 422
    assert count_rows("user_sessions") == 0


@pytest.mark.parametrize("which", ["old", "new"])
def test_a_sign_up_that_waits_for_a_change_finds_its_way(app, account, which):
    """The row that it waits for has another address, or is gone, when the change is saved."""
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    Visitor(app).sign_up(NEW, OTHER_PASSWORD)
    ask(account)
    code = code_for()
    results = []

    def sign_up():
        with get_db() as session:
            user, is_new = store.save_sign_up(session, ADA if which == "old" else NEW, "a hash")
            results.append((user.email, is_new))

    with get_db() as session:
        user = store.lock_user(session, account.id)
        assert store.change_email(session, user, code, NEW)
        thread = threading.Thread(target=sign_up)
        thread.start()
        time.sleep(0.5)
        assert not results
    thread.join(10)
    assert results == ([(ADA, True)] if which == "old" else [(NEW, False)])
    assert user_row(NEW)["id"] == account.id and user_row(NEW)["password_hash"] != "a hash"


def test_cleaning_up_and_a_change_do_not_block_each_other(app, account):
    Visitor(app).sign_up(NEW, OTHER_PASSWORD)
    ask(account)
    code = code_for()
    run_sql("UPDATE users SET created_at = now() - interval '8 days' WHERE email = :new", new=NEW)
    run_sql("UPDATE users SET limit_key = 'user:0', limit_key_until = now() WHERE email = :ada", ada=ADA)
    assert at_once(ready(app, code, "192.0.2.1"), purge) == [302, None]


@pytest.mark.parametrize("path, fields", [
    ("/account/password", {"current_password": GOOD_PASSWORD, "new_password": OTHER_PASSWORD}),
    ("/account/delete", {"password": GOOD_PASSWORD})])
def test_a_notice_goes_to_the_address_that_the_account_has_now(account, monkeypatch, path, fields):
    from backend.accounts import passwords
    check = passwords.is_right

    def check_then_change(*arguments):
        result = check(*arguments)
        run_sql("UPDATE users SET email = :new", new=NEW)
        return result

    monkeypatch.setattr(passwords, "is_right", check_then_change)
    account.post(path, **fields)
    assert mails_to(ADA) == [] and len(mails_to(NEW)) == 1


@pytest.mark.parametrize("what", ["store", "database"])
def test_the_link_page_refuses_when_something_is_down(app, account, visitor, monkeypatch, broken_database, what):
    from limits.errors import StorageError
    from backend.extensions import limiter

    ask(account)
    code, before = code_for(), everything()
    token = visitor.token("/change-email")

    def refuse(*args, **kwargs):
        raise StorageError(ConnectionError("no store"))

    with monkeypatch.context() as patch:
        if what == "store":
            patch.setattr(limiter.limiter, "hit", refuse)
        else:
            import psycopg2
            from backend.community_db.db_connector import engine
            engine.dispose()
            patch.setattr(psycopg2, "connect", lambda *a, **k: (_ for _ in ()).throw(psycopg2.OperationalError("down")))
        answer = visitor.client.post("/change-email", environ_base=visitor.ip,
                                     data={"csrf_token": token, "code": code, "password": GOOD_PASSWORD})
        assert answer.status_code == 503
    assert everything() == before


def test_nothing_secret_is_logged(app, account, visitor, new_account, logs, capfd):
    new_account(BEN, signed_in=False)
    ask(account, BEN)
    ask(account, password="a wrong password")
    ask(account)
    code = code_for()
    complete(visitor, code, "a wrong password")
    complete(visitor, code)
    complete(visitor, code)
    visitor.sign_in(NEW)
    mails_to(ADA)
    text = logs.text + "".join(capfd.readouterr())
    assert f"The email address of account #{account.id} was changed." in text
    for secret in (ADA, NEW, BEN, GOOD_PASSWORD, "a wrong password", code[:10], "example.com"):
        assert secret not in text


# --- Whose limits count -------------------------------------------------------------------------------

def scan_status(visitor):
    return visitor.client.post("/api/v1/scan", json={"url": "http://site.example/"},
                               headers={"X-CSRF-Token": visitor.token("/account")}).status_code


def use_up(account):
    while account.scan().status_code != 429:
        pass


def joined(app, email, ip="198.51.100.20", way="confirm"):
    """Somebody who signs up with this address and confirms it.  Emails and forms are not limited here."""
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    visitor = Visitor(app, ip)
    with get_db() as session:
        from backend.accounts import passwords
        user, is_new = store.save_sign_up(session, email, passwords.hash_password(GOOD_PASSWORD))
        assert is_new
        code = store.new_link(session, user.id, way)
    if way == "confirm":
        assert visitor.confirm(code).status_code == 302
    else:
        assert visitor.reset(code, GOOD_PASSWORD).status_code == 302
        assert visitor.sign_in(email).status_code == 302
    return visitor


def delete(visitor):
    assert visitor.client.post("/account/delete", data={"csrf_token": visitor.token("/account"),
                                                        "password": GOOD_PASSWORD}).status_code == 302


def test_a_change_gives_no_new_allowance(app, account):
    script = account.new_token()
    use_up(account)
    change(app, account)
    assert account.scan().status_code == 429 and script.scan(url="http://site.example/").status_code == 429
    change(app, account, ADA)                               # and back again
    assert account.scan().status_code == 429
    change(app, account, THIRD)
    assert account.scan().status_code == 429


def test_the_limit_for_a_day_goes_along_too(app, make_app, account, monkeypatch):
    account.client = make_app(RATE_LIMIT_PER_DAY="4").test_client()
    from backend.accounts import sessions
    from backend.community_db.db_connector import get_db
    with get_db() as session:
        account.client.set_cookie("tabbas_session", sessions.create(session, account.id))
    assert [account.history().status_code for _ in range(5)] == [200] * 4 + [429]
    change(app, account)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 3600)     # the counts of a minute are over
    assert account.history().status_code == 429
    delete_answer = account.post("/account/delete", password=GOOD_PASSWORD)
    assert delete_answer.status_code == 302
    for number, email in enumerate((NEW, ADA)):
        again = joined(account.client.application, email, f"192.0.2.{number}")
        assert again.get("/api/v1/history").status_code == 429, email


@pytest.mark.parametrize("way", ["confirm", "reset"])
@pytest.mark.parametrize("email", [ADA, NEW])
def test_deleting_and_signing_up_again_gives_no_new_allowance(app, account, email, way):
    use_up(account)
    change(app, account)
    account.post("/account/delete", password=GOOD_PASSWORD)
    again = joined(app, email, way=way)
    assert scan_status(again) == 429
    # No account uses that count any more, so it is theirs for good
    assert user_row(email)["limit_key"] == f"user:{account.id}" and user_row(email)["limit_key_until"] is None


def test_signing_up_with_the_old_address_while_the_account_lives(app, account):
    use_up(account)
    change(app, account)
    second = joined(app, ADA)
    assert scan_status(second) == 429
    assert user_row(ADA)["limit_key_until"] is not None     # shared, but not for good
    assert count_rows("given_up_addresses") == 1
    token = account.new_token()                              # tokens of the first account count here too
    assert token.scan(url="http://site.example/").status_code == 429


@pytest.mark.parametrize("order", [(ADA, NEW, THIRD), (THIRD, NEW, ADA), (NEW, THIRD, ADA)])
def test_a_chain_of_addresses_leads_to_one_allowance(app, account, order):
    use_up(account)
    change(app, account, NEW)
    change(app, account, THIRD)
    account.post("/account/delete", password=GOOD_PASSWORD)
    assert count_rows("given_up_addresses") == 3
    again = [joined(app, email, f"192.0.2.{n}") for n, email in enumerate(order)]
    assert [scan_status(visitor) for visitor in again] == [429] * 3
    rows = [user_row(email) for email in order]
    assert {row["limit_key"] for row in rows} == {f"user:{account.id}"}
    # Only the first may keep it.  The others share it for at most 2 days.
    assert [row["limit_key_until"] is None for row in rows] == [True, False, False]


def test_two_who_confirm_at_once_do_not_both_keep_one_count(app, account):
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    change(app, account)
    account.post("/account/delete", password=GOOD_PASSWORD)
    for email in (ADA, NEW):
        run_sql("INSERT INTO users (email, password_hash) VALUES (:email, 'x')", email=email)

    def confirm(email):
        with get_db() as session:
            store.confirm_user(session, store.lock_user_of(session, email))
            time.sleep(0.3)

    at_once(lambda: confirm(ADA), lambda: confirm(NEW))
    assert sorted(row["free"] for row in run_sql("SELECT limit_key_until IS NULL AS free FROM users")) == [False, True]


def test_deleting_again_and_again_does_not_help(app, account):
    use_up(account)
    account.post("/account/delete", password=GOOD_PASSWORD)
    for number in range(3):
        run_sql("UPDATE given_up_addresses SET expires_at = now() + interval '1 hour'")
        again = joined(app, ADA, f"192.0.2.{number}")
        assert scan_status(again) == 429
        delete(again)
        [row] = run_sql("SELECT limit_key, expires_at > now() + interval '47 hours' AS fresh FROM given_up_addresses")
        assert row == {"limit_key": f"user:{account.id}", "fresh": True}


def test_password_and_address_changes_are_counted_for_the_account_too(app, account):
    for number in range(9):
        assert ask(account, f"p{number}@example.com").status_code == 200
    change(app, account)                                    # the tenth
    assert ask(account, THIRD).status_code == 429
    words = [GOOD_PASSWORD, OTHER_PASSWORD]
    answers = [account.post("/account/password", current_password=words[n % 2],
                            new_password=words[(n + 1) % 2]).status_code for n in range(10)]
    assert answers == [302] * 10
    account.post("/account/delete", password=GOOD_PASSWORD)
    again = joined(app, NEW)
    answer = again.client.post("/account/password", data={
        "csrf_token": again.token("/account"), "current_password": GOOD_PASSWORD, "new_password": OTHER_PASSWORD})
    assert answer.status_code == 429


def test_an_unconfirmed_account_takes_nothing_over(app, account):
    use_up(account)
    account.post("/account/delete", password=GOOD_PASSWORD)
    Visitor(app).sign_up()
    mails_to(ADA)
    assert user_row()["limit_key"] is None and count_rows("given_up_addresses") == 1


def test_the_entry_names_neither_the_address_nor_the_account(app, account):
    import hashlib

    change(app, account)
    [row] = run_sql("SELECT * FROM given_up_addresses")
    assert set(row) == {"id", "address_hash", "limit_key", "expires_at"}
    assert re.fullmatch(r"[0-9a-f]{64}", row["address_hash"]) and ADA not in str(row)
    assert row["address_hash"] != hashlib.sha256(ADA.encode()).hexdigest()


# --- After two days -------------------------------------------------------------------------------------

def two_days_later():
    run_sql("UPDATE given_up_addresses SET expires_at = expires_at - interval '2 days'")
    run_sql("UPDATE users SET limit_key_until = limit_key_until - interval '2 days'")


def test_an_entry_lives_two_days(app, account):
    change(app, account)
    [row] = run_sql("SELECT extract(epoch FROM expires_at - now()) AS left FROM given_up_addresses")
    assert 2 * 86400 - 60 < row["left"] <= 2 * 86400
    run_sql("UPDATE given_up_addresses SET expires_at = expires_at - interval '47 hours'")
    purge()
    assert count_rows("given_up_addresses") == 1


@pytest.mark.parametrize("given_up_by", ["change", "deletion"])
def test_after_two_days_no_trace_of_the_address_is_left(app, account, given_up_by):
    from backend.accounts import store
    from backend.accounts.keyed import keyed_hash

    hashes = {store._hash_of(ADA), keyed_hash("limits", ADA)}
    change(app, account) if given_up_by == "change" else account.post("/account/delete", password=GOOD_PASSWORD)
    mails_to(ADA)
    assert store._hash_of(ADA) in str(everything())
    two_days_later()
    purge()
    left = str(everything())
    assert count_rows("given_up_addresses") == 0
    assert ADA not in left and not any(found in left for found in hashes)


def test_after_two_days_a_new_owner_of_the_address_has_own_limits(app, account):
    use_up(account)
    change(app, account)
    two_days_later()                                        # not cleaned up yet: the entry is ignored all the same
    second = joined(app, ADA)
    assert scan_status(second) == 200 and account.scan().status_code == 429
    assert user_row(ADA)["limit_key"] is None


def test_after_two_days_a_shared_count_is_not_shared_any_more(app, account):
    use_up(account)
    change(app, account)
    second = joined(app, ADA)
    assert scan_status(second) == 429
    two_days_later()
    assert scan_status(second) == 200                       # also before anything is cleaned up
    purge()
    row = user_row(ADA)
    assert row["limit_key"] is None and row["limit_key_until"] is None
    assert scan_status(second) == 200 and account.scan().status_code == 429
    # What it gives up now is its own count, not the one that it shared
    delete(second)
    assert run_sql("SELECT limit_key FROM given_up_addresses") == [{"limit_key": f"user:{row['id']}"}]


def test_cleaning_up_keeps_what_is_still_needed(app, account):
    change(app, account)
    joined(app, ADA)
    before = user_row(ADA)
    purge()
    assert user_row(ADA) == before and count_rows("given_up_addresses") == 1
    account.post("/account/delete", password=GOOD_PASSWORD)
    third = joined(app, NEW)                                # shares with the one on ADA
    assert user_row(NEW)["limit_key_until"] is not None
    delete(third)
    two_days_later()
    purge()
    assert count_rows("given_up_addresses") == 0 and user_row(ADA)["limit_key"] is None
