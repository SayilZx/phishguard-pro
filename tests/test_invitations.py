"""Signing up while that needs an invitation, and what an admin does with invitations."""

import re
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.accounts_help import ADA, BEN, OTHER_PASSWORD, Visitor, last_code, same_page, subjects, user_row
from tests.admin_help import REASON, entries
from tests.conftest import GOOD_PASSWORD, count_rows, mails_to, run_sql

NEEDS_ONE = "wasn&#39;t confirmed"
NOTHING = "Nothing was changed. Your email address isn&#39;t confirmed yet."


@pytest.fixture
def invite(app, monkeypatch):
    """Turns invitations on.  invite() makes one and returns (number, code)."""
    from backend.accounts import invitations
    from backend.community_db.db_connector import get_db
    from config.settings import settings

    monkeypatch.setattr(settings, "SIGN_UP", "invite")

    def make():
        with get_db() as session:
            return invitations.create(session)

    return make


def ask(visitor, code, email=ADA, password=GOOD_PASSWORD):
    return visitor.send("/sign-up", invitation=code, email=email, password=password)


def text_of(answer):
    return answer.get_data(as_text=True)


def row(number):
    return run_sql("SELECT * FROM invitations WHERE id = :id", id=number)[0]


def state(number):
    from admin import lookups
    from backend.community_db.db_connector import get_db

    with get_db() as session:
        return lookups.invitation(session, number)["state"]


def is_confirmed(email=ADA):
    return bool(user_row(email) and user_row(email)["confirmed_at"])


# --- The setting -------------------------------------------------------------

@pytest.mark.parametrize("environment, value, result", [
    ("production", None, "invite"), ("", "", "invite"), ("staging", "  ", "invite"), ("development", None, "open"),
    ("testing", "", "open"), ("production", "open", "open"), ("development", " Invite ", "invite")])
def test_who_may_sign_up(monkeypatch, environment, value, result):
    from config.settings import Settings

    monkeypatch.setenv("FLASK_ENV", environment)
    monkeypatch.delenv("SIGN_UP")
    if value is not None:
        monkeypatch.setenv("SIGN_UP", value)
    assert Settings().SIGN_UP == result


def test_open_sign_up_asks_for_nothing(app):
    page = text_of(Visitor(app).get("/sign-up"))
    assert "nvitation" not in page
    Visitor(app).sign_up()
    assert subjects() and count_rows("invitations") == 0


# --- The whole way -----------------------------------------------------------

def test_with_an_invitation(app, invite):
    number, code = invite()
    ada = Visitor(app)
    assert ask(ada, code).status_code == 200
    assert state(number) == "reserved" and ADA not in str(row(number)) and code not in str(row(number))
    answer = ada.confirm(last_code())
    assert (answer.status_code, answer.location) == (302, "/check") and ada.is_signed_in
    assert state(number) == "used" and row(number)["reserved_hash"] is None
    assert "doesn&#39;t work" in text_of(ask(Visitor(app), code, BEN))
    assert user_row(BEN) is None


def test_the_whole_link_works_too(app, invite):
    number, code = invite()
    assert ask(Visitor(app), f" https://tabbas.example.com/sign-up#{code}\n").status_code == 200
    assert state(number) == "reserved"


def test_an_invitation_that_does_not_work_has_one_answer(app, invite, new_account):
    """Whatever is wrong with it, and whether or not the address has an account."""
    new_account(BEN, signed_in=False)
    codes = {name: invite() for name in ("used", "cancelled", "expired", "reserved")}
    run_sql("UPDATE invitations SET used_at = now() WHERE id = :id", id=codes["used"][0])
    run_sql("UPDATE invitations SET cancelled_at = now() WHERE id = :id", id=codes["cancelled"][0])
    run_sql("UPDATE invitations SET expires_at = now() WHERE id = :id", id=codes["expired"][0])
    ask(Visitor(app), codes["reserved"][1], "cleo@example.com")
    mails_to("cleo@example.com")
    answers = set()
    for index, code in enumerate([*(code for _, code in codes.values()), "x" * 43, "ä\x00"]):
        for email in (ADA, BEN):
            answer = ask(Visitor(app, f"198.51.100.{index + 10}"), code, email)
            text = re.sub(r'name="csrf_token" value="[^"]*"', "", text_of(answer))
            text = re.sub(r'(name="invitation"[^>]*) value="[^"]*"', r"\1", text)
            answers.add((answer.status_code, text.replace(email, "ADDRESS")))
    assert len(answers) == 1 and next(iter(answers))[0] == 422
    assert not mails_to(ADA) and not mails_to(BEN) and user_row() is None


def test_answer_does_not_tell_whether_there_is_an_account(app, invite, new_account):
    new_account(BEN, signed_in=False)
    first, second = invite(), invite()
    known, unknown = ask(Visitor(app), first[1], BEN), ask(Visitor(app), second[1], ADA)
    assert same_page(known, BEN) == same_page(unknown, ADA) and known.status_code == 200
    assert subjects(BEN) == ["You already have a Tabbas account"]
    # Somebody who tries another address learns nothing either: both are taken for a day
    assert (state(first[0]), state(second[0])) == ("reserved", "reserved")
    for code in (first[1], second[1]):
        assert ask(Visitor(app), code, "cleo@example.com").status_code == 422


def test_nothing_looks_at_the_address_before_the_answer(app, invite, new_account, monkeypatch):
    """The same statements for an address with an account and for one without."""
    from sqlalchemy import event
    from backend.accounts import background
    from backend.community_db.db_connector import engine

    new_account(BEN, signed_in=False)
    monkeypatch.setattr(background, "later", lambda work, *arguments: None)
    seen, statements = [], []
    listen = lambda conn, cursor, statement, *rest: statements.append(statement)     # noqa: E731
    event.listen(engine, "before_cursor_execute", listen)
    try:
        for code in (None, "x" * 43):
            for email in (ADA, BEN):
                visitor, given = Visitor(app), code or invite()[1]
                token = visitor.token("/sign-up")
                statements.clear()
                visitor.client.post("/sign-up", data={"csrf_token": token, "invitation": given, "email": email,
                                                      "password": GOOD_PASSWORD})
                seen.append(list(statements))
    finally:
        event.remove(engine, "before_cursor_execute", listen)
    assert seen[0] == seen[1] and seen[2] == seen[3]
    assert not [statement for statement in seen[0] + seen[2] if "users" in statement]


def test_mistakes_in_other_fields_reserve_nothing(app, invite):
    number, code = invite()
    for fields in ({"email": "ada"}, {"password": "short"}):
        answer = ask(Visitor(app), code, **fields)
        assert answer.status_code == 422 and code in text_of(answer)        # it is still in the form
    assert "Enter your invitation." in text_of(ask(Visitor(app), " "))
    assert state(number) == "open"


def test_guesses_are_counted(app, invite):
    _, code = invite()
    visitor = Visitor(app)
    assert [ask(visitor, "x" * 43).status_code for _ in range(10)] == [422] * 10
    assert ask(visitor, code).status_code == 429        # also with the right one


def test_no_guesses_without_the_store_of_the_limits(app, invite, monkeypatch):
    from limits.errors import StorageError
    from backend.accounts import limits

    def broken(*_):
        raise StorageError(ConnectionError())

    number, code = invite()
    monkeypatch.setattr(limits, "_count", broken)
    assert ask(Visitor(app), code).status_code == 503
    assert state(number) == "open"


# --- Reserving and confirming ------------------------------------------------

def test_signing_up_again_with_the_same_address(app, invite):
    number, code = invite()
    ask(Visitor(app), code)
    first = last_code()
    assert ask(Visitor(app), code, password=OTHER_PASSWORD).status_code == 200
    assert Visitor(app).confirm(first, OTHER_PASSWORD).status_code == 422       # the newer link replaced it
    assert Visitor(app).confirm(last_code(), OTHER_PASSWORD).status_code == 302
    assert state(number) == "used"


def test_a_reservation_ends_after_a_day(app, invite):
    number, code = invite()
    ask(Visitor(app), code)
    link = last_code()
    [life] = run_sql("SELECT extract(epoch FROM reserved_until - now()) / 3600 AS hours,"
                     " extract(epoch FROM expires_at - created_at) / 86400 AS days FROM invitations")
    assert 23.9 < life["hours"] <= 24 and life["days"] == 7
    run_sql("UPDATE invitations SET reserved_until = now()")
    answer = Visitor(app).confirm(link)
    assert answer.status_code == 422 and NEEDS_ONE in text_of(answer) and not is_confirmed()
    assert state(number) == "open"
    assert ask(Visitor(app), code, BEN).status_code == 200                      # free for somebody else
    assert Visitor(app).confirm(link).status_code == 422 and not is_confirmed()


def test_signing_up_again_does_not_start_the_day_anew(app, invite):
    """At most 24 hours for each reservation.  The email is sent again all the same."""
    number, code = invite()
    ask(Visitor(app), code)
    mails_to(ADA)
    run_sql("UPDATE invitations SET reserved_until = now() + interval '30 minutes'")
    ends = row(number)["reserved_until"]
    assert ask(Visitor(app), code).status_code == 200
    link = last_code()
    assert len(mails_to(ADA)) == 2 and row(number)["reserved_until"] == ends
    run_sql("UPDATE invitations SET reserved_until = now()")        # before the hour of the link is over
    answer = text_of(Visitor(app).confirm(link))
    assert NEEDS_ONE in answer and "It can be the same one" in answer
    assert ask(Visitor(app), code).status_code == 200               # and that is true: a new day begins
    assert run_sql("SELECT reserved_until > now() + interval '23 hours' AS new FROM invitations") == [{"new": True}]
    assert Visitor(app).confirm(last_code()).status_code == 302 and is_confirmed()


def test_a_wrong_address_keeps_the_invitation_and_people_are_told(app, invite, monkeypatch):
    from config.settings import settings

    _, code = invite()
    page = text_of(ask(Visitor(app), code, "adaa@example.com"))
    assert 'id="wrong-address"' in page and "for 24 hours" in page
    refused = ask(Visitor(app), code)
    assert refused.status_code == 422 and "24 hours" in text_of(refused)
    for form in (Visitor(app).forgot(), Visitor(app).send("/resend-confirmation", email=ADA)):
        assert "nvitation" not in text_of(form).partition("<main")[2].partition("</main")[0]
    monkeypatch.setattr(settings, "SIGN_UP", "open")
    assert "wrong-address" not in text_of(Visitor(app).sign_up(BEN))


@pytest.mark.parametrize("with_reset", [False, True])
def test_confirming_in_the_open_time_uses_a_reservation_up(app, invite, monkeypatch, with_reset):
    """Otherwise invite, open, invite again would give two accounts for one invitation."""
    from config.settings import settings

    number, code = invite()
    ask(Visitor(app), code)
    link = last_code()
    monkeypatch.setattr(settings, "SIGN_UP", "open")
    if with_reset:
        Visitor(app).forgot()
        answer = Visitor(app).reset(last_code(subject="Choose"))
    else:
        answer = Visitor(app).confirm(link)
    assert answer.status_code == 302 and is_confirmed() and state(number) == "used"
    monkeypatch.setattr(settings, "SIGN_UP", "invite")
    assert ask(Visitor(app), code, BEN).status_code == 422


@pytest.mark.parametrize("trouble", ["none", "cancelled", "no table"])
def test_confirming_in_the_open_time_never_fails_because_of_invitations(app, invite, monkeypatch, trouble):
    from config.settings import settings

    number, code = invite()
    ask(Visitor(app), code)
    link = last_code()
    monkeypatch.setattr(settings, "SIGN_UP", "open")
    if trouble == "none":
        run_sql("DELETE FROM invitations")
    elif trouble == "cancelled":
        run_sql("UPDATE invitations SET cancelled_at = now()")
    else:
        run_sql("ALTER TABLE invitations RENAME TO invitations_gone")
    try:
        visitor = Visitor(app)
        assert visitor.confirm(link).status_code == 302
        assert is_confirmed() and visitor.is_signed_in and count_rows("user_sessions") == 1
    finally:
        if trouble == "no table":
            run_sql("ALTER TABLE invitations_gone RENAME TO invitations")


def test_forgot_password_is_not_promised_to_confirm(app, invite, monkeypatch):
    from config.settings import settings

    _, code = invite()
    ask(Visitor(app), code)
    link = last_code()
    page = text_of(Visitor(app).confirm(link, OTHER_PASSWORD))
    assert "which also confirms your email." not in page and "That confirms your email too." not in page
    assert page.count("if an invitation is reserved for it") == 2
    monkeypatch.setattr(settings, "SIGN_UP", "open")
    page = text_of(Visitor(app).confirm(link, OTHER_PASSWORD))
    assert "which also confirms your email." in page and "That confirms your email too." in page
    assert "nvitation" not in page


def test_an_invitation_may_end_between_sign_up_and_confirmation(app, invite):
    number, code = invite()
    ask(Visitor(app), code)
    run_sql("UPDATE invitations SET expires_at = now() - interval '1 minute'")
    assert Visitor(app).confirm(last_code()).status_code == 302
    assert state(number) == "used"


def test_a_failed_confirmation_uses_nothing_up(app, invite):
    """The link in the email still works once there is an invitation."""
    number, code = invite()
    ask(Visitor(app), code)
    link = last_code()
    run_sql("UPDATE invitations SET cancelled_at = now()")
    visitor = Visitor(app)
    answer = visitor.confirm(link)
    assert NEEDS_ONE in text_of(answer) and not visitor.is_signed_in
    assert not answer.headers.getlist("Set-Cookie") or "tabbas_session" not in str(answer.headers)
    assert count_rows("user_sessions") == count_rows("known_browsers") == 0
    run_sql("UPDATE invitations SET cancelled_at = NULL")
    assert visitor.confirm(link).status_code == 302 and is_confirmed()


def test_a_wrong_password_hears_nothing_about_invitations(app, invite):
    _, code = invite()
    ask(Visitor(app), code)
    run_sql("UPDATE invitations SET cancelled_at = now()")
    assert NEEDS_ONE not in text_of(Visitor(app).confirm(last_code(), OTHER_PASSWORD))
    assert NEEDS_ONE not in text_of(Visitor(app).confirm("x" * 43))


def test_of_several_invitations_one_is_used(app, invite):
    numbers = [invite() for _ in range(3)]
    for _, code in numbers:
        ask(Visitor(app), code)
    assert Visitor(app).confirm(last_code()).status_code == 302
    assert sorted(state(number) for number, _ in numbers) == ["reserved", "reserved", "used"]


def test_an_account_from_the_open_time_needs_one_too(app, invite, monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "SIGN_UP", "open")
    Visitor(app).sign_up()
    link = last_code()
    monkeypatch.setattr(settings, "SIGN_UP", "invite")
    assert NEEDS_ONE in text_of(Visitor(app).confirm(link)) and not is_confirmed()
    Visitor(app).send("/resend-confirmation", email=ADA)
    assert NEEDS_ONE in text_of(Visitor(app).confirm(last_code())) and not is_confirmed()
    ask(Visitor(app), invite()[1])
    assert Visitor(app).confirm(last_code()).status_code == 302


def test_reset_confirms_only_with_an_invitation(app, invite):
    number, code = invite()
    ask(Visitor(app), code)
    Visitor(app).forgot()
    link = last_code(subject="Choose")
    before = user_row()
    run_sql("UPDATE invitations SET reserved_until = now()")
    mails = len(mails_to(ADA))
    answer = Visitor(app).reset(link)
    assert answer.status_code == 422 and NOTHING in text_of(answer)
    assert user_row() == before and len(mails_to(ADA)) == mails         # no password, no notice
    assert ask(Visitor(app), code).status_code == 200
    assert "done=password-reset" in Visitor(app).reset(link).location
    assert is_confirmed() and state(number) == "used"
    assert Visitor(app).sign_in(password=OTHER_PASSWORD).status_code == 302


def test_asking_for_a_reset_tells_strangers_nothing(app, invite, new_account):
    new_account(BEN, signed_in=False)
    ask(Visitor(app), invite()[1])
    mails_to(ADA)
    run_sql("UPDATE invitations SET cancelled_at = now()")
    pages = {same_page(Visitor(app).forgot(email), email) for email in (ADA, BEN, "nobody@example.com")}
    assert len(pages) == 1
    assert NOTHING not in text_of(Visitor(app).reset("x" * 43))


def test_accounts_that_are_confirmed_need_nothing(app, invite, account):
    Visitor(app).forgot(account.email)
    assert Visitor(app).reset(last_code(account.email, "Choose")).status_code == 302
    assert Visitor(app).sign_in(account.email, OTHER_PASSWORD).status_code == 302
    assert count_rows("invitations") == 0


def test_a_new_address_needs_none_and_the_old_one_does(app, invite, new_account):
    """Changing the address works as before, and it confirms nobody who isn't confirmed."""
    account = new_account(BEN)
    _, code = invite()
    ask(Visitor(app), code)                              # an unconfirmed account holds the new address
    mails_to(ADA)
    account.post("/account/email", new_email=ADA, email_password=account.password)
    link = last_code(ADA, "new email address")
    answer = account.post("/change-email", code=link, password=account.password)
    assert answer.status_code == 302, text_of(answer)
    assert [user["email"] for user in run_sql("SELECT email FROM users")] == [ADA]
    assert run_sql("SELECT used_at FROM invitations") == [{"used_at": None}]
    assert ask(Visitor(app), "x" * 43, BEN).status_code == 422


def test_after_deleting_an_account_a_new_invitation_is_needed(app, invite):
    _, code = invite()
    ada = Visitor(app)
    ask(ada, code)
    ada.confirm(last_code())
    run_sql("DELETE FROM users")
    assert ask(Visitor(app), code).status_code == 422
    assert ask(Visitor(app), invite()[1]).status_code == 200


# --- At the same moment ------------------------------------------------------

def at_once(works):
    """Run these together.  Returns their results."""
    barrier = threading.Barrier(len(works))

    def run(work):
        barrier.wait(5)
        return work()

    with ThreadPoolExecutor(len(works)) as pool:
        return [future.result(20) for future in [pool.submit(run, work) for work in works]]


def test_two_people_with_one_invitation(app, invite):
    """Exactly one gets it at sign-up, and only that one can confirm."""
    for turn in range(3):
        number, code = invite()
        people = [f"person{turn}{index}@example.com" for index in range(5)]
        visitors = [Visitor(app, f"203.0.113.{turn * 10 + index}") for index in range(5)]
        tokens = [visitor.token("/sign-up") for visitor in visitors]
        answers = at_once([lambda v=v, t=t, e=e: v.client.post("/sign-up", environ_base=v.ip, data={
            "csrf_token": t, "invitation": code, "email": e, "password": GOOD_PASSWORD}).status_code
            for v, t, e in zip(visitors, tokens, people)])
        assert sorted(answers) == [200, 422, 422, 422, 422]
        winner = people[answers.index(200)]
        assert [bool(mails_to(person)) for person in people] == [person == winner for person in people]
        assert visitors[0].confirm(last_code(winner)).status_code == 302
        assert state(number) == "used"


def test_one_reservation_confirms_one_account(app, invite):
    """Two accounts could only share a reservation if the same row were used twice."""
    from backend.accounts import invitations
    from backend.community_db.db_connector import get_db

    _, code = invite()
    with get_db() as session:
        assert invitations.reserve(session, code, ADA)

    def use():
        with get_db() as session:
            return invitations.use(session, ADA)

    assert sorted(at_once([use] * 6)) == [False] * 5 + [True]


def test_cancelling_while_somebody_confirms(app, invite):
    """Either the account is confirmed and the invitation used, or neither."""
    from backend.accounts import invitations
    from backend.community_db.db_connector import get_db

    for turn in range(6):
        email = f"person{turn}@example.com"
        number, code = invite()
        visitor = Visitor(app, f"203.0.113.{turn + 1}")
        ask(visitor, code, email)
        link, token = last_code(email), visitor.token("/confirm-email")

        def cancel():
            with get_db() as session:
                return invitations.cancel(session, number)

        def confirm():
            return visitor.client.post("/confirm-email", environ_base=visitor.ip, data={
                "csrf_token": token, "code": link, "password": GOOD_PASSWORD}).status_code

        cancelled, status = at_once([cancel, confirm])
        assert (cancelled, status, is_confirmed(email), state(number)) in (
            (True, 422, False, "cancelled"), (False, 302, True, "used"))


def test_the_next_invitation_is_taken_when_one_is_being_cancelled(app, invite):
    from backend.accounts import invitations
    from backend.community_db.db_connector import get_db

    (first, code), (second, other) = invite(), invite()
    with get_db() as session:
        assert invitations.reserve(session, code, ADA) and invitations.reserve(session, other, ADA)

    def use():
        with get_db() as session:
            return invitations.use(session, ADA)

    with ThreadPoolExecutor(1) as pool:
        with get_db() as session:
            invitations.cancel(session, first)
            waiting = pool.submit(use)
            threading.Event().wait(0.2)
            assert not waiting.done()
        assert waiting.result(10) is True
    assert (state(first), state(second)) == ("cancelled", "used")


# --- Cleaning up -------------------------------------------------------------

def test_clean_up_forgets_addresses_and_keeps_the_rows(app, invite):
    from backend.accounts import store
    from backend.community_db.db_connector import get_db

    over, now, used = [invite()[0] for _ in range(3)]
    run_sql("UPDATE invitations SET reserved_hash = 'x', reserved_until = now() + interval '1 hour'")
    run_sql("UPDATE invitations SET reserved_until = now() WHERE id = :id", id=over)
    run_sql("UPDATE invitations SET used_at = now() WHERE id = :id", id=used)
    with get_db() as session:
        store.purge(session)
    assert [row(number)["reserved_hash"] for number in (over, now, used)] == [None, "x", None]
    assert count_rows("invitations") == 3


# --- Words for visitors ------------------------------------------------------

def test_pages_tell_visitors_about_invitations(app, invite, account, make_app):
    from config.settings import settings

    visitor = Visitor(app)
    page = text_of(visitor.get("/sign-up"))
    assert "small group" in page and "without an account" in page.lower() and "mailto:" not in page
    for path in ("/", "/sign-in", "/about"):
        page = text_of(visitor.get(path))
        assert "Create an account" not in page and "Use an invitation" in page
    assert "nvitation" not in text_of(account.client.get("/"))              # they have an account
    application = make_app(CONTACT_EMAIL="hello@example.com", SIGN_UP="invite")
    assert settings.SIGN_UP == "invite"
    assert "mailto:hello@example.com" in text_of(application.test_client().get("/sign-up")).split('id="no-invitation"')[1]


# --- The admin site ----------------------------------------------------------

def new_link(answer):
    return re.search(r'id="new-link-value"[^>]*>([^<]+)</textarea>', answer.text).group(1)


def test_admin_makes_one_and_somebody_uses_it(app, admin, invite, logs, capfd):
    answer = admin.post("/invitations", reason=REASON, code=admin.code())
    link = new_link(answer)
    assert re.fullmatch(r"http://localhost/sign-up#[\w-]{43}", link)
    [entry] = entries("invite-create")
    number = entry["target_id"]
    assert (entry["target_type"], entry["reason"], entry["detail"]) == ("invitation", REASON, None)
    code = link.partition("#")[2]
    pages = [admin.get(path).text for path in ("/invitations", f"/invitations/{number}", "/log")]
    printed = capfd.readouterr()
    for text in (*pages, str(run_sql("SELECT * FROM invitations")), str(entries()), logs.text, *printed):
        assert code not in text
    assert ask(Visitor(app), link).status_code == 200
    page = admin.get("/invitations").text
    assert "Reserved" in page and ADA not in page and row(number)["reserved_hash"] not in page
    assert Visitor(app).confirm(last_code()).status_code == 302
    refused = admin.post(f"/invitations/{number}/cancel", reason=REASON, code=admin.code())
    assert refused.status_code == 422 and "used already" in refused.text and not entries("invite-cancel")
    assert ADA not in admin.get(f"/invitations/{number}").text


def test_admin_cancels_one(app, admin, invite):
    number, code = invite()
    ask(Visitor(app), code)
    link = last_code()
    answer = admin.post(f"/invitations/{number}/cancel", reason=REASON, code=admin.code())
    assert answer.headers["Location"] == f"/invitations/{number}?done=invitation-cancelled"
    assert state(number) == "cancelled" and row(number)["reserved_hash"] is None
    [entry] = entries("invite-cancel")
    assert (entry["target_type"], entry["target_id"]) == ("invitation", number)
    assert Visitor(app).confirm(link).status_code == 422 and not is_confirmed()
    again = admin.post(f"/invitations/{number}/cancel", reason=REASON, code=admin.code())
    assert "cancelled already" in again.text and len(entries("invite-cancel")) == 1


@pytest.mark.parametrize("path", ["/invitations/999999", "/invitations/99999999999"])
def test_invitations_that_do_not_exist(admin, path):
    assert admin.get(path).status_code == 404
    assert admin.post(f"{path}/cancel", reason=REASON, code=admin.code()).status_code == 404


def test_admin_sees_whether_they_are_needed(admin, monkeypatch):
    from config.settings import settings

    assert "Everybody can sign up" in admin.get("/invitations").text
    monkeypatch.setattr(settings, "SIGN_UP", "invite")
    assert "needs an invitation at the moment" in admin.get("/invitations").text
