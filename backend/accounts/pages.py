"""
backend/accounts/pages.py
=========================
The pages for signing up, signing in and looking after an account.

Rules that hold for every form here
-----------------------------------
  * protect_forms() refuses a POST without a valid CSRF token before a handler runs.
  * Limits are counted before a password is checked.  If the store of the limits or the
    database is down, the answer is 503 and nothing happens.
  * Whether an address has an account changes neither the text, the status nor the work done
    before the answer.
"""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable, Optional

from flask import Blueprint, g, redirect, render_template, request, url_for

from backend.accounts import background, cookies, csrf, invitations, jobs, limits, mail, passwords, sessions, store
from backend.accounts.addresses import normalise
from backend.accounts.errors import Unavailable
from backend.api.auth import connect
from backend.community_db.db_connector import get_db, ping_db
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

accounts_bp = Blueprint("accounts", __name__)

MAX_TOKEN_NAME = 100

# Where a sign-in may lead.  Nothing else is ever used as a target.
OWN_PAGES = {"/check": "check_page", "/history": "history_page", "/result": "result",
             "/account": "accounts.account"}

_OLD_FORM = "This page was open for too long. Please try again."
_WRONG_SIGN_IN = "The email or password is wrong, or the email isn't confirmed yet."
_WRONG_CURRENT = "That isn't your current password."
_BAD_EMAIL = "Enter an email address, such as ada@example.com."
_BAD_LINK = ("This link doesn't work any more. It may have been used, replaced by a newer one "
             "or be more than 1 hour old.")
_WRONG_CONFIRM = ("That isn't the password from the latest sign-up with this address. You can set a "
                  "new one with \"Forgot password\", which also confirms your email.")
_WRONG_CONFIRM_INVITED = _WRONG_CONFIRM[:-1] + " if an invitation is reserved for it."
# One text for every reason, so it tells nothing about an invitation or an address
_BAD_INVITATION = ("This invitation doesn't work. It may have been used or cancelled, it may be more than 7 days "
                   "old, or someone may have signed up with it using another address: then it's kept for that address "
                   "for 24 hours. Check it, try again after that time, or ask for a new one.")
# Only somebody who has the link from the email sees these
_ENTER_AGAIN = ("While we test with a small group, that needs an invitation, and none is reserved for your address "
                "now. A reservation ends 24 hours after the first sign-up with it, even if you got a newer email since. "
                "To go on, sign up again with the same address and an invitation that works. It can be the same one, "
                "if it isn't used, cancelled or more than 7 days old.")
_NOT_CONFIRMED = f"Your email address wasn't confirmed. {_ENTER_AGAIN}"
_NOT_RESET = f"Nothing was changed. Your email address isn't confirmed yet. {_ENTER_AGAIN}"
_SAME_EMAIL = "That's already your email address."
_PAUSED = "Your account is paused, so you can't make a token. You can still turn tokens off."
_TOO_MANY_TOKENS = f"You can have {store.MAX_TOKENS} tokens. Turn one off first."


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _wait_text(seconds: int) -> str:
    if seconds < 90:
        return f"{seconds} second{'' if seconds == 1 else 's'}"
    if seconds < 5400:
        return f"{-(-seconds // 60)} minutes"
    return f"{-(-seconds // 3600)} hours"


def _too_many(seconds: int, more: str = "") -> dict[str, str]:
    g.retry_after = seconds
    return {"form": f"Too many tries. Please wait {_wait_text(seconds)}, then try again.{more}"}


def _status_of(errors: dict) -> int:
    if not errors:
        return 200
    if g.get("retry_after"):
        return 429
    return 400 if errors.get("form") == _OLD_FORM else 422


def _page(template: str, errors: Optional[dict] = None, **values: Any):
    errors = errors or {}
    headers = {"Retry-After": str(g.retry_after)} if g.get("retry_after") else {}
    return render_template(template, errors=errors, **values), _status_of(errors), headers


def problem(title: str, text: str, status: int):
    return render_template("problem.html", title=title, text=text, status=status), status


def sign_in_needed(target: str):
    """Send somebody who is not signed in to the sign-in page and back again afterwards."""
    return redirect(url_for("accounts.sign_in", next=target if target in OWN_PAGES else None))


def login_required(view: Callable) -> Callable:
    """Only for pages of signed-in people."""
    @wraps(view)
    def checked(*args, **kwargs):
        if g.get("account_unknown"):
            raise Unavailable("The session could not be checked.")
        if g.account is None:
            return sign_in_needed(request.path if request.method == "GET" else "/account")
        return view(*args, **kwargs)
    return checked


def for_visitors(view: Callable) -> Callable:
    """Somebody who is signed in already does not need this page."""
    @wraps(view)
    def checked(*args, **kwargs):
        if g.account is not None:
            return redirect(url_for("check_page"))
        return view(*args, **kwargs)
    return checked


@accounts_bp.before_request
def protect_forms():
    """A form without a valid token is shown again with a new one, and does nothing."""
    g.old_form = False
    if request.method in csrf.SAFE_METHODS:
        return None
    if g.get("account_unknown"):
        raise Unavailable("The session could not be checked.")
    try:
        connect()       # also refuses while the database has not been updated for accounts
    except Exception as exc:  # noqa: BLE001
        raise Unavailable(f"The database is not ready: {describe_exception(exc)}") from None
    if csrf.is_valid():
        return None
    if g.account is None and "GET" not in request.url_rule.methods:
        return sign_in_needed("/account")       # signed out meanwhile, for example in another tab
    log.info("A form without a valid token was refused.")
    if "GET" in request.url_rule.methods:
        g.old_form = True           # the handler shows its form again, see _old_form()
        return None
    return problem("Please try that again", _OLD_FORM, 400)


def _field(name: str) -> str:
    return request.form.get(name, "")


def _needs_answer() -> bool:
    """True when the form was sent and may be worked on."""
    return request.method == "POST" and not g.old_form


def _old_form() -> dict[str, str]:
    return {"form": _OLD_FORM} if g.old_form else {}


def _sign_in(response, user_id: int, session_id: str, browser_id: str):
    sessions.set_cookie(response, session_id)
    _set_browser(response, browser_id)
    log.info("Account #%d signed in.", user_id)
    return response


def _set_browser(response, browser_id: str) -> None:
    cookies.write(response, cookies.BROWSER, browser_id, int(store.BROWSER_LIFE.total_seconds()))


def _signed_out(response):
    cookies.forget(response, cookies.SESSION)
    return response


# ---------------------------------------------------------------------------
# Signing up, and the emails with a link
# ---------------------------------------------------------------------------

def _check_your_email(kind: str, email: str, work: Callable, *arguments: Any):
    """The same answer for every address.  What really happens comes after it."""
    if not ping_db():
        raise Unavailable("The database cannot be reached.")
    background.later(work, *arguments)
    return render_template("check_email.html", kind=kind, email=email)


@accounts_bp.route("/sign-up", methods=["GET", "POST"])
@for_visitors
def sign_up():
    if invitations.are_needed():
        return _sign_up_with_invitation()
    typed, errors = _field("email").strip(), _old_form()
    if _needs_answer():
        email, password = normalise(typed), _field("password")
        if email is None:
            errors["email"] = _BAD_EMAIL
        if wrong := passwords.problem_with(password, email or ""):
            errors["password"] = wrong
        if not errors:
            if wait := limits.email_request("sign-up"):
                errors = _too_many(wait)
            else:
                return _check_your_email("sign-up", email, jobs.sign_up, email,
                                         passwords.hash_password(password))
    return _page("sign_up.html", errors, email=typed)


def _sign_up_with_invitation():
    """
    The same with an invitation.  Every try counts for the limit, so nobody can go on guessing.

    The answer to an invitation that doesn't work comes before anything looks at the address,
    and reserving one looks at the invitation only.
    """
    typed, code, errors = _field("email").strip(), invitations.code_in(_field("invitation")), _old_form()
    if _needs_answer():
        email, password = normalise(typed), _field("password")
        if not code:
            errors["invitation"] = "Enter your invitation."
        if email is None:
            errors["email"] = _BAD_EMAIL
        if wrong := passwords.problem_with(password, email or ""):
            errors["password"] = wrong
        if not errors:
            if wait := limits.email_request("sign-up"):
                errors = _too_many(wait)
            elif not _reserve(code, email):
                errors["invitation"] = _BAD_INVITATION
            else:
                return _check_your_email("sign-up", email, jobs.sign_up, email,
                                         passwords.hash_password(password))
    return _page("sign_up_invite.html", errors, email=typed, invitation=code)


def _reserve(code: str, email: str) -> bool:
    with get_db() as session:
        return invitations.reserve(session, code, email)


def _ask_for_email(form: str, template: str, work: Callable):
    """A form with only an email address."""
    typed, errors = _field("email").strip(), _old_form()
    if _needs_answer():
        email = normalise(typed)
        if email is None:
            errors["email"] = _BAD_EMAIL
        elif wait := limits.email_request(form):
            errors = _too_many(wait)
        else:
            return _check_your_email(form, email, work, email)
    return _page(template, errors, email=typed)


@accounts_bp.route("/resend-confirmation", methods=["GET", "POST"])
@for_visitors
def resend_confirmation():
    return _ask_for_email("resend", "resend_confirmation.html", jobs.resend_confirmation)


@accounts_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    return _ask_for_email("reset", "forgot_password.html", jobs.forgot_password)


def _owner_of(code: str, purpose: str) -> Optional[store.LinkOwner]:
    with get_db() as session:
        return store.find_link(session, code, purpose)


@accounts_bp.route("/confirm-email", methods=["GET", "POST"])
def confirm_email():
    """
    Opening the link changes nothing: mail scanners open links too.

    The password is asked for because anybody can sign up with somebody else's address.
    The owner's click must not switch on an account with a stranger's password.
    """
    code, errors = _field("code"), _old_form()
    if _needs_answer():
        if wait := limits.link_form("confirm"):
            errors = _too_many(wait)
        elif (owner := _owner_of(code, store.CONFIRM)) is None:
            errors["form"] = _BAD_LINK
        elif wait := limits.link_password(code):
            errors = _too_many(wait)
        elif not passwords.is_right(_field("password"), owner.password_hash):
            errors["password"] = _WRONG_CONFIRM_INVITED if invitations.are_needed() else _WRONG_CONFIRM
        elif response := _confirm(code, owner, errors):
            return response
        else:
            errors.setdefault("form", _BAD_LINK)
    return _page("confirm_email.html", errors, code=code)


def _confirm(code: str, owner: store.LinkOwner, errors: dict[str, str]):
    """The answer, or None if it did not work.  Then nothing has changed, and the link still works."""
    with get_db() as session:
        user = store.lock_user(session, owner.user_id, owner.password_hash)
        if user is None or not store.use_link(session, code, store.CONFIRM, user.id):
            return None
        sessions.end(session, cookies.read(cookies.SESSION))
        store.cancel_links(session, user.id)
        session_id = sessions.create(session, user.id)
        browser_id = store.remember_browser(session, user.id, cookies.read(cookies.BROWSER))
        if not store.confirm_with_invitation(session, user):
            session.rollback()
            errors["form"] = _NOT_CONFIRMED
            return None
    return _sign_in(redirect(url_for("check_page")), owner.user_id, session_id, browser_id)


@accounts_bp.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    code, errors = _field("code"), _old_form()
    if _needs_answer():
        password = _field("password")
        if wait := limits.link_form("reset"):
            errors = _too_many(wait)
        elif (owner := _owner_of(code, store.RESET)) is None:
            errors["form"] = _BAD_LINK
        elif wrong := passwords.problem_with(password, owner.email):
            errors["password"] = wrong
        elif response := _reset(code, owner, passwords.hash_password(password), errors):
            return response
        else:
            errors.setdefault("form", _BAD_LINK)
    return _page("reset_password.html", errors, code=code)


def _reset(code: str, owner: store.LinkOwner, password_hash: str, errors: dict[str, str]):
    """
    The answer, or None if it did not work.

    An account that isn't confirmed can't be used, so without an invitation a new password would
    help nobody.  Then nothing changes and no notice is sent: the password stays, the link too.
    """
    with get_db() as session:
        user = store.lock_user(session, owner.user_id)
        if user is None or not store.use_link(session, code, store.RESET, user.id):
            return None
        store.set_password(session, user, password_hash)
        store.turn_off_all_tokens(session, user.id)
        store.forget_browsers(session, user.id)
        # So that a stranger who keeps guessing cannot keep the owner from signing in now
        browser_id = store.remember_browser(session, user.id, None)
        # The link proves that the address is theirs
        if user.confirmed_at is None and not store.confirm_with_invitation(session, user):
            session.rollback()
            errors["form"] = _NOT_RESET
            return None
        email = user.email
    log.info("The password of account #%d was reset.", owner.user_id)
    mail.send_notice(email, mail.password_was_reset())
    response = _signed_out(redirect(url_for("accounts.sign_in", done="password-reset")))
    _set_browser(response, browser_id)
    return response


# ---------------------------------------------------------------------------
# Signing in and out
# ---------------------------------------------------------------------------

@accounts_bp.route("/sign-in", methods=["GET", "POST"])
@for_visitors
def sign_in():
    typed, errors = _field("email").strip(), _old_form()
    target = request.values.get("next", "")
    target = target if target in OWN_PAGES else ""
    if _needs_answer():
        # An unusable address gets the same treatment as an unknown one
        email = normalise(typed) or ""
        browser_id = cookies.read(cookies.BROWSER)
        with get_db() as session:
            user = store.find_user(session, email)
            is_known = store.is_known_browser(session, user.id if user else None, browser_id)
        if wait := limits.sign_in(email, browser_id if is_known else None):
            errors = _too_many(wait, " Or choose \"Forgot password\" to get in with an email.")
        elif not passwords.is_right(_field("password"), user.password_hash if user else None):
            errors["form"] = _WRONG_SIGN_IN
        elif user.confirmed_at is None or not (started := _start_session(user, browser_id)):
            errors["form"] = _WRONG_SIGN_IN
        else:
            return _sign_in(redirect(url_for(OWN_PAGES.get(target, "check_page"))), user.id, *started)
    done = request.args.get("done", "") if request.method == "GET" else ""
    return _page("sign_in.html", errors, email=typed, next=target,
                 done=done if done in ("password-reset", "account-deleted", "signed-out-everywhere",
                                       "email-changed") else "")


def _start_session(user, browser_id: Optional[str]) -> Optional[tuple[str, str]]:
    """(session id, browser id), or None if the password or the address was changed a moment ago."""
    with get_db() as session:
        locked = store.lock_user(session, user.id, user.password_hash)
        if locked is None or locked.email != user.email:
            return None
        sessions.end(session, cookies.read(cookies.SESSION))
        return (sessions.create(session, user.id),
                store.remember_browser(session, user.id, browser_id))


@accounts_bp.route("/sign-out", methods=["POST"])
def sign_out():
    with get_db() as session:
        sessions.end(session, cookies.read(cookies.SESSION))
    return _signed_out(redirect(url_for("index")))


@accounts_bp.route("/sign-out-everywhere", methods=["POST"])
@login_required
def sign_out_everywhere():
    with get_db() as session:
        store.lock_user(session, g.account.user_id)
        sessions.end_all(session, g.account.user_id)
    return _signed_out(redirect(url_for("accounts.sign_in", done="signed-out-everywhere")))


# ---------------------------------------------------------------------------
# The account page
# ---------------------------------------------------------------------------

def _account_page(errors: Optional[dict] = None, **values: Any):
    with get_db() as session:
        tokens = store.list_tokens(session, g.account.user_id)
    done = request.args.get("done", "") if request.method == "GET" else ""
    return _page("account.html", errors, **{
        "tokens": tokens, "new_token": "", "new_token_name": "", "token_name": "",
        "done": done if done in ("password-changed", "email-changed", "token-off", "scans-deleted") else "", **values})


def _check_password(password: str) -> tuple[Optional[str], Optional[dict]]:
    """
    (hash, None) if this is the password of the signed-in account, otherwise (None, error).
    The error has the key "form" for a limit and "password" for a wrong password.
    """
    if wait := limits.session_password(g.account.session_id):
        return None, _too_many(wait)
    with get_db() as session:
        stored = store.password_hash_of(session, g.account.user_id)
    if not passwords.is_right(password, stored):
        return None, {"password": _WRONG_CURRENT}
    return stored, None


def _lock(session, password_hash: str):
    return store.lock_signed_in(session, g.account.session_id, g.account.user_id, password_hash)


@accounts_bp.route("/account", methods=["GET"])
@login_required
def account():
    return _account_page()


@accounts_bp.route("/account/password", methods=["POST"])
@login_required
def change_password():
    new = _field("new_password")
    if wrong := passwords.problem_with(new, g.account.email):
        return _account_page({"new_password": wrong})
    stored, error = _check_password(_field("current_password"))
    if error:
        return _account_page({"current_password" if name == "password" else name: text
                              for name, text in error.items()})
    if wait := limits.password_change(g.account.limit_key):
        return _account_page(_too_many(wait))
    new_hash = passwords.hash_password(new)
    with get_db() as session:
        user = _lock(session, stored)
        if user is None:
            return sign_in_needed("/account")
        store.set_password(session, user, new_hash, keep_reset=True)
        session_id = sessions.create(session, user.id)
        email = user.email
    mail.send_notice(email, mail.password_was_changed())
    response = redirect(url_for("accounts.account", done="password-changed"))
    sessions.set_cookie(response, session_id)
    return response


@accounts_bp.route("/account/email", methods=["POST"])
@login_required
def ask_for_new_email():
    """
    Ask for another address.  The change is made when the link in the new mailbox is used.

    Whether somebody has the new address already is not told here in any way.
    """
    typed = _field("new_email").strip()
    new = normalise(typed)
    if new is None or new == g.account.email:
        return _account_page({"new_email": _BAD_EMAIL if new is None else _SAME_EMAIL}, new_email=typed)
    stored, error = _check_password(_field("email_password"))
    if error:
        return _account_page({"email_password" if name == "password" else name: text
                              for name, text in error.items()}, new_email=typed)
    if wait := limits.email_change(g.account.limit_key):
        return _account_page(_too_many(wait), new_email=typed)
    with get_db() as session:
        user = _lock(session, stored)
        if user is None:
            return sign_in_needed("/account")
        email = user.email
    answer = _check_your_email("change", new, jobs.change_email, g.account.user_id,
                               g.account.session_id, stored, email, new)
    mail.send_notice(email, mail.change_was_asked_for())        # always, and always the same
    return answer


@accounts_bp.route("/change-email", methods=["GET", "POST"])
def change_email():
    """
    Opening the link changes nothing, as in confirm_email().

    The password is asked for because the email may have gone to a stranger's mailbox.
    """
    code, errors = _field("code"), _old_form()
    if _needs_answer():
        if wait := limits.link_form("change"):
            errors = _too_many(wait)
        elif (owner := _owner_of(code, store.CHANGE)) is None:
            errors["form"] = _BAD_LINK
        elif wait := limits.link_password(code):
            errors = _too_many(wait)
        elif not passwords.is_right(_field("password"), owner.password_hash):
            errors["password"] = _WRONG_CURRENT
        elif response := _change_email(code, owner):
            return response
        else:
            errors["form"] = _BAD_LINK
    return _page("change_email.html", errors, code=code)


def _change_email(code: str, owner: store.LinkOwner):
    session_id = None
    with get_db() as session:
        user = store.lock_user(session, owner.user_id, owner.password_hash)
        if user is None:
            return None
        old_email = user.email
        is_signed_in = (g.account is not None and g.account.user_id == user.id
                        and sessions.is_open(session, g.account.session_id, user.id))
        if not store.change_email(session, user, code, owner.new_email):
            return None
        if is_signed_in:
            session_id = sessions.create(session, user.id)
    log.info("The email address of account #%d was changed.", owner.user_id)
    mail.send_notice(old_email, mail.address_was_changed())
    if session_id:
        response = redirect(url_for("accounts.account", done="email-changed"))
        sessions.set_cookie(response, session_id)
        return response
    if g.account is not None and g.account.user_id != owner.user_id:
        return problem("Your email address was changed", "Sign in with the new address from now on.", 200)
    return _signed_out(redirect(url_for("accounts.sign_in", done="email-changed")))


def _token_name_problem(name: str) -> Optional[str]:
    if not name:
        return "Give the token a name, such as the app that will use it."
    if len(name) > MAX_TOKEN_NAME:
        return f"Use at most {MAX_TOKEN_NAME} characters."
    if not name.isprintable():
        return "Use only letters, numbers and ordinary signs."
    return None


@accounts_bp.route("/account/tokens", methods=["POST"])
@login_required
def create_token():
    name = _field("name").strip()
    if g.account.is_paused:
        return _account_page({"form": _PAUSED}, token_name=name)
    if wrong := _token_name_problem(name):
        return _account_page({"token_name": wrong}, token_name=name)
    stored, error = _check_password(_field("password"))
    if error:
        return _account_page({"token_password" if key == "password" else key: text
                              for key, text in error.items()}, token_name=name)
    with get_db() as session:
        user = _lock(session, stored)
        if user is None:
            return sign_in_needed("/account")
        if user.paused_at is not None:          # a moment ago
            return _account_page({"form": _PAUSED}, token_name=name)
        made = store.add_token(session, g.account.user_id, name)
    if made is None:
        return _account_page({"token_name": _TOO_MANY_TOKENS}, token_name=name)
    return _account_page(new_token=made[1], new_token_name=name)


@accounts_bp.route("/account/tokens/<int:token_id>/turn-off", methods=["POST"])
@login_required
def turn_off_token(token_id: int):
    with get_db() as session:
        # Larger numbers do not fit into the column
        found = token_id < 2 ** 31 and store.turn_off_token(session, g.account.user_id, token_id)
    if not found:
        return problem("Token not found", "It may be turned off already.", 404)
    return redirect(url_for("accounts.account", done="token-off"))


@accounts_bp.route("/account/delete-scans", methods=["GET", "POST"])
@login_required
def delete_scans():
    errors = _old_form()
    if _needs_answer():
        stored, errors = _check_password(_field("password"))
        if not errors:
            with get_db() as session:
                if _lock(session, stored) is None:
                    return sign_in_needed("/account")
                store.delete_scans(session, g.account.user_id)
            return redirect(url_for("accounts.account", done="scans-deleted"))
    return _page("delete_scans.html", errors)


@accounts_bp.route("/account/delete", methods=["GET", "POST"])
@login_required
def delete_account():
    errors = _old_form()
    if _needs_answer():
        stored, errors = _check_password(_field("password"))
        if not errors:
            with get_db() as session:
                user = _lock(session, stored)
                if user is None:
                    return sign_in_needed("/account")
                email = user.email
                store.delete_user(session, user)
            log.info("Account #%d was deleted.", g.account.user_id)
            mail.send_notice(email, mail.account_was_deleted())
            response = _signed_out(redirect(url_for("accounts.sign_in", done="account-deleted")))
            cookies.forget(response, cookies.BROWSER)
            return response
    return _page("delete_account.html", errors)
