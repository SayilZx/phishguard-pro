"""
admin/pages.py
==============
The pages of the admin site.

Everything is private unless it is listed in PUBLIC, so a new route needs a session by
default.  guard() runs before every one of them: session, protection of the log, form token.
Whatever changes something goes through changes.run().
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from flask import Blueprint, abort, g, redirect, render_template, request
from sqlalchemy import and_, delete, func, literal, select, update

from admin import changes, forms, health, lookups, sessions, tries
from admin.changes import ACTIONS, Entry, Refused, SessionOver, wait_text
from admin.names import clean_name
from backend import corrections
from backend.accounts import invitations as invites
from backend.accounts import mail, store
from backend.accounts import sessions as user_sessions
from backend.accounts.addresses import normalise
from backend.community_db import feedback
from backend.community_db.db_connector import get_db
from backend.community_db.models import APIConsumer, Invitation, PhishingReport, SiteCorrection, User, UserSession
from backend.community_db.queries import create_api_consumer, lock_links
from backend.extensions import client_ip
from backend.utils.logger import get_logger
from config.settings import settings

log = get_logger(__name__)

pages_bp = Blueprint("admin", __name__)

PUBLIC = frozenset({"static", "admin.sign_in"})
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# The same numbers as in backend/api/routes.py, which would load the models of the public app
STANDARD_CHECKS = 10            # a minute
DAY_CHECKS = 100
MAX_CHECKS_PER_MINUTE = 100
MAX_KEY_LIMIT = 1000
# Every check asks outside services about a site and is stored
MAX_DAY_CHECKS = 1000           # of an account
MAX_KEY_DAY_CHECKS = 5000
MAX_NAME, MAX_NOTE = 100, 200

OLD_FORM = ("This page was open for too long, or the form came from somewhere else. Open the page again and "
            "try once more.")
WRONG_SIGN_IN = "The name, the password or the code is wrong, or the code was used already."
OTHER_ACCOUNT = ("Nothing was changed. The form was for another account than the one that is open now. "
                 "You may have opened it in a second tab.")
NOTHING_NEW = "Nothing was changed: that is the limit already."
NO_CODE = "Enter the 6 digits from your authenticator app."


# ---------------------------------------------------------------------------
# Before every request
# ---------------------------------------------------------------------------

def problem(title: str, text: str, status: int):
    return render_template("problem.html", title=title, text=text, status=status), status


def to(address: str, done: str = ""):
    return redirect(f"{address}?done={done}" if done else address, code=303)


def sign_in_again():
    """For a session that is over.  Somebody who had none gets no message about it."""
    response = to("/sign-in", "session-ended" if forms.read_cookie(forms.SESSION) else "")
    forms.forget_cookie(response, forms.SESSION)
    return response


def guard():
    """before_request hook of the app.  A route that does not exist is answered with 404 as usual."""
    g.admin = None
    if request.endpoint is None or request.endpoint == "static":
        return None
    is_public = request.endpoint in PUBLIC
    if not is_public:
        with get_db() as session:
            g.admin = sessions.find(session, forms.read_cookie(forms.SESSION))
            if g.admin is not None:
                changes.need_log(session)
        if g.admin is None:
            return sign_in_again()
    if request.method in SAFE_METHODS:
        return None
    if not forms.is_from_here():
        log.warning("A form from another website was refused.")
        return problem("This form was refused", "Your browser says that it came from another website. "
                       "Nothing was changed.", 403)
    g.old_form = not forms.has_token()
    if g.old_form and not is_public:
        log.info("A form without a valid token was refused.")
        return problem("Please try that again", OLD_FORM + " Nothing was changed.", 400)
    return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _page(template: str, errors: Optional[dict] = None, status: Optional[int] = None, **values: Any):
    errors, headers = errors or {}, {}
    if wait := g.get("retry_after"):
        headers["Retry-After"], status = str(wait), 429
    done = request.args.get("done", "") if request.method == "GET" else ""
    known = _DONE.get(template, ())
    return (render_template(template, errors=errors, done=done if done in known else "",
                            **{"typed": {}, **values}),
            status or (422 if errors else 200), headers)


_DONE = {
    "sign_in.html": ("signed-out", "session-ended"),
    "users.html": ("account-deleted",),
    "account.html": ("paused", "unpaused", "signed-out-everywhere", "token-off", "limit-saved",
                     "day-limit-saved"),
    "key.html": ("limit-saved", "day-limit-saved", "key-off"),
    "reports.html": ("report-removed",),
    "report.html": ("report-reviewed",),
    "corrections.html": ("correction-made",),
    "correction.html": ("correction-ended",),
    "invitation.html": ("invitation-cancelled",),
}


class Form:
    """What was typed into one form.  Names on the page start with the name of the form."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.errors: dict[str, str] = {}
        self.typed: dict[str, str] = {}
        self.code: Optional[str] = None

    def wrong(self, name: str, text: Optional[str]) -> None:
        if text:
            self.errors[f"{self.name}_{name}"] = text

    def text(self, name: str) -> str:
        value = forms.field(name)
        self.typed[f"{self.name}_{name}"] = value
        return value

    def reason(self, searched: str = "") -> str:
        value = self.text("reason")
        self.wrong("reason", forms.reason_problem(value, searched))
        return value

    def number(self, name: str, maximum: int) -> Optional[int]:
        value, wrong = forms.number(self.text(name), maximum)
        self.wrong(name, wrong)
        return value

    def line(self, name: str, maximum: int) -> str:
        value = self.text(name)
        if len(value) > maximum:
            self.wrong(name, f"Use at most {maximum} characters.")
        elif not value.isprintable():
            self.wrong(name, "Use only letters, numbers and ordinary signs, in one line.")
        return value

    def fresh_code(self) -> None:
        self.code = forms.field("code")
        if not self.code:
            self.wrong("code", NO_CODE)

    def run(self, prepare: changes.Prepare) -> bool:
        """True if there was no mistake and the change was made."""
        if not self.errors:
            self.errors = changes.run(prepare, self.code, f"{self.name}_code")
        return not self.errors


# ---------------------------------------------------------------------------
# Signing in and out
# ---------------------------------------------------------------------------

@pages_bp.route("/sign-in", methods=["GET", "POST"])
def sign_in():
    typed, old_session = forms.field("name") if request.method == "POST" else "", forms.read_cookie(forms.SESSION)
    if request.method != "POST":
        with get_db() as session:
            is_signed_in = sessions.find(session, old_session) is not None
        return to("/") if is_signed_in else _page("sign_in.html")
    values = {"typed": {"name": typed}}
    if g.old_form:
        return _page("sign_in.html", {"form": OLD_FORM}, 400, **values)
    # A name that cannot exist is counted and answered as one that does not
    name = clean_name(typed) or ""
    if wait := tries.sign_in(name.lower()):
        log.warning("Too many tries to sign in from %s", client_ip())
        g.retry_after = wait
        return _page("sign_in.html", {"form": f"Too many tries. Please wait {wait_text(wait)}, then try again."},
                     **values)
    session_id = changes.sign_in(name.lower(), request.form.get("password", ""), forms.field("code"), old_session)
    if session_id is None:
        return _page("sign_in.html", {"form": WRONG_SIGN_IN}, 401, **values)
    response = to("/")
    forms.write_cookie(response, forms.SESSION, session_id)
    forms.forget_cookie(response, forms.FORM)
    return response


@pages_bp.route("/sign-out", methods=["POST"])
def sign_out():
    changes.sign_out(g.admin.session_id, g.admin.id)
    response = to("/sign-in", "signed-out")
    forms.forget_cookie(response, forms.SESSION)
    return response


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------

@pages_bp.route("/")
def overview():
    days = 30 if request.args.get("days") == "30" else 7
    with get_db() as session:
        values = lookups.overview(session, days)
    return _page("overview.html", days=days, health=health.read_health(), **values)


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------

@pages_bp.route("/users", methods=["GET", "POST"])
def users():
    form = Form("search")
    if request.method == "POST":
        email = normalise(form.text("email"))
        if email is None:
            form.wrong("email", "Enter the whole email address, such as ada@example.com.")
        reason, found = form.reason(form.typed["search_email"]), []

        def prepare(session, me):
            user_id = session.scalar(select(User.id).where(User.email == email))

            def change():
                sessions.open_account(session, me, user_id)
                found.append(user_id)
                return Entry("search-none" if user_id is None else "search",
                             None if user_id is None else "account", user_id, reason=reason)
            return change

        if form.run(prepare):
            if found[0] is not None:
                return to("/account")
            form.wrong("email", "No account has this address.")
    return _page("users.html", form.errors, typed=form.typed)


def _account_page(form: Optional[Form] = None):
    with get_db() as session:
        me = sessions.find(session, g.admin.session_id)
        shown = lookups.person(session, me.open_user_id) if me else None
        if shown is None:
            return to("/users")
        tokens = lookups.tokens(session, shown["id"])
    return _page("account.html", form.errors if form else None, typed=form.typed if form else {},
                 person=shown, tokens=tokens, standard_checks=STANDARD_CHECKS,
                 max_checks_per_minute=MAX_CHECKS_PER_MINUTE, day_checks=DAY_CHECKS, max_day_checks=MAX_DAY_CHECKS)


@pages_bp.route("/account")
def account():
    """The account that was found with a search.  Its number is never taken from the address."""
    return _account_page()


def _change_account(form: Form, make: Callable, done: str):
    """
    ``make(session, user)`` checks the change and returns what makes it, or raises Refused.
    The account of the form must be the one that is open: a second tab may have opened another.
    """
    sent = forms.field("account")

    def prepare(session, me):
        if me.open_user_id is None:
            raise Refused(form="The account isn't open any more. Search for it again.")
        if sent != str(me.open_user_id):
            raise Refused(form=OTHER_ACCOUNT)
        user = store.lock_user(session, me.open_user_id)
        if user is None:
            raise Refused(form="The account doesn't exist any more.")
        if wrong := forms.reason_problem(form.typed[f"{form.name}_reason"], user.email):
            raise Refused(**{f"{form.name}_reason": wrong})
        return make(session, user)

    if g.admin.open_user_id is not None and sent != str(g.admin.open_user_id):
        form.errors = {"form": OTHER_ACCOUNT}       # says more than a mistake in another field
    if not form.run(prepare):
        return _account_page(form)
    return to("/users" if done == "account-deleted" else "/account", done)


@pages_bp.route("/account/pause", methods=["POST"])
def pause():
    form = Form("pause")
    reason = form.reason()

    def make(session, user):
        if user.paused_at is not None:
            raise Refused(form="Nothing was changed: the account is paused already.")

        def change():
            user.paused_at = func.now()
            session.flush()
            return Entry("pause", "account", user.id, reason=reason)
        return change
    return _change_account(form, make, "paused")


@pages_bp.route("/account/unpause", methods=["POST"])
def unpause():
    form = Form("unpause")
    reason = form.reason()

    def make(session, user):
        if user.paused_at is None:
            raise Refused(form="Nothing was changed: the account isn't paused.")

        def change():
            user.paused_at = None
            session.flush()
            return Entry("unpause", "account", user.id, reason=reason)
        return change
    return _change_account(form, make, "unpaused")


@pages_bp.route("/account/sign-out-everywhere", methods=["POST"])
def sign_out_everywhere():
    form = Form("signout")
    reason = form.reason()

    def make(session, user):
        def change():
            open_now = session.scalar(select(func.count(UserSession.id)).where(UserSession.user_id == user.id))
            user_sessions.end_all(session, user.id)
            return Entry("sign-out-all", "account", user.id, f"sessions ended: {open_now}", reason)
        return change
    return _change_account(form, make, "signed-out-everywhere")


@pages_bp.route("/account/tokens/turn-off", methods=["POST"])
def turn_off_token():
    form = Form("token")
    token_id, _ = forms.number(form.text("token"), lookups.MAX_ID)
    if token_id is None:
        form.wrong("token", "Choose a token.")
    reason = form.reason()

    def make(session, user):
        def change():
            if not store.turn_off_token(session, user.id, token_id):
                raise Refused(token_token="This account has no such token, or it is turned off already.")
            return Entry("token-off", "account", user.id, f"token {token_id}", reason)
        return change
    return _change_account(form, make, "token-off")


def _limit_text(limit: Optional[int]) -> str:
    return "standard" if limit is None else str(limit)


@pages_bp.route("/account/limit", methods=["POST"])
def account_limit():
    form = Form("limit")
    limit = form.number("checks_per_minute", MAX_CHECKS_PER_MINUTE)
    reason = form.reason()
    form.fresh_code()

    def make(session, user):
        old = user.checks_per_minute
        if limit == old:
            raise Refused(form=NOTHING_NEW)

        def change():
            user.checks_per_minute = limit
            session.flush()
            return Entry("account-limit", "account", user.id, f"{_limit_text(old)} to {_limit_text(limit)}", reason)
        return change
    return _change_account(form, make, "limit-saved")


@pages_bp.route("/account/day-limit", methods=["POST"])
def account_day_limit():
    """The limit counts under its amount, so after a change the count of today starts anew."""
    form = Form("day")
    limit = form.number("checks_per_day", MAX_DAY_CHECKS)
    reason = form.reason()
    form.fresh_code()

    def make(session, user):
        old = user.checks_per_day
        if limit == old:
            raise Refused(form=NOTHING_NEW)

        def change():
            user.checks_per_day = limit
            session.flush()
            return Entry("account-day-limit", "account", user.id, f"{_limit_text(old)} to {_limit_text(limit)}", reason)
        return change
    return _change_account(form, make, "day-limit-saved")


@pages_bp.route("/account/delete", methods=["POST"])
def delete_account():
    form, emails = Form("delete"), []
    reason = form.reason()
    form.fresh_code()
    if forms.field("sure") != "yes":
        form.wrong("sure", "Tick this box to delete the account.")

    def make(session, user):
        user_id, email = user.id, user.email

        def change():
            store.delete_user(session, user)
            emails.append(email)
            return Entry("account-delete", "account", user_id, reason=reason)
        return change
    response = _change_account(form, make, "account-deleted")
    if emails and not form.errors:
        mail.send_notice(emails[0], mail.account_was_deleted())      # after the commit
    return response


# ---------------------------------------------------------------------------
# Keys of organisations
# ---------------------------------------------------------------------------

_KEY_LIMITS = {"max_limit": MAX_KEY_LIMIT, "day_checks": DAY_CHECKS, "max_day_checks": MAX_KEY_DAY_CHECKS}


def _keys_page(form: Optional[Form] = None, **values: Any):
    page = forms.page_number()
    with get_db() as session:
        found, has_next = lookups.keys(session, page)
    return _page("keys.html", form.errors if form else None, **{
        "typed": form.typed if form else {}, "keys": found, "page": page, "has_next": has_next,
        "standard_limit": settings.RATE_LIMIT_PER_MINUTE, "new_key": "", "new_key_name": "", "new_key_id": None,
        **_KEY_LIMITS, **values})


@pages_bp.route("/keys", methods=["GET", "POST"])
def keys():
    if request.method != "POST":
        return _keys_page()
    form, made = Form("new"), []
    name = form.line("name", MAX_NAME)
    if not name:
        form.wrong("name", "Enter the name of the organisation.")
    note = form.line("contact_note", MAX_NOTE)
    limit = form.number("limit", MAX_KEY_LIMIT)
    day_limit = form.number("day_limit", MAX_KEY_DAY_CHECKS)
    reason = form.reason()
    form.fresh_code()

    def prepare(session, me):
        def change():
            consumer, raw = create_api_consumer(session, org_name=name, rate_limit_rpm=limit, checks_per_day=day_limit)
            consumer.contact_note = note or None
            session.flush()
            made.append((raw, consumer.id))
            return Entry("key-create", "key", consumer.id,
                         f"limit {_limit_text(limit)}, a day {_limit_text(day_limit)}", reason)
        return change

    if not form.run(prepare):
        return _keys_page(form)
    [(raw, key_id)] = made
    return _keys_page(new_key=raw, new_key_name=name, new_key_id=key_id)


def _key_page(key_id: int, form: Optional[Form] = None):
    with get_db() as session:
        found = lookups.key(session, key_id)
    if found is None:
        abort(404)
    return _page("key.html", form.errors if form else None, typed=form.typed if form else {}, key=found,
                 standard_limit=settings.RATE_LIMIT_PER_MINUTE, **_KEY_LIMITS)


@pages_bp.route("/keys/<int:key_id>")
def key(key_id: int):
    return _key_page(key_id)


def _change_key(key_id: int, form: Form, make: Callable, done: str):
    if key_id > lookups.MAX_ID:
        abort(404)

    def prepare(session, me):
        # The token of an account is not a key: it belongs to that person
        row = session.scalars(select(APIConsumer).where(APIConsumer.id == key_id, APIConsumer.user_id.is_(None))
                              .with_for_update()).first()
        if row is None:
            raise Refused(form="This key doesn't exist.")
        if not row.is_active:
            raise Refused(form="Nothing was changed: the key is turned off already.")
        return make(session, row)

    if not form.run(prepare):
        return _key_page(key_id, form)
    return to(f"/keys/{key_id}", done)


@pages_bp.route("/keys/<int:key_id>/limit", methods=["POST"])
def key_limit(key_id: int):
    form = Form("limit")
    limit = form.number("limit", MAX_KEY_LIMIT)
    reason = form.reason()
    form.fresh_code()

    def make(session, row):
        old = row.rate_limit_rpm
        if limit == old:
            raise Refused(form=NOTHING_NEW)

        def change():
            row.rate_limit_rpm = limit
            session.flush()
            return Entry("key-limit", "key", key_id, f"{_limit_text(old)} to {_limit_text(limit)}", reason)
        return change
    return _change_key(key_id, form, make, "limit-saved")


@pages_bp.route("/keys/<int:key_id>/day-limit", methods=["POST"])
def key_day_limit(key_id: int):
    form = Form("day")
    limit = form.number("day_limit", MAX_KEY_DAY_CHECKS)
    reason = form.reason()
    form.fresh_code()

    def make(session, row):
        old = row.checks_per_day
        if limit == old:
            raise Refused(form=NOTHING_NEW)

        def change():
            row.checks_per_day = limit
            session.flush()
            return Entry("key-day-limit", "key", key_id, f"{_limit_text(old)} to {_limit_text(limit)}", reason)
        return change
    return _change_key(key_id, form, make, "day-limit-saved")


@pages_bp.route("/keys/<int:key_id>/turn-off", methods=["POST"])
def turn_off_key(key_id: int):
    form = Form("off")
    reason = form.reason()

    def make(session, row):
        def change():
            row.is_active = False
            session.flush()
            return Entry("key-off", "key", key_id, reason=reason)
        return change
    return _change_key(key_id, form, make, "key-off")


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

@pages_bp.route("/reports")
def reports():
    page = forms.page_number()
    with get_db() as session:
        found, has_next = lookups.reports(session, page)
    return _page("reports.html", reports=found, page=page, has_next=has_next)


def _report_page(kind: str, report_id: int, form: Optional[Form] = None):
    with get_db() as session:
        found = lookups.report(session, kind, report_id)
    if found is None:
        abort(404)
    return _page("report.html", form.errors if form else None, typed=form.typed if form else {}, report=found)


@pages_bp.route("/reports/<int:report_id>", defaults={"kind": "phishing"})
@pages_bp.route("/reports/genuine/<int:report_id>", defaults={"kind": "genuine"})
def report(kind: str, report_id: int):
    return _report_page(kind, report_id)


# What the log calls a report of each kind
_TARGETS = {"phishing": "report", "genuine": "genuine"}


LEAVE_OUT_SITE = "Leave out the site and the page. The log keeps this for good."


def _change_report(kind: str, report_id: int, form: Form, make: Callable, done: str):
    """``make(session, url)`` gets the link, locked with both of its rows.  It is None for some old reports."""
    if report_id > lookups.MAX_ID:
        abort(404)
    table = lookups.REPORTS[kind]

    def prepare(session, me):
        gone = Refused(form="This report doesn't exist any more.")
        found = session.execute(select(table.url).where(table.id == report_id)).first()
        if found is None:
            raise gone
        if found.url:
            # As feedback.py: the lock on the link first and its rows second.  A new answer
            # about the link waits.
            lock_links(session, found.url)
        if session.scalar(select(table.id).where(table.id == report_id).with_for_update()) is None:
            raise gone
        address = lookups.report(session, kind, report_id)["address"]
        if address and forms.names_site(form.typed[f"{form.name}_reason"], address):
            raise Refused(**{f"{form.name}_reason": LEAVE_OUT_SITE})
        return make(session, found.url)

    if not form.run(prepare):
        return _report_page(kind, report_id, form)
    return to("/reports" if done == "report-removed" else _href(kind, report_id), done)


def _href(kind: str, report_id: int) -> str:
    return f"/reports/{'genuine/' if kind == 'genuine' else ''}{report_id}"


@pages_bp.route("/reports/<int:report_id>/reviewed", methods=["POST"], defaults={"kind": "phishing"})
@pages_bp.route("/reports/genuine/<int:report_id>/reviewed", methods=["POST"], defaults={"kind": "genuine"})
def review_report(kind: str, report_id: int):
    """Only a note that somebody looked at it.  It changes no result."""
    form = Form("reviewed")
    reason = form.reason()

    def make(session, url):
        if not lookups.report(session, kind, report_id)["is_new"]:
            raise Refused(form="Nothing was changed: it is reviewed already, and nobody answered since.")

        def change():
            for name, table in lookups.REPORTS.items():
                here = table.url == url if url else and_(table.id == report_id, literal(name == kind))
                session.execute(update(table).where(here)
                                .values(reviewed_at=func.clock_timestamp(), updated_at=table.updated_at)
                                .execution_options(synchronize_session=False))
            return Entry("feedback-reviewed", _TARGETS[kind], report_id, reason=reason)
        return change
    return _change_report(kind, report_id, form, make, "report-reviewed")


@pages_bp.route("/reports/<int:report_id>/remove", methods=["POST"], defaults={"kind": "phishing"})
@pages_bp.route("/reports/genuine/<int:report_id>/remove", methods=["POST"], defaults={"kind": "genuine"})
def remove_report(kind: str, report_id: int):
    form = Form("remove")
    reason = form.reason()

    def make(session, url):
        said = lookups.report(session, kind, report_id)

        def change():
            if url:
                feedback.remove_link(session, url)
            else:
                session.execute(delete(PhishingReport).where(PhishingReport.id == report_id)
                                .execution_options(synchronize_session=False))
            return Entry("report-remove", _TARGETS[kind], report_id,
                         f"phishing: {said['said_phishing']}, genuine: {said['said_genuine']}", reason)
        return change
    return _change_report(kind, report_id, form, make, "report-removed")


# ---------------------------------------------------------------------------
# Corrections
# ---------------------------------------------------------------------------

def _reported_address() -> str:
    """The address of a report that this page was opened from, for the form."""
    for name, kind in (("report", "phishing"), ("genuine", "genuine")):
        report_id, _ = forms.number(request.args.get(name, ""), lookups.MAX_ID)
        if report_id is not None:
            with get_db() as session:
                found = lookups.report(session, kind, report_id)
            return corrections.as_typed(found["address"]) if found and found["address"] else ""
    return ""


def _corrections_page(form: Optional[Form] = None):
    page = forms.page_number()
    with get_db() as session:
        found, has_next = lookups.corrections(session, page)
    return _page("corrections.html", form.errors if form else None,
                 typed=form.typed if form else {"new_address": _reported_address()},
                 corrections=found, page=page, has_next=has_next, reviewed_days=corrections.REVIEWED_DAYS)


@pages_bp.route("/corrections", methods=["GET", "POST"])
def all_corrections():
    if request.method != "POST":
        return _corrections_page()
    form, address = Form("new"), None
    kind = form.text("kind")
    if kind not in corrections.KINDS:
        form.wrong("kind", "Choose one.")
    try:
        address = corrections.read_address(form.text("address"))
        if kind in corrections.KINDS:
            corrections.check(kind, address)
    except corrections.Wrong as wrong:
        form.wrong("address", str(wrong))
    reason = form.reason()
    if address and forms.names_site(reason, address.text):
        form.wrong("reason", LEAVE_OUT_SITE)
    form.fresh_code()

    def prepare(session, me):
        try:
            corrections.need_room(session, kind, address)
        except corrections.Wrong as wrong:
            raise Refused(new_address=str(wrong)) from None

        def change():
            row = corrections.make(session, kind, address)
            return Entry("correction-make", "correction", row.id, kind, reason)
        return change

    return to("/corrections", "correction-made") if form.run(prepare) else _corrections_page(form)


def _correction_page(correction_id: int, form: Optional[Form] = None):
    with get_db() as session:
        found = lookups.correction(session, correction_id)
    if found is None:
        abort(404)
    return _page("correction.html", form.errors if form else None, typed=form.typed if form else {}, correction=found)


@pages_bp.route("/corrections/<int:correction_id>")
def correction(correction_id: int):
    return _correction_page(correction_id)


@pages_bp.route("/corrections/<int:correction_id>/end", methods=["POST"])
def end_correction(correction_id: int):
    if correction_id > lookups.MAX_ID:
        abort(404)
    form = Form("end")
    reason = form.reason()
    form.fresh_code()

    def prepare(session, me):
        row = session.scalars(select(SiteCorrection).where(SiteCorrection.id == correction_id).with_for_update()).first()
        if row is None:
            raise Refused(form="This correction doesn't exist.")
        if forms.names_site(reason, corrections.written(row.host, row.path)):
            raise Refused(end_reason=LEAVE_OUT_SITE)
        has_ended = Refused(form="Nothing was changed: it has ended already.")
        if lookups.correction(session, correction_id)["state"] != "active":
            raise has_ended

        def change():
            if not corrections.end(session, correction_id):
                raise has_ended
            return Entry("correction-end", "correction", correction_id, row.kind, reason)
        return change

    return to(f"/corrections/{correction_id}", "correction-ended") if form.run(prepare) else (
        _correction_page(correction_id, form))


# ---------------------------------------------------------------------------
# Invitations
# ---------------------------------------------------------------------------

def _invitations_page(form: Optional[Form] = None, **values: Any):
    page = forms.page_number()
    with get_db() as session:
        found, has_next = lookups.invitations(session, page)
    return _page("invitations.html", form.errors if form else None, **{
        "typed": form.typed if form else {}, "invitations": found, "page": page, "has_next": has_next,
        "is_needed": invites.are_needed(), "days": invites.LIFE.days, "new_link": "", "new_id": None, **values})


@pages_bp.route("/invitations", methods=["GET", "POST"])
def invitations():
    if request.method != "POST":
        return _invitations_page()
    form, made = Form("new"), []
    reason = form.reason()
    form.fresh_code()

    def prepare(session, me):
        def change():
            made.append(invites.create(session))
            return Entry("invite-create", "invitation", made[0][0], None, reason)
        return change

    if not form.run(prepare):
        return _invitations_page(form)
    [(invitation_id, code)] = made
    return _invitations_page(new_link=invites.link(code), new_id=invitation_id)


def _invitation_page(invitation_id: int, form: Optional[Form] = None):
    with get_db() as session:
        found = lookups.invitation(session, invitation_id)
    if found is None:
        abort(404)
    return _page("invitation.html", form.errors if form else None, typed=form.typed if form else {}, invitation=found)


@pages_bp.route("/invitations/<int:invitation_id>")
def invitation(invitation_id: int):
    return _invitation_page(invitation_id)


@pages_bp.route("/invitations/<int:invitation_id>/cancel", methods=["POST"])
def cancel_invitation(invitation_id: int):
    if invitation_id > lookups.MAX_ID:
        abort(404)
    form = Form("cancel")
    reason = form.reason()
    form.fresh_code()

    def prepare(session, me):
        # The lock makes somebody who is just confirming wait, or this wait for them
        row = session.scalars(select(Invitation).where(Invitation.id == invitation_id).with_for_update()).first()
        if row is None:
            raise Refused(form="This invitation doesn't exist.")
        if row.used_at is not None:
            raise Refused(form="Nothing was changed: it was used already.")
        if row.cancelled_at is not None:
            raise Refused(form="Nothing was changed: it is cancelled already.")

        def change():
            invites.cancel(session, invitation_id)
            return Entry("invite-cancel", "invitation", invitation_id, None, reason)
        return change

    return to(f"/invitations/{invitation_id}", "invitation-cancelled") if form.run(prepare) else (
        _invitation_page(invitation_id, form))


# ---------------------------------------------------------------------------
# The log
# ---------------------------------------------------------------------------

@pages_bp.route("/log")
def action_log():
    page = forms.page_number()
    with get_db() as session:
        found, has_next = lookups.entries(session, page)
    return _page("log.html", entries=found, page=page, has_next=has_next, actions=ACTIONS)


__all__ = ["pages_bp", "guard", "problem", "sign_in_again", "SessionOver"]
