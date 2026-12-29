"""
backend/accounts/mail.py
========================
Sends the few emails that accounts need.

Production sends them through the mail server in the SMTP_ settings.  Anywhere else nothing
is sent: each email becomes a file in settings.MAIL_FOLDER, which git ignores.

Log lines name the kind of an email and never its address, its text or its link.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import format_datetime, localtime, make_msgid, parseaddr
from urllib.parse import urlsplit

from backend.accounts import background
from backend.utils.logger import get_logger
from config.product import PRODUCT_NAME
from config.settings import settings

log = get_logger(__name__)

TIMEOUT_SECONDS = 10
TRIES = 2

_GOODBYE = f"\n\n{PRODUCT_NAME}\n"


def _link(path: str, code: str) -> str:
    # After a "#", so that browsers send the code to nobody and no server log can hold it
    return f"{settings.site_origin}{path}#{code}"


# --- The emails: (kind, subject, text) ----------------------------------------

def confirm_address(code: str) -> tuple[str, str, str]:
    return "confirm", f"Confirm your email for {PRODUCT_NAME}", (
        f"Someone signed up for {PRODUCT_NAME} with this email address.\n\n"
        "If it was you, open this link and enter the password you chose:\n\n"
        f"{_link('/confirm-email', code)}\n\n"
        "The link works once, for 1 hour. A newer email replaces it.\n\n"
        "If it wasn't you, ignore this email. Without your confirmation, nobody can use the account.")


def has_account_already() -> tuple[str, str, str]:
    return "exists", f"You already have a {PRODUCT_NAME} account", (
        f"Someone tried to sign up for {PRODUCT_NAME} with this email address, or asked for a new "
        "confirmation email. The address already has a confirmed account, and nothing has changed.\n\n"
        f"If it was you, sign in here:\n\n{settings.site_origin}/sign-in\n\n"
        "If you don't remember your password, choose \"Forgot password\" on that page.\n\n"
        "If it wasn't you, you don't need to do anything.")


def reset_password(code: str) -> tuple[str, str, str]:
    return "reset", f"Choose a new {PRODUCT_NAME} password", (
        f"Someone asked for a new password for your {PRODUCT_NAME} account.\n\n"
        "If it was you, open this link to choose one:\n\n"
        f"{_link('/reset-password', code)}\n\n"
        "The link works once, for 1 hour. A newer email replaces it.\n\n"
        "A new password signs you out everywhere and turns off all your API tokens.\n\n"
        "If it wasn't you, ignore this email. Your password stays the same.")


def password_was_reset() -> tuple[str, str, str]:
    return "notice", f"Your {PRODUCT_NAME} password was reset", (
        f"The password of your {PRODUCT_NAME} account was reset with a link from an email.\n\n"
        "You were signed out everywhere, and all your API tokens were turned off. If an app or "
        "script of yours used one, create a new token on your account page.\n\n"
        "If this wasn't you, someone may be able to read your email. Secure your mailbox first, "
        f"then choose a new password:\n\n{settings.site_origin}/forgot-password")


def password_was_changed() -> tuple[str, str, str]:
    return "notice", f"Your {PRODUCT_NAME} password was changed", (
        f"The password of your {PRODUCT_NAME} account was changed on the account page. "
        "Your other devices were signed out. Your API tokens stay as they are.\n\n"
        "If this wasn't you, choose a new password now. That also turns off all API tokens:\n\n"
        f"{settings.site_origin}/forgot-password")


def change_address(code: str) -> tuple[str, str, str]:
    return "change", f"Confirm your new email address for {PRODUCT_NAME}", (
        f"Someone with a {PRODUCT_NAME} account wants to use this email address for it.\n\n"
        "If it was you, open this link, enter the current password of your account and press the "
        "button:\n\n"
        f"{_link('/change-email', code)}\n\n"
        "The link works once, for 1 hour. A newer email replaces it.\n\n"
        "If it wasn't you, ignore this email. Then nothing changes.")


def address_is_taken() -> tuple[str, str, str]:
    return "taken", f"Your {PRODUCT_NAME} address was entered for another account", (
        f"Someone asked to use this email address for another {PRODUCT_NAME} account. It already "
        "belongs to yours, so nothing has changed.\n\n"
        "You don't need to do anything.")


def change_was_asked_for() -> tuple[str, str, str]:
    """The same in every case: it must not tell whether the new address could be used."""
    return "notice", f"Someone asked to change the email address of your {PRODUCT_NAME} account", (
        f"Someone who knows your password asked to change the email address of your {PRODUCT_NAME} "
        "account. Nothing has changed yet.\n\n"
        "If it was you, open the link that we sent to the new address.\n\n"
        "If this wasn't you, choose \"Forgot password\" now:\n\n"
        f"{settings.site_origin}/forgot-password\n\n"
        "Choosing a new password cancels the change, signs everyone out and turns off all API tokens.")


def address_was_changed() -> tuple[str, str, str]:
    """To the old address."""
    return "notice", f"The email address of your {PRODUCT_NAME} account was changed", (
        f"Your {PRODUCT_NAME} account has a new email address. You can't sign in with this one any "
        "more. All other devices were signed out. Your API tokens stay as they are.\n\n"
        "If this wasn't you, someone knows your password and has taken over the account. \"Forgot "
        "password\" no longer works with this address. Secure your mailbox, and choose a new "
        "password everywhere else you used the same one.")


def account_was_deleted() -> tuple[str, str, str]:
    return "notice", f"Your {PRODUCT_NAME} account was deleted", (
        f"Your {PRODUCT_NAME} account was deleted, together with its scans and API tokens. "
        "This can't be undone.\n\n"
        "This is the last email about it.")


# --- Sending ------------------------------------------------------------------

def _sender() -> str:
    return settings.MAIL_FROM or f"{PRODUCT_NAME} <{PRODUCT_NAME.lower()}@localhost>"


def _build(to: str, subject: str, text: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = _sender()
    message["To"] = to
    if [address.addr_spec for address in message["To"].addresses] != [to]:
        raise ValueError("The address would not stay the same in an email.")
    message["Subject"] = subject
    message["Date"] = format_datetime(localtime())
    message["Message-ID"] = make_msgid(domain=parseaddr(_sender())[1].rpartition("@")[2])
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(text + _GOODBYE, cte="7bit")      # a link is never broken into two lines
    return message


def _save(kind: str, message: EmailMessage) -> None:
    folder = settings.MAIL_FOLDER
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / f"{time.time_ns()}-{kind}-{secrets.token_hex(4)}.eml"
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(bytes(message))
    log.info("Email saved, not sent (%s).", kind)


def _own_name() -> str:
    """
    What we call ourselves to the mail server: the host name of the website.

    Without it smtplib looks up the name of this computer before every email.  That can take
    longer than sending, and it tells the mail server an internal name.
    """
    try:
        host = (urlsplit(settings.site_origin).hostname or "").removesuffix(".")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return host.encode("idna").decode("ascii") or "localhost"
        return f"[IPv6:{address}]" if address.version == 6 else f"[{address}]"
    except ValueError:          # not a usable name
        return "localhost"


def _deliver(message: EmailMessage) -> None:
    context, name = ssl.create_default_context(), _own_name()
    if settings.SMTP_SECURITY == "tls":
        server = smtplib.SMTP_SSL(settings.SMTP_HOST, settings.SMTP_PORT, local_hostname=name,
                                  timeout=TIMEOUT_SECONDS, context=context)
    else:
        server = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, local_hostname=name,
                              timeout=TIMEOUT_SECONDS)
    with server:
        if settings.SMTP_SECURITY != "tls":
            server.starttls(context=context)       # raises if the server cannot encrypt
        if settings.SMTP_USER:
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        server.send_message(message)


def _send(to: str, kind: str, subject: str, text: str) -> None:
    message = _build(to, subject, text)
    if not settings.is_production:
        _save(kind, message)
        return
    for left in reversed(range(TRIES)):
        try:
            _deliver(message)
        except (OSError, smtplib.SMTPException) as exc:
            # The text of these errors can hold the address
            log.error("Email not sent (%s): %s%s", kind, type(exc).__name__, ", trying again" if left else "")
        else:
            log.info("Email sent (%s).", kind)
            return


def send(to: str, email: tuple[str, str, str]) -> None:
    """Send one of the emails above, after the request."""
    background.send_later(_send, to, *email)


def send_notice(to: str, email: tuple[str, str, str]) -> None:
    """
    Tell the owner about something that has happened already.  No limit applies, and a
    problem with the email never changes the answer to the request.
    """
    background.send_notice_later(_send, to, *email)
