"""Emails, and that nothing secret reaches the log."""

import os
import re
import smtplib
import socket
import stat
import subprocess
from pathlib import Path

import pytest

from tests.accounts_help import ADA, OTHER_PASSWORD, Visitor, last_code
from tests.conftest import GOOD_PASSWORD, PROJECT_ROOT, mails_to, saved_mails
from tests.test_config import SAFE_PRODUCTION


def test_emails_are_saved_privately_outside_production(app):
    Visitor(app).sign_up()
    [mail] = mails_to(ADA)
    assert mail["From"] == "Tabbas <tabbas@localhost>"
    text = mail.get_content()
    [line] = [line for line in text.splitlines() if "#" in line]
    assert line.startswith("http://localhost/confirm-email#")           # whole, on one line
    [path] = saved_mails()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert re.fullmatch(r"\d+-confirm-[0-9a-f]{8}\.eml", path.name)      # no address in the name


def test_git_ignores_the_folder_for_emails():
    folder = PROJECT_ROOT / "dev_emails" / "x.eml"
    assert subprocess.run(["git", "check-ignore", "-q", str(folder)], cwd=PROJECT_ROOT).returncode == 0
    from config.settings import Settings
    os.environ["MAIL_FOLDER"], old = "", os.environ["MAIL_FOLDER"]
    try:
        assert Settings().MAIL_FOLDER == PROJECT_ROOT / "dev_emails"
    finally:
        os.environ["MAIL_FOLDER"] = old


class FakeServer:
    """Stands in for smtplib.SMTP and records what was asked of it."""

    calls: list = []
    fail = None

    def __init__(self, host, port, timeout=None, context=None, local_hostname=None):
        self.calls.append(("connect", host, port, bool(context)))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context):
        assert context.check_hostname
        self.calls.append(("starttls",))

    def login(self, user, password):
        self.calls.append(("login", user, password))

    def send_message(self, message):
        if self.fail:
            raise self.fail
        self.calls.append(("send", message["To"]))


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(FakeServer, "calls", [])
    monkeypatch.setattr(smtplib, "SMTP", FakeServer)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeServer)
    return FakeServer


@pytest.mark.parametrize("security", ["starttls", "tls"])
def test_production_sends_with_encryption(make_app, server, security):
    from backend.accounts import background, mail

    make_app(**SAFE_PRODUCTION, SMTP_SECURITY=security, SMTP_USER="tabbas", SMTP_PASSWORD="mail-secret")
    mail.send(ADA, mail.password_was_changed())
    background.wait_until_idle()
    steps = [call[0] for call in server.calls]
    assert steps == ["connect", *(["starttls"] if security == "starttls" else []), "login", "send"]
    assert server.calls[0][3] is (security == "tls")
    assert saved_mails() == []


@pytest.fixture
def greetings(monkeypatch):
    """The real classes of smtplib without a network, and no way to look up this computer's name."""
    names = []

    def no_lookup(*_):
        raise AssertionError("The name of this computer was looked up.")

    def without_network(kind):
        class Quiet(kind):
            def connect(self, *_, **__):
                return 220, b""

            def starttls(self, **_):
                pass

            def send_message(self, message):
                names.append((self.local_hostname, message["Message-ID"].rpartition("@")[2]))
        return Quiet

    for name in ("SMTP", "SMTP_SSL"):
        monkeypatch.setattr(smtplib, name, without_network(getattr(smtplib, name)))
    for name in ("getfqdn", "gethostname", "gethostbyname"):
        monkeypatch.setattr(socket, name, no_lookup)
    return names


@pytest.mark.parametrize("security", ["starttls", "tls"])
def test_mail_server_is_greeted_with_the_name_of_the_site(make_app, greetings, security):
    """Every kind goes this way, also the notice of a deletion that the admin site sends."""
    from backend.accounts import background, mail

    make_app(**{**SAFE_PRODUCTION, "SITE_URL": "https://Tabbas.example.com:8443"}, SMTP_SECURITY=security)
    mail.send(ADA, mail.confirm_address("code"))
    mail.send_notice(ADA, mail.account_was_deleted())
    background.wait_until_idle()
    assert greetings == [("tabbas.example.com", "example.com>")] * 2


@pytest.mark.parametrize("address, name", [
    ("https://tabbas.example", "tabbas.example"), ("https://tabbas.example.", "tabbas.example"),
    ("http://192.0.2.7:8080", "[192.0.2.7]"), ("https://[2001:DB8::1]:8443", "[IPv6:2001:db8::1]"),
    ("https://xn--bcher-kva.example", "xn--bcher-kva.example"), ("https://bücher.example", "xn--bcher-kva.example"),
    ("", "[127.0.0.1]"), ("https://", "localhost"), ("https://[zz]", "localhost"), ("https://a..b", "localhost"),
    ("https://" + "a" * 70 + ".example", "localhost")])
def test_name_for_the_greeting(app, monkeypatch, address, name):
    from backend.accounts import mail
    from config.settings import settings

    monkeypatch.setattr(settings, "SITE_URL", address)
    assert mail._own_name() == name


def test_failed_email_is_tried_twice_and_logged_without_the_address(make_app, server, logs, monkeypatch):
    from backend.accounts import background, mail

    make_app(**SAFE_PRODUCTION)
    monkeypatch.setattr(FakeServer, "fail", smtplib.SMTPRecipientsRefused({ADA: (550, b"no")}))
    mail.send(ADA, mail.confirm_address("the-secret-code"))
    background.wait_until_idle()
    assert [call[0] for call in server.calls].count("connect") == 2
    assert "SMTPRecipientsRefused" in logs.text
    assert ADA not in logs.text and "the-secret-code" not in logs.text


def test_settings_do_not_show_the_mail_password(monkeypatch):
    from config.settings import Settings

    monkeypatch.setenv("SMTP_PASSWORD", "mail-secret")
    assert "mail-secret" not in repr(Settings())


def test_nothing_secret_is_logged(app, logs, capfd):
    """The whole life of an account, with every log level switched on."""
    ada = Visitor(app)
    secrets = [GOOD_PASSWORD, OTHER_PASSWORD, ADA, "a wrong password"]
    ada.sign_up()
    secrets.append(last_code())
    ada.confirm(secrets[-1], "a wrong password")
    ada.confirm(secrets[-1])
    secrets.append(ada.client.get_cookie("tabbas_session").value)
    csrf = ada.token("/account")
    page = ada.client.post("/account/tokens", data={"csrf_token": csrf, "name": "x", "password": GOOD_PASSWORD})
    import re
    secrets += [csrf, re.search(r'id="new-token-value"[^>]*value="([\w-]{43})"', page.text).group(1)]
    ada.client.get("/api/v1/history", headers={"Authorization": f"Bearer {secrets[-1]}"})
    ada.client.post("/sign-out", data={"csrf_token": csrf})
    ada.sign_in(password="a wrong password")
    ada.forgot()
    secrets.append(last_code(subject="new"))
    ada.reset(secrets[-1])
    ada.sign_in(password=OTHER_PASSWORD)
    secrets += [ada.client.get_cookie(name).value for name in ("tabbas_session", "tabbas_browser")]
    ada.client.post("/account/delete", data={"csrf_token": ada.token("/account"), "password": OTHER_PASSWORD})
    mails_to(ADA)
    printed = capfd.readouterr()
    text = logs.text + printed.out + printed.err
    assert "DEBUG" in text and "signed in" in text and "was deleted" in text
    for secret in secrets:
        assert secret not in text
        if secret not in (GOOD_PASSWORD, OTHER_PASSWORD, "a wrong password", ADA):
            assert secret[:10] not in text


def test_common_password_list_is_the_recorded_one():
    import hashlib
    import re

    folder = PROJECT_ROOT / "backend" / "accounts" / "common_passwords"
    data = (folder / "passwords.txt").read_bytes()
    assert hashlib.sha256(data).hexdigest() in (folder / "SOURCE.md").read_text()
    lines = data.decode().splitlines()
    assert lines == sorted(set(lines)) and min(map(len, lines)) >= 12
    assert (folder / "LICENSE-SecLists.txt").read_text().startswith("MIT License")


def test_an_address_that_an_email_would_change_is_refused():
    """The address rules refuse it already.  This is the second lock on the same door."""
    from backend.accounts import mail

    with pytest.raises(ValueError):
        mail._build("=?utf-8?q?=61da?=@example.com", "Subject", "Text")
    assert mail._build("o'neil+x=1@example.com", "Subject", "Text")["To"] == "o'neil+x=1@example.com"
