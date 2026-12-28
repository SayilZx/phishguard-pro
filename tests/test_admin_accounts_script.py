"""scripts/admin_accounts.py: making and looking after admins in Terminal."""

import base64
import getpass
import re
import subprocess
import sys

import pytest

from tests.admin_help import ADMIN_PASSWORD, AdminUser, entries
from tests.conftest import PROJECT_ROOT, TEST_ENV, count_rows, run_sql
from tests.test_tokens_and_migration import load_script

NEW_PASSWORD = "seven quiet green lamps"
REASON = "New colleague"


class Terminal:
    """Answers the questions of the script by their words.  A list gives one answer after the other."""

    def __init__(self, monkeypatch, capsys):
        self.capsys, self.answers, self.shown, self.asked, self.before_code = capsys, {}, "", [], None
        monkeypatch.setattr("builtins.input", lambda question="": self.answer(question, "seen"))
        monkeypatch.setattr(getpass, "getpass", lambda question="": self.answer(question, "unseen"))

    def read(self):
        out, err = self.capsys.readouterr()
        self.shown += out + err
        return self.shown

    def answer(self, question, how):
        self.asked.append((question, how))
        for words, answer in self.answers.items():
            if question.startswith(words):
                if isinstance(answer, list):
                    answer = answer.pop(0)
                if isinstance(answer, BaseException) or isinstance(answer, type):
                    raise answer
                return answer() if callable(answer) else answer
        raise AssertionError(f"Not expected: {question}")

    @property
    def secret(self):
        key = re.findall(r"^ {4}((?:[A-Z2-7]{4} ?)+)$", self.read(), re.MULTILINE)[-1].replace(" ", "")
        return base64.b32decode(key)

    def code(self):
        from admin import codes

        if self.before_code:
            self.before_code()
        return codes.code_at(self.secret, codes.step_now())

    @property
    def recovery_codes(self):
        return re.findall(r"^ {4}((?:[A-Z2-7]{4}-){3}[A-Z2-7]{4})$", self.read(), re.MULTILINE)


@pytest.fixture
def terminal(admin_app, monkeypatch, capsys):
    script, terminal = load_script("admin_accounts"), Terminal(monkeypatch, capsys)

    def run(command, **answers):
        terminal.shown, terminal.asked = "", []
        terminal.answers = {"Name of": "grace", "New password": NEW_PASSWORD, "The same": NEW_PASSWORD,
                            "Reason": REASON, "Code from": terminal.code,
                            **{key.replace("_", " "): value for key, value in answers.items()}}
        result = script.main([command])
        terminal.read()
        return result

    terminal.run, terminal.script, terminal.app = run, script, admin_app
    return terminal


def proof(admin, **changes):
    return {"Your_admin_name": admin.name, "Your_password": admin.password, "Fresh_code": admin.code, **changes}


def everything():
    return [run_sql(f"SELECT to_jsonb(t) AS row FROM {table} t ORDER BY 1") for table in
            ("admins", "admin_authenticators", "admin_recovery_codes", "admin_sessions", "admin_log")]


def test_the_first_admin(terminal):
    assert terminal.run("create") == 0, terminal.shown
    recovery_codes, secret = terminal.recovery_codes, terminal.secret
    assert len(set(recovery_codes)) == 10 and len(secret) == 20
    assert "▄" in terminal.shown or "█" in terminal.shown           # the QR code
    [admin] = run_sql("SELECT * FROM admins")
    [entry] = entries()
    assert (entry["action"], entry["admin_id"], entry["target_id"], entry["reason"]) == (
        "admin-create", None, admin["id"], REASON)
    for value in (*recovery_codes, secret.hex(), NEW_PASSWORD):
        assert value not in str(everything())
    grace = AdminUser(terminal.app, admin["id"], "grace", NEW_PASSWORD, secret, recovery_codes)
    # The code that proved the phone is used up
    assert run_sql("SELECT last_step > 0 AS used FROM admin_authenticators") == [{"used": True}]
    assert grace.signed_in() and grace.other_browser().sign_in(recovery_codes[3]).status_code == 303


def test_passwords_and_codes_are_typed_unseen(terminal, new_admin):
    terminal.run("create", **proof(new_admin()))
    for question, how in terminal.asked:
        if "password" in question.lower() or question.startswith("Fresh code"):
            assert how == "unseen", question


def test_a_second_admin_needs_the_first(terminal, new_admin):
    ada = new_admin()
    assert terminal.run("create", **proof(ada)) == 0, terminal.shown
    [entry] = entries("admin-create")
    assert entry["admin_id"] == ada.id and count_rows("admins") == 2


@pytest.mark.parametrize("wrong", [{"Your_admin_name": "nobody"}, {"Your_password": "wrong"}, {"Your_admin_name": "ben"},
                                   {"Fresh_code": "recovery"}, {"Fresh_code": "used"}, {"Fresh_code": ""}])
def test_without_a_right_proof_there_is_no_second_admin(terminal, new_admin, wrong):
    ada, _ = new_admin(), new_admin("ben", is_active=False)
    if wrong.get("Fresh_code") == "recovery":
        wrong = {"Fresh_code": ada.recovery_codes[0]}
    elif wrong.get("Fresh_code") == "used":
        code = ada.code()
        ada.sign_in(code)
        wrong = {"Fresh_code": code}
    assert terminal.run("create", **proof(ada, **wrong)) == 1
    assert count_rows("admins") == 2 and entries("admin-create") == []
    assert len(entries("wrong-code")) == 3
    assert not [question for question, _ in terminal.asked if question.startswith("New password")]


def test_the_admin_who_agreed_is_turned_off_meanwhile(terminal, new_admin):
    terminal.before_code = lambda: run_sql("UPDATE admins SET is_active = FALSE")
    assert terminal.run("create", **proof(new_admin())) == 1
    assert count_rows("admins") == 1 and entries("admin-create") == []


def test_somebody_else_is_first(terminal, new_admin):
    """Two first admins at once: the second one needs the first."""
    terminal.before_code = lambda: count_rows("admins") or new_admin()
    assert terminal.run("create") == 1 and "meanwhile" in terminal.shown
    assert run_sql("SELECT name FROM admins") == [{"name": "ada"}]
    assert terminal.recovery_codes == []


def test_reset_password(terminal, new_admin):
    ada = new_admin().signed_in()
    assert terminal.run("reset-password", Name_of="ADA") == 0, terminal.shown
    assert not ada.is_signed_in
    fresh = ada.other_browser()
    assert fresh.sign_in().status_code == 401
    fresh.password = NEW_PASSWORD
    assert fresh.sign_in().status_code == 303
    assert entries("admin-password")[0]["target_id"] == ada.id


def test_reset_phone(terminal, new_admin):
    ada = new_admin().signed_in()
    old_codes = ada.recovery_codes
    assert terminal.run("reset-phone", Name_of="ada") == 0, terminal.shown
    assert not ada.is_signed_in and count_rows("admin_recovery_codes") == 10
    assert ada.other_browser().sign_in().status_code == 401
    assert ada.other_browser().sign_in(old_codes[0]).status_code == 401
    ada.secret, ada.recovery_codes = terminal.secret, terminal.recovery_codes
    assert ada.other_browser().sign_in(ada.recovery_codes[0]).status_code == 303
    assert ada.other_browser().sign_in().status_code == 303
    assert len(entries("admin-phone")) == 1


def test_turn_off(terminal, new_admin):
    ada = new_admin().signed_in()
    assert terminal.run("turn-off", Name_of="ada") == 0
    assert not ada.is_signed_in and ada.other_browser().sign_in().status_code == 401
    assert "No active admin is left" in terminal.shown
    # An admin who is off cannot be brought back with a new password or phone
    for command in ("reset-password", "reset-phone", "turn-off"):
        assert terminal.run(command, Name_of="ada") == 1
    assert terminal.run("create") == 0          # the next one needs no proof


def test_list_shows_nothing_secret(terminal, new_admin):
    assert terminal.run("list") == 0 and "no admins" in terminal.shown
    ada = new_admin()
    ada.sign_in(ada.recovery_codes[0])
    before = everything()
    assert terminal.run("list") == 0 and everything() == before
    assert re.search(rf"#{ada.id}  ada  active .*: 9\n", terminal.shown)
    assert "scrypt" not in terminal.shown


@pytest.mark.parametrize("command", ["create", "reset-password", "reset-phone", "turn-off"])
@pytest.mark.parametrize("ending", [KeyboardInterrupt, EOFError, getpass.GetPassWarning("no terminal")])
def test_stopping_in_the_middle_changes_nothing(terminal, new_admin, command, ending):
    if command != "create":
        new_admin("grace")
    before = everything()
    assert terminal.run(command, Reason=ending) == 1
    assert everything() == before and "othing was changed" in terminal.shown


@pytest.mark.parametrize("command", ["create", "reset-phone"])
def test_stopping_before_the_codes_are_shown_tells_the_truth(terminal, new_admin, monkeypatch, command):
    if command != "create":
        new_admin("grace")

    def stop(new):
        raise KeyboardInterrupt
    monkeypatch.setattr(terminal.script, "_show_recovery_codes", stop)
    assert terminal.run(command) == 1 and count_rows("admin_log") == 1
    assert "the change was saved" in terminal.shown and "run reset-phone" in terminal.shown
    assert "othing was changed" not in terminal.shown
    # The next run starts afresh
    assert terminal.run("reset-password", Reason=KeyboardInterrupt) == 1 and "Nothing was changed" in terminal.shown


def test_a_connection_lost_while_it_is_saved_promises_nothing(terminal, monkeypatch):
    from sqlalchemy.exc import OperationalError

    def lose(*args):
        raise OperationalError("COMMIT", {}, Exception("gone"))
    monkeypatch.setattr(terminal.script, "write", lose)
    assert terminal.run("create") == 1
    assert "was being saved" in terminal.shown and "run reset-phone" in terminal.shown
    assert "not available" in terminal.shown and "othing was changed" not in terminal.shown


def test_stopping_while_it_is_saved_promises_nothing(terminal, monkeypatch):
    def stop(*args):
        raise KeyboardInterrupt
    monkeypatch.setattr(terminal.script, "write", stop)
    assert terminal.run("create") == 1 and count_rows("admins") == 0
    assert "was being saved" in terminal.shown and "othing was changed" not in terminal.shown


@pytest.mark.parametrize("command", ["create", "reset-password", "reset-phone", "turn-off"])
def test_no_entry_no_change(terminal, new_admin, command):
    if command != "create":
        new_admin("grace").signed_in()
    before = everything()
    run_sql("ALTER TABLE admin_log ADD CONSTRAINT refuse CHECK (false) NOT VALID")
    assert terminal.run(command) == 1
    assert everything() == before and terminal.recovery_codes == []


@pytest.mark.parametrize("answers, count", [
    ({"New_password": "too short"}, 5), ({"New_password": "my name is grace yes"}, 5), ({"The_same": "different"}, 5),
    ({"Name_of": "a"}, 5), ({"Name_of": "ada@example.com"}, 5), ({"Name_of": "gr\u202eace"}, 5),
    ({"Reason": "abc"}, 5), ({"Reason": "for ada@example.com"}, 5), ({"Code_from": "000"}, 5)])
def test_wrong_answers(terminal, answers, count):
    assert terminal.run("create", **answers) == 1
    assert "Too many tries" in terminal.shown and count_rows("admins") == 0


def test_a_mistake_can_be_put_right(terminal, new_admin):
    ada = new_admin()
    assert terminal.run("create", **proof(ada, Name_of=["ADA", "grace"], Reason=["x", REASON])) == 0, terminal.shown


def test_before_the_update_it_says_what_to_run(terminal):
    from admin.models import drop_admin_tables
    from backend.community_db.db_connector import engine

    with engine.begin() as connection:
        drop_admin_tables(connection)
    for command in ("create", "list"):
        assert terminal.run(command) == 1 and "python scripts/migrate_database.py" in terminal.shown


def test_without_the_protection_of_the_log(terminal):
    run_sql("ALTER TABLE admin_log DISABLE TRIGGER ALL")
    assert terminal.run("create") == 1
    assert "migrate_database.py" in terminal.shown and count_rows("admins") == 0


def test_nothing_secret_can_be_an_argument():
    
    # With a handler the script does not open logs/admin.log
    code = ("import logging, runpy, sys; logging.getLogger('phishguard').addHandler(logging.NullHandler());"
            "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')")
    program = [sys.executable, "-c", code, str(PROJECT_ROOT / "scripts" / "admin_accounts.py")]
    for more in (["create", "grace"], ["create", "--password", "x"], []):
        done = subprocess.run([*program, *more], env={**TEST_ENV, "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=60)
        assert done.returncode == 2 and "usage" in done.stderr


def test_nothing_secret_is_logged(terminal, logs):
    terminal.run("create")
    for value in (NEW_PASSWORD, "grace", REASON, *terminal.recovery_codes):
        assert value not in logs.text
    assert ADMIN_PASSWORD not in logs.text
