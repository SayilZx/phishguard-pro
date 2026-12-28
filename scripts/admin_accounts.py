"""
scripts/admin_accounts.py
=========================
Make and look after the admins of the admin site.  In Terminal only.

    python scripts/admin_accounts.py create
    python scripts/admin_accounts.py reset-password
    python scripts/admin_accounts.py reset-phone
    python scripts/admin_accounts.py turn-off
    python scripts/admin_accounts.py list

Everything is asked for.  Nothing secret can be given as an argument, because the shell keeps
those.  Each change goes into the action log in the same transaction, with a reason.

The first admin needs no proof.  For every other one an admin who is active has to enter
their name, password and a fresh code.  The other commands need no proof: whoever can run them
has the keys and the database anyway.  Their log entries name no admin who did it.

A new password or authenticator signs the admin out everywhere.
"""

from __future__ import annotations

import argparse
import getpass
import sys
import warnings
from pathlib import Path
from typing import Callable, NamedTuple, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from admin.log_file import set_up  # noqa: E402

set_up(on_screen=False)     # before anything from backend, see there

import segno  # noqa: E402
from sqlalchemy import delete, func, inspect, select, text  # noqa: E402
from sqlalchemy.exc import IntegrityError, SQLAlchemyError  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from admin import codes, sessions  # noqa: E402
from admin.changes import Entry, need_log, write  # noqa: E402
from admin.forms import reason_problem  # noqa: E402
from admin.models import Admin, AdminAuthenticator, AdminRecoveryCode  # noqa: E402
from admin.names import MIN_PASSWORD, clean_name, password_problem  # noqa: E402
from admin.settings import admin_settings  # noqa: E402
from backend.accounts import passwords  # noqa: E402
from backend.accounts.errors import Unavailable  # noqa: E402
from backend.community_db.db_connector import engine, get_db  # noqa: E402
from backend.utils.logger import describe_exception  # noqa: E402
from config.product import PRODUCT_NAME  # noqa: E402
from config.settings import ConfigurationError  # noqa: E402

TRIES = 5
_CREATE_LOCK = 7_446_022        # one new admin at a time


class Stop(Exception):
    """Ends the script with a message.  Nothing was changed."""


class Progress:
    """How far the change of this run is, so that a run that is stopped tells the truth."""

    is_saving = is_saved = shows_codes = False


class Proof(NamedTuple):
    """An active admin who has shown a password and a code."""

    admin_id: int
    password_hash: str


# --- Questions --------------------------------------------------------------------------

def _ask(question: str, check: Callable[[str], Optional[str]], secret: bool = False) -> str:
    """``check`` gives what is wrong with an answer, or None."""
    for _ in range(TRIES):
        answer = getpass.getpass(f"{question}: ") if secret else input(f"{question}: ").strip()
        problem = check(answer)
        if problem is None:
            return answer
        print(problem)
    raise Stop("Too many tries.")


def _ask_reason() -> str:
    return _ask("Reason (stays in the log, no addresses or links)", reason_problem)


def _ask_new_password(name: str) -> str:
    """Returns the hash."""
    print(f"The password needs at least {MIN_PASSWORD} characters. A few random words work well.")
    for _ in range(TRIES):
        password = _ask("New password", lambda answer: password_problem(answer, name), secret=True)
        if getpass.getpass("The same password again: ") == password:
            return passwords.hash_password(password)
        print("The two passwords are not the same.")
    raise Stop("Too many tries.")


def _set_up_phone(name: str) -> tuple[bytes, int]:
    """Show a new key and ask for a code.  Returns the secret and the time step that the code used up."""
    secret, steps = codes.new_secret(), []
    print("\nScan this with an authenticator app:\n")
    segno.make(codes.setup_link(secret, name, f"{PRODUCT_NAME} Admin"), error="m").terminal(compact=True)
    print(f"\nOr type this key into the app (time-based, 6 digits):\n\n    {codes.typed_key(secret)}\n")

    def check(answer: str) -> Optional[str]:
        step = codes.matching_step(secret, codes.plain(answer))
        if step is None:
            return "That code isn't right. Check the clock of the phone, and use the newest code."
        steps.append(step)
        return None

    _ask("Code from the app", check)
    return secret, steps[0]


# --- What is saved ------------------------------------------------------------------------

def _save_phone(session: Session, admin_id: int, secret: bytes, step: int) -> list[str]:
    """Replace the authenticator and the recovery codes.  Returns the new codes."""
    for table in (AdminAuthenticator, AdminRecoveryCode):
        session.execute(delete(table).where(table.admin_id == admin_id))
    session.add(AdminAuthenticator(admin_id=admin_id, last_step=step,
                                   secret_encrypted=codes.encrypt(secret, admin_id)))
    new = codes.new_recovery_codes()
    session.add_all(AdminRecoveryCode(admin_id=admin_id, code_hash=codes.recovery_hash(admin_id, code))
                    for code in new)
    session.flush()
    return new


def _save_entry(session: Session, admin_id: Optional[int], entry: Entry, shows_codes: bool = False) -> None:
    """The last step of every change.  From here on nobody can say that nothing was changed."""
    Progress.is_saving, Progress.shows_codes = True, shows_codes
    write(session, admin_id, entry)


def _stopped() -> str:
    if not Progress.is_saving:
        return "Stopped. Nothing was changed."
    words = ("Stopped, but the change was saved." if Progress.is_saved else
             "Stopped while the change was being saved. The list command and the log show if it was.")
    return words + (" If you haven't written down the recovery codes, run reset-phone." if Progress.shows_codes else "")


def _show_recovery_codes(new: list[str]) -> None:
    print("\nRecovery codes, for signing in without the phone. Each works once.\n"
          "Keep them somewhere safe, not on the phone. They are not shown again:\n")
    for code in new:
        print(f"    {code}")
    print()


def _named(session: Session, name: str, lock: bool = False) -> Optional[Admin]:
    query = select(Admin).where(func.lower(Admin.name) == name.lower())
    return session.scalars(query.with_for_update() if lock else query).first()


def _somebody_is_active(session: Session) -> bool:
    return session.scalar(select(Admin.id).where(Admin.is_active.is_(True)).limit(1)) is not None


def _ask_which() -> str:
    """The name of an admin who is active."""
    def check(answer: str) -> Optional[str]:
        with get_db() as session:
            admin = _named(session, answer)
        if admin is None:
            return "There is no admin with this name."
        return None if admin.is_active else "This admin is turned off. Make a new one instead."
    return _ask("Name of the admin", check)


def _lock_active(session: Session, name: str) -> Admin:
    need_log(session)
    admin = _named(session, name, lock=True)
    if admin is None or not admin.is_active:
        raise Stop("This admin was turned off meanwhile.")
    return admin


# --- Commands -------------------------------------------------------------------------------

def _prove() -> Proof:
    """An active admin signs for the new one."""
    print("There is an active admin already. An active admin has to agree to a new one.")
    for _ in range(3):
        name = input("Your admin name: ").strip().lower()
        password = getpass.getpass("Your password: ")
        code = getpass.getpass("Fresh code from your authenticator app: ")
        with get_db() as session:
            admin = _named(session, name)
        is_right = passwords.is_right(password, admin.password_hash if admin else None)
        with get_db() as session:
            need_log(session)
            locked = _named(session, name, lock=True)
            is_same = bool(is_right and locked and locked.is_active and locked.password_hash == admin.password_hash)
            if codes.use(session, locked.id if is_same else 0, code, allow_recovery=False):
                return Proof(locked.id, locked.password_hash)
            write(session, admin.id if admin else None, Entry("wrong-code", detail="for a new admin, in Terminal"))
        print("The name, the password or the code is wrong, or the code was used already.")
    raise Stop("Too many tries.")


def create() -> None:
    with get_db() as session:
        proof_needed = _somebody_is_active(session)
    proof = _prove() if proof_needed else None

    def check(answer: str) -> Optional[str]:
        if clean_name(answer) is None:
            return "Use 2 to 64 plain letters, numbers, spaces, dots, - or _."
        with get_db() as session:
            return "There is an admin with this name already." if _named(session, answer) else None

    name = _ask("Name of the new admin", check)
    password_hash = _ask_new_password(name)
    reason = _ask_reason()
    secret, step = _set_up_phone(name)
    try:
        with get_db() as session:
            need_log(session)
            session.execute(select(func.pg_advisory_xact_lock(_CREATE_LOCK)))
            if proof is not None:
                agreed = session.scalar(select(Admin.id).where(
                    Admin.id == proof.admin_id, Admin.is_active.is_(True),
                    Admin.password_hash == proof.password_hash).with_for_update())
                if agreed is None:
                    raise Stop("The admin who agreed was changed meanwhile.")
            elif _somebody_is_active(session):
                raise Stop("Somebody made an admin meanwhile. Start again.")
            admin = Admin(name=name, password_hash=password_hash)
            session.add(admin)
            session.flush()
            recovery_codes = _save_phone(session, admin.id, secret, step)
            _save_entry(session, proof.admin_id if proof else None,
                        Entry("admin-create", "admin", admin.id, "in Terminal", reason), shows_codes=True)
    except IntegrityError:
        raise Stop("There is an admin with this name already.") from None
    Progress.is_saved = True
    _show_recovery_codes(recovery_codes)
    print(f"Admin {name} was made.")


def reset_password() -> None:
    name = _ask_which()
    password_hash, reason = _ask_new_password(name), _ask_reason()
    with get_db() as session:
        admin = _lock_active(session, name)
        admin.password_hash = password_hash
        session.flush()
        sessions.end_all(session, admin.id)
        _save_entry(session, None, Entry("admin-password", "admin", admin.id, "in Terminal", reason))
    Progress.is_saved = True
    print("The new password works now. The admin was signed out everywhere.")


def reset_phone() -> None:
    name, reason = _ask_which(), _ask_reason()
    secret, step = _set_up_phone(name)
    with get_db() as session:
        admin = _lock_active(session, name)
        sessions.end_all(session, admin.id)
        recovery_codes = _save_phone(session, admin.id, secret, step)
        _save_entry(session, None, Entry("admin-phone", "admin", admin.id, "in Terminal", reason), shows_codes=True)
    Progress.is_saved = True
    _show_recovery_codes(recovery_codes)
    print("The new authenticator works now. The old one, the old recovery codes and every session ended.")


def turn_off() -> None:
    name, reason = _ask_which(), _ask_reason()
    with get_db() as session:
        admin = _lock_active(session, name)
        admin.is_active = False
        session.flush()
        sessions.end_all(session, admin.id)
        is_last = not _somebody_is_active(session)
        _save_entry(session, None, Entry("admin-off", "admin", admin.id, "in Terminal", reason))
    Progress.is_saved = True
    print("The admin was turned off and signed out everywhere.")
    if is_last:
        print("No active admin is left. The next one can be made without proof.")


def list_admins() -> None:
    left = (select(func.count(AdminRecoveryCode.id))
            .where(AdminRecoveryCode.admin_id == Admin.id, AdminRecoveryCode.used_at.is_(None))
            .correlate(Admin).scalar_subquery())
    with get_db() as session:
        rows = session.execute(select(Admin.id, Admin.name, Admin.is_active, Admin.created_at, left.label("left"))
                               .order_by(Admin.id)).all()
    if not rows:
        print("There are no admins yet.")
    for row in rows:
        print(f"#{row.id}  {row.name}  {'active' if row.is_active else 'turned off'}  "
              f"since {row.created_at:%Y-%m-%d}  recovery codes left: {row.left}")


COMMANDS = {"create": create, "reset-password": reset_password, "reset-phone": reset_phone,
            "turn-off": turn_off, "list": list_admins}


def _check_database() -> None:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
        if not inspect(connection).has_table("admin_log"):
            raise Stop("The database is not ready for admins. Run this first:\n"
                       "    python scripts/migrate_database.py")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Make and look after the admins of the admin site.",
                                     allow_abbrev=False)
    parser.add_argument("command", choices=COMMANDS)
    command = COMMANDS[parser.parse_args(argv).command]
    Progress.is_saving = Progress.is_saved = Progress.shows_codes = False
    try:
        admin_settings.validate()
        _ = admin_settings.code_key
        _check_database()
        with warnings.catch_warnings():
            # Without a real terminal getpass would show what is typed
            warnings.simplefilter("error", getpass.GetPassWarning)
            command()
    except (Stop, ConfigurationError, Unavailable) as exc:
        print(f"Nothing was changed. {exc}", file=sys.stderr)
    except (KeyboardInterrupt, EOFError):
        print(f"\n{_stopped()}", file=sys.stderr)
    except getpass.GetPassWarning:
        print("Nothing was changed. Run this in Terminal, where a password can be typed unseen.", file=sys.stderr)
    except SQLAlchemyError as exc:
        # Without an answer from the database the change may be saved all the same
        result = _stopped() if Progress.is_saving else "Nothing was changed."
        print(f"{result} The database is not available: {describe_exception(exc)}", file=sys.stderr)
    else:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
