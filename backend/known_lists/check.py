"""
backend/known_lists/check.py
============================
What the rest of the app uses.  Nothing in here raises, and nothing in here makes a scan wait
longer than its other lookups.

    check = known_lists.check.of(app)           None while the check is off
    asking = check.of_scan(url, account, True)  for one request
    asking.start()                              begins in a thread of its own
    asking.result()                             what to show, as wording.py says it
    check.of_history(urls, account)             only what is still in date; asks nobody

Google is asked only for somebody who is signed in, chose it, and entered the link themselves.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import NamedTuple, Optional, Sequence

from flask import Flask
from sqlalchemy import select, update

from backend.community_db.db_connector import get_db
from backend.community_db.models import User
from backend.known_lists import address, keeper, tables, wording
from backend.known_lists.google import Google
from backend.known_lists.public import why_not_public
from backend.known_lists.stand_in import is_invented, stand_in
from backend.known_lists.switch import BROKEN, Switch, read_switch
from backend.url_extractor.time_limit import LOOKUP_SECONDS
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

DNS_SECONDS = 1.5
MAX_RUNNING = 16            # forgotten ones included; above that there is no answer
_EXTENSION = "google_check"


class Who(NamedTuple):
    """The signed-in person."""

    user_id: int
    owner: str              # hashes, see tables.py
    carried: str

    def __repr__(self) -> str:
        return f"<Who user_id={self.user_id}>"


def who_is(account) -> Optional[Who]:
    """None for a token: answers of Google do not leave through the API."""
    if account is None:
        return None
    from backend.accounts.store import _hash_of

    return Who(account.user_id, tables.owner_of(account.limit_key), tables.given_up(_hash_of(account.email)))


# --- The choice of a person ----------------------------------------------------------------

def read_choice(user_id: int) -> Optional[bool]:
    """
    None = not asked yet.

    Raises:
        SQLAlchemyError
    """
    with get_db() as session:
        tables.do_not_wait(session)
        return session.scalar(select(User.google_check).where(User.id == user_id))


def save_choice(user_id: int, may_ask: bool) -> bool:
    """
    False if the account is gone.

    Raises:
        SQLAlchemyError
    """
    with get_db() as session:
        tables.do_not_wait(session)
        return session.execute(update(User).where(User.id == user_id).values(google_check=may_ask)
                               .execution_options(synchronize_session=False)).rowcount == 1


# --- One link --------------------------------------------------------------------------------

class Asking:
    """One link that is being looked for.  The thread fills in ``answers`` one by one."""

    def __init__(self, check: "Check", url: str, who: Who) -> None:
        self._check, self._url, self._who = check, url, who
        self._end = time.monotonic() + LOOKUP_SECONDS
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._refused: Optional[str] = None
        self._readings: list[address.Reading] = []
        self._answers: list[dict] = []

    def _add(self, answer: dict) -> None:
        with self._lock:
            self._answers.append(answer)

    def run(self) -> None:
        check = self._check
        try:
            choice = read_choice(self._who.user_id)
            if choice is not True:
                self._refused = "not-chosen" if choice is None else "declined"
                return
            readings = address.readings(self._url)
            with self._lock:
                self._readings = readings
            prints = [tables.fingerprint_of(reading.address) if reading.address else None for reading in readings]
            known = check.find_matches([each for each in prints if each])
            for reading, fingerprint in zip(readings, prints):
                self._add(known.get(fingerprint) or self._ask(reading, fingerprint))
        except Exception as exc:  # noqa: BLE001
            log.warning("The Google check failed: %s", describe_exception(exc))
            self._add(tables.answer("failed"))
        finally:
            self._done.set()

    def _ask(self, reading: address.Reading, fingerprint: Optional[str]) -> dict:
        check, reason = self._check, reading.reason
        left = self._end - time.monotonic()
        if reading.address and not (check.switch.is_test and is_invented(reading.site)):
            reason = why_not_public(reading.site, min(DNS_SECONDS, left))
        if reason:
            check.count(f"not-sent-{reason}")
            return tables.answer("not_sent", reason)
        return check.keeper.ask(reading.address, fingerprint, self._who.owner, self._who.carried,
                                self._end - time.monotonic())

    def result(self) -> dict:
        """Waits at most until the time of the lookups is over."""
        self._done.wait(max(0.0, self._end - time.monotonic()))
        with self._lock:
            readings, answers = list(self._readings), list(self._answers)
        is_test = self._check.switch.is_test
        if self._refused:
            return wording.not_checked(self._refused, is_test)
        if not self._done.is_set():
            answers.append(tables.answer("slow"))
        return self._check.describe(readings, answers)


class OfScan:
    """The Google check of one request to /scan.  Nothing here raises."""

    def __init__(self, check: "Check", url: Optional[str], account, may_ask: bool) -> None:
        self._check, self._url = check, url
        self._asking: Optional[Asking] = None
        self._who: Optional[Who] = None
        self._refused = "token" if account is None else "no-link" if not url else None if may_ask else "not-this-time"
        if self._refused is None:
            try:
                self._who = who_is(account)
            except Exception as exc:  # noqa: BLE001
                log.warning("The Google check could not begin: %s", describe_exception(exc))

    def start(self) -> None:
        """Called once the link has a score of our own."""
        if self._who is not None:
            self._asking = self._check.start(self._url, self._who)

    def result(self) -> dict:
        is_test = self._check.switch.is_test
        if self._refused:
            return wording.not_checked(self._refused, is_test)
        try:
            if self._asking is not None:
                return self._asking.result()
        except Exception as exc:  # noqa: BLE001
            log.warning("The answer of the Google check could not be read: %s", describe_exception(exc))
        return wording.no_answer("failed", is_test)


class Check:
    def __init__(self, switch: Switch) -> None:
        self.switch = switch
        self.name = tables.list_name(switch.is_test)
        self.keeper = keeper.Keeper(self.name, stand_in if switch.is_test else Google(switch.key),
                                    switch.monthly_limit, switch.account_limit)
        self._free = threading.BoundedSemaphore(MAX_RUNNING)

    def start(self, url: str, who: Who) -> Optional[Asking]:
        """None if too many are running."""
        if not self._free.acquire(blocking=False):
            return None
        try:
            asking = Asking(self, url, who)

            def run() -> None:
                try:
                    asking.run()
                finally:
                    self._free.release()

            threading.Thread(target=run, name="google-check", daemon=True).start()
        except Exception as exc:  # noqa: BLE001 - no thread left
            self._free.release()
            log.warning("The Google check could not begin: %s", describe_exception(exc))
            return None
        return asking

    def of_scan(self, url: Optional[str], account, may_ask: bool) -> OfScan:
        return OfScan(self, url, account, may_ask)

    def wait_until_idle(self, seconds: float = 10.0) -> None:
        """For tests."""
        taken = [self._free.acquire(timeout=seconds) for _ in range(MAX_RUNNING)]
        for was_taken in taken:
            if was_taken:
                self._free.release()
        if not all(taken):
            raise TimeoutError("A Google check did not finish.")

    def count(self, kind: str) -> None:
        try:
            with get_db() as session:
                tables.do_not_wait(session)
                tables.count(session, self.name, kind)
        except Exception as exc:  # noqa: BLE001 - only a number
            log.warning("A link that was not sent was not counted: %s", describe_exception(exc))

    def find_matches(self, fingerprints: Sequence[str]) -> dict[str, dict]:
        with get_db() as session:
            tables.do_not_wait(session)
            return tables.find_matches(session, self.name, fingerprints)

    # --- What to show ----------------------------------------------------------------------

    def _warning(self, readings: Sequence[address.Reading], answers: Sequence[dict]) -> Optional[dict]:
        """The match, if there is one in date.  Two of them end with the one that ends first."""
        found = [(at, answer) for at, answer in enumerate(answers) if answer["state"] == keeper.MATCH]
        if not found:
            return None
        ends = min(datetime.fromisoformat(answer["expires_at"]) for _, answer in found)
        left = int((ends - datetime.now(timezone.utc)).total_seconds())
        if left <= 0:
            return None
        kinds = {kind for _, answer in found for kind in answer["kinds"]}
        # With one reading there is nothing to tell apart
        sites = [readings[at].site if any(at == where for where, _ in found) else None
                 for at in (0, 1)] if len(readings) > 1 else [None, None]
        return wording.warning(kinds, self.switch.is_test, ends.isoformat(), left, *sites)

    def describe(self, readings: Sequence[address.Reading], answers: Sequence[dict]) -> dict:
        """One result for all readings of a link: a match counts first, then whatever is not known."""
        is_test = self.switch.is_test
        if warning := self._warning(readings, answers):
            return warning
        states = {answer["state"]: answer for answer in reversed(answers)}
        for state in ("slow", "failed"):
            if state in states:
                return wording.no_answer(state, is_test)
        if not answers or keeper.MATCH in states:       # a match that ended just now
            return wording.not_saved(is_test)
        if not self.switch.show_no_match:
            return wording.nothing_to_show(is_test)
        not_sent = [{"site": reading.site, "reason": answer["reason"], "text": wording.NOT_SENT[answer["reason"]]}
                    for reading, answer in zip(readings, answers) if answer["state"] == "not_sent"]
        if keeper.OVER_LIMIT in states:
            result = wording.over_limit(states[keeper.OVER_LIMIT]["reason"], is_test)
        elif keeper.NO_MATCH in states:
            result = wording.no_match(is_test, any(
                reading.is_cut for reading, answer in zip(readings, answers) if answer["state"] == keeper.NO_MATCH))
        else:
            result = wording.not_checked(states["not_sent"]["reason"], is_test)
        return result | {"not_sent": not_sent}

    def of_history(self, urls: Sequence[Optional[str]], account) -> list[dict]:
        """For each saved link the match that is still in date.  Whether it was ever asked about is not known."""
        is_test = self.switch.is_test
        if account is None:
            return [wording.not_checked("token", is_test) for _ in urls]
        try:
            choice = read_choice(account.user_id)
            if choice is not True:
                return [wording.not_checked("not-chosen" if choice is None else "declined", is_test) for _ in urls]
            readings = [address.readings(url) if url else [] for url in urls]
            prints = {reading.address: tables.fingerprint_of(reading.address)
                      for each in readings for reading in each if reading.address}
            known = self.find_matches(list(prints.values()))
            results = []
            for each in readings:
                answers = [known.get(prints.get(reading.address)) or tables.answer("not_saved") for reading in each]
                results.append(self._warning(each, answers)
                               or (wording.not_saved(is_test) if each else wording.not_checked("no-link", is_test)))
            return results
        except Exception as exc:  # noqa: BLE001
            log.warning("The matches for the history could not be read: %s", describe_exception(exc))
            return [wording.no_answer("failed", is_test) for _ in urls]


# --- The app ----------------------------------------------------------------------------------

def init_app(app: Flask) -> None:
    """Read the settings once.  A mistake in them leaves the check off, and nothing else changes."""
    check, switch = None, Switch(problem=BROKEN)
    try:
        switch = read_switch()
        check = Check(switch) if switch.is_active else None
    except Exception as exc:  # noqa: BLE001
        log.error("The Google check could not be set up and stays off: %s", describe_exception(exc))
        switch = Switch(problem=BROKEN)
    if switch.problem:
        log.warning("The Google check is off because of its settings: %s. Everything else works.", switch.problem)
    elif check:
        log.info("The Google check is in use: %s.", switch.mode)
    app.extensions[_EXTENSION] = (switch, check)
    # For the templates: None while the check is off
    app.jinja_env.globals["google_check"] = {"is_test": switch.is_test} if check else None
    if check:
        from backend.known_lists.pages import choice_bp

        app.register_blueprint(choice_bp)


def of(app: Flask) -> Optional[Check]:
    """None while the check is off."""
    return app.extensions.get(_EXTENSION, (None, None))[1]


def choice_for_page(app: Flask, account) -> str:
    """"yes", "no" or "" for the check page.  Without an answer nothing is asked and nobody is sent away."""
    if of(app) is None or account is None:
        return ""
    try:
        return {True: "yes", False: "no", None: ""}[read_choice(account.user_id)]
    except Exception as exc:  # noqa: BLE001
        log.warning("The choice about Google could not be read: %s", describe_exception(exc))
        return "unknown"


def start_upkeep(app: Flask) -> None:
    """For the process that serves the site."""
    from backend.known_lists import upkeep

    switch, check = app.extensions[_EXTENSION]
    upkeep.start(switch, check.keeper if check else None)
