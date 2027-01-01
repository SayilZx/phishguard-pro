"""
backend/known_lists/cert/check.py
=================================
What the rest of the app uses.  Nothing in here raises, waits for anything or sends anything.

    check = cert.check.of(app)                  None while the list is off
    check.of_scan(link, message)                what to show, as wording.py says it
    check.of_history([(link, message), ...])    looked up again now: no result is ever saved

Everybody gets it, also with a token: the terms of the list allow any use.
"""

from __future__ import annotations

import threading
from typing import Optional, Sequence

from flask import Flask
from sqlalchemy import case, func
from sqlalchemy.dialects.postgresql import insert

from backend.community_db.db_connector import get_db
from backend.community_db.models import KnownListState
from backend.known_lists import tables
from backend.known_lists.cert import links, list_file, wording
from backend.known_lists.cert.reader import EVERY_SECONDS, Loaded, Reader, entry_for
from backend.known_lists.cert.switch import BROKEN, REFUSED, Switch, read_switch
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

_EXTENSION = "cert_list"
CERT, CERT_TEST = "cert", "cert-test"


class Check:
    def __init__(self, switch: Switch) -> None:
        self.switch = switch
        self.reader = Reader(switch.folder, switch.source)
        self.reader.refresh()

    @property
    def name(self) -> str:
        """Numbers of invented lists are kept apart."""
        return CERT_TEST if self.switch.is_test else CERT

    def _look_up(self, copy: Loaded, link: Optional[str], message: Optional[str], is_history: bool) -> dict:
        is_test = self.switch.is_test
        in_link = links.sites_of(link) if link else []
        in_message = links.sites_in(message) if message else []
        for sites, is_message in ((in_link, False), (in_message, True)):
            found = [(site, entry) for site in sites if (entry := entry_for(copy.names, site.host))]
            if found:
                site, entry = found[0]
                return wording.match(site.host, entry, copy.fetched_at, is_test, instead_of=site.instead_of,
                                     has_other=not is_message and len(sites) > 1 and site == sites[0],
                                     in_message=is_message, others=len(found) - 1 if is_message else 0)
        if not in_link and not in_message:
            return wording.no_link(is_test)
        return wording.no_match(copy.fetched_at, is_test, is_history)

    def _result(self, copy: Optional[Loaded], link: Optional[str], message: Optional[str], is_history: bool = False) -> dict:
        if copy is None:
            return wording.unavailable("too-old" if self.reader.loaded else "missing", self.switch.is_test)
        return self._look_up(copy, link, message, is_history)

    def of_scan(self, link: Optional[str], message: Optional[str]) -> dict:
        try:
            result = self._result(self.reader.usable(), link, message)
        except Exception as exc:  # noqa: BLE001
            log.warning("The CERT list could not be looked at: %s", describe_exception(exc))
            result = wording.unavailable("failed", self.switch.is_test)
        if result["state"] in ("match", "unavailable"):
            self._count(result["reason"] or "match")
        return result

    def of_history(self, scans: Sequence[tuple[Optional[str], Optional[str]]]) -> list[dict]:
        """One result for each ``(link, saved part of the message)``."""
        copy, results = self.reader.usable(), []
        for link, message in scans:
            try:
                is_shortened = links.is_shortened(message or "")
                result = self._result(copy, link, links.whole_part(message or ""), True)
                results.append(wording.in_history(result, is_shortened and copy is not None))
            except Exception as exc:  # noqa: BLE001
                log.warning("The CERT list could not be looked at: %s", describe_exception(exc))
                results.append(wording.unavailable("failed", self.switch.is_test))
        return results

    def _count(self, kind: str) -> None:
        try:
            with get_db() as session:
                tables.do_not_wait(session)
                tables.count(session, self.name, kind)
        except Exception as exc:  # noqa: BLE001 - only a number
            log.warning("A result of the CERT list was not counted: %s", describe_exception(exc))


# --- For the admin site -------------------------------------------------------------------------

def _numbers_for_admin(check: Check, refused: Optional[dict]) -> dict[str, int]:
    """Of now.  0 takes the place of a number that no longer holds."""
    loaded, numbers = check.reader.loaded, {}
    numbers["now-entries"] = len(loaded.names) if loaded else 0
    numbers["now-held-back"] = loaded.held_back if loaded else 0
    for name in ("before", "now", "gone", "added", "day_gone", "day_added"):
        value = (refused or {}).get(name, 0)
        numbers[f"now-refused-{name.replace('_', '-')}"] = value if type(value) is int and 0 <= value <= 10**9 else 0
    return numbers


def write_state(switch: Switch, check: Optional[Check]) -> None:
    """
    Raises:
        SQLAlchemyError
    """
    problem, last_ok_at, refused = switch.problem, None, None
    if check:
        found = list_file.read_status(switch.folder).get("refused")
        refused = found if isinstance(found, dict) else None
        problem = check.reader.problem() or (REFUSED if refused else None)
        last_ok_at = check.reader.loaded.fetched_at if check.reader.loaded else None
    values = {"state": switch.mode, "problem": problem, "monthly_limit": 0, "last_ok_at": last_ok_at}
    is_new = (KnownListState.state.is_distinct_from(values["state"])
              | KnownListState.problem.is_distinct_from(values["problem"]))
    with get_db() as session:
        tables.do_not_wait(session)
        session.execute(insert(KnownListState).values(list=CERT, **values).on_conflict_do_update(
            index_elements=[KnownListState.list],
            set_={**values, "changed_at": case((is_new, func.now()), else_=KnownListState.changed_at)}))
        if check:
            for kind, number in _numbers_for_admin(check, refused).items():
                tables.set_count(session, check.name, kind, number)


# --- The app --------------------------------------------------------------------------------------

def init_app(app: Flask) -> None:
    """Read the settings and the list once.  A mistake leaves this list off, and nothing else changes."""
    check, switch = None, Switch(problem=BROKEN)
    try:
        switch = read_switch()
        check = Check(switch) if switch.is_active else None
    except Exception as exc:  # noqa: BLE001
        log.error("The CERT list could not be set up and stays off: %s", describe_exception(exc))
        switch = Switch(problem=BROKEN)
    if switch.problem:
        log.warning("The CERT list is off because of its settings: %s. Everything else works.", switch.problem)
    elif check:
        log.info("The CERT list is in use: %s.", switch.mode)
    app.extensions[_EXTENSION] = (switch, check)
    # For the templates: None while the list is off
    app.jinja_env.globals["cert_list"] = {"is_test": switch.is_test} if check else None


def of(app: Flask) -> Optional[Check]:
    """None while the list is off."""
    return app.extensions.get(_EXTENSION, (None, None))[1]


_stop = threading.Event()


def start_upkeep(app: Flask) -> threading.Thread:
    """For the process that serves the site: looks for a new file and writes down how the list stands."""
    switch, check = app.extensions[_EXTENSION]
    _stop.clear()

    def loop() -> None:
        last: Optional[str] = None
        while True:
            try:
                if check:
                    check.reader.refresh()
                write_state(switch, check)
                last = None
            except Exception as exc:  # noqa: BLE001 - the next time is another try
                problem = describe_exception(exc)
                if problem != last:
                    log.warning("How the CERT list stands could not be written down: %s", problem)
                last = problem
            if _stop.wait(EVERY_SECONDS):
                return

    thread = threading.Thread(target=loop, name="cert-list", daemon=True)
    thread.start()
    return thread


def stop() -> None:
    """For tests."""
    _stop.set()
