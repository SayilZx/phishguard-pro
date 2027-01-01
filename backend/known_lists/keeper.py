"""
backend/known_lists/keeper.py
=============================
Counts the calls to a list, keeps them within the limits, and makes them.

In stage 2 this runs inside the public site.  In stage 4 the same file runs inside a small
service that alone holds the key.  So everything that goes in and out is plain data that fits
into JSON, and the keeper never gets the full link, the number of an account or an email address:

    ask(address, fingerprint, owner, carried, seconds)  ->  {"state": ..., ...}

Every call is counted BEFORE it is made, in one short transaction that is committed first.  If
the app stops halfway, or the call fails, it stays counted: we may count too many, never too few.
If it cannot be counted, there is no call.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert

from backend.community_db.db_connector import get_db
from backend.community_db.models import KnownListAccountUsage as AccountUsage
from backend.community_db.models import KnownListUsage as Usage
from backend.known_lists import switch, tables
from backend.known_lists.google import KEY_REFUSED, SLOW, CallFailed, Match
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

# States of an answer
MATCH, NO_MATCH, OVER_LIMIT, FAILED = "match", "no_match", "over_limit", "failed"
SITE, ACCOUNT = "site", "account"                   # whose limit
PAUSED, NOT_COUNTED = "paused", "not-counted"       # no call was made

MOST_FAILURES = 5               # in a row, then a pause
PAUSE_SECONDS, PAUSE_KEY_SECONDS = 60.0, 900.0
CALL_SECONDS = 2.0
LEAST_SECONDS = 0.3             # with less time left a call would only be wasted

Call = Callable[[str, float], Optional[Match]]


class Keeper:
    def __init__(self, name: str, call: Call, monthly_limit: int, account_limit: int) -> None:
        self.name, self._call = name, call
        self._monthly_limit, self._account_limit = monthly_limit, account_limit
        self._lock = threading.Lock()
        self._failures = 0
        self._paused_until = float("-inf")
        # For the admin site, written by upkeep.py
        self.problem: Optional[str] = None
        self.last_ok_at: Optional[datetime] = None

    def ask(self, address: str, fingerprint: str, owner: str, carried: str, seconds: float) -> dict:
        """
        Is this address on the list?  Never raises.

        Args:
            address:     As address.py made it.
            fingerprint: Under which a match is kept.
            owner:       A hash, for the limit of the account.
            carried:     A hash, for what is left of the count of an address that was given up.
            seconds:     How long the answer may take.
        """
        try:
            with self._lock:
                is_paused = time.monotonic() < self._paused_until
            if is_paused:
                return self._failed(PAUSED)
            end = time.monotonic() + min(seconds, CALL_SECONDS)
            whose = self._reserve(owner, carried)
            if whose:
                self._count(f"over-{whose}")
                return tables.answer(OVER_LIMIT, whose)
        except Exception as exc:  # noqa: BLE001
            log.warning("A call to a list could not be counted, so it was not made: %s", describe_exception(exc))
            return tables.answer(FAILED, NOT_COUNTED)
        try:
            left = end - time.monotonic()
            if left < LEAST_SECONDS:
                return self._failed(SLOW)
            match = self._call(address, left)
        except CallFailed as exc:
            self._note_failure(exc.kind)
            return self._failed(exc.kind)
        except Exception as exc:  # noqa: BLE001
            log.warning("A call to a list failed: %s", describe_exception(exc))
            self._note_failure(None)
            return self._failed("unreadable")
        self._note_answer()
        if match is None:
            return tables.answer(NO_MATCH)
        self._keep(fingerprint, match)
        return tables.match_answer(match.kinds, match.expires_at)

    # --- Counting ------------------------------------------------------------

    def _reserve(self, owner: str, carried: str) -> Optional[str]:
        """
        Count one call.  None if it may be made, otherwise whose limit is reached.

        PostgreSQL lets only one transaction at a time change a row, and each next one sees the
        newest number.  So the last call is given to one request only.
        """
        month = tables.this_month()
        with get_db() as session:
            tables.do_not_wait(session)
            # Somebody deleted an account this month and has one with the same address again
            before = session.execute(delete(AccountUsage).where(
                AccountUsage.list == self.name, AccountUsage.month == month, AccountUsage.owner_hash == carried)
                .returning(AccountUsage.used).execution_options(synchronize_session=False)).scalar()
            if before:
                session.execute(
                    insert(AccountUsage).values(list=self.name, month=month, owner_hash=owner, used=before)
                    .on_conflict_do_update(index_elements=[AccountUsage.list, AccountUsage.month, AccountUsage.owner_hash],
                                           set_={"used": before}, where=AccountUsage.used < before))
            if session.execute(
                insert(AccountUsage).values(list=self.name, month=month, owner_hash=owner, used=1)
                .on_conflict_do_update(index_elements=[AccountUsage.list, AccountUsage.month, AccountUsage.owner_hash],
                                       set_={"used": AccountUsage.used + 1}, where=AccountUsage.used < self._account_limit)
                .returning(AccountUsage.used)).first() is None:
                session.rollback()
                return ACCOUNT
            if session.execute(
                insert(Usage).values(list=self.name, month=month, used=1)
                .on_conflict_do_update(index_elements=[Usage.list, Usage.month],
                                       set_={"used": Usage.used + 1}, where=Usage.used < self._monthly_limit)
                .returning(Usage.used)).first() is None:
                session.rollback()          # the account is not charged for it
                return SITE
        return None

    def _count(self, kind: str) -> None:
        try:
            with get_db() as session:
                tables.do_not_wait(session)
                tables.count(session, self.name, kind)
        except Exception as exc:  # noqa: BLE001 - only a number for an overview
            log.warning("A failure of a list was not counted: %s", describe_exception(exc))

    def _failed(self, kind: str) -> dict:
        self._count(kind)
        return tables.answer("slow" if kind == SLOW else FAILED, kind)

    def _keep(self, fingerprint: str, match: Match) -> None:
        try:
            with get_db() as session:
                tables.do_not_wait(session)
                tables.save_match(session, self.name, fingerprint, match.kinds, match.expires_at)
        except Exception as exc:  # noqa: BLE001 - this result still shows it
            log.warning("A match could not be kept: %s", describe_exception(exc))

    # --- Pauses --------------------------------------------------------------

    def _note_failure(self, kind: Optional[str]) -> None:
        """An outage must not use up the month."""
        with self._lock:
            self._failures += 1
            if kind == KEY_REFUSED:
                self.problem = switch.KEY_REFUSED
                self._paused_until = time.monotonic() + PAUSE_KEY_SECONDS
            elif self._failures >= MOST_FAILURES:
                self._paused_until = time.monotonic() + PAUSE_SECONDS

    def _note_answer(self) -> None:
        with self._lock:
            self._failures, self.problem = 0, None
            self.last_ok_at = datetime.now(timezone.utc)
