"""
backend/known_lists/upkeep.py
=============================
Once a minute, also while the check is off:

  * delete matches whose answer has ended, and the counts of accounts of earlier months
  * carry the count of an account over to the address that it gave up
  * write down how the check stands, for the admin site

Counts after an account was deleted
-----------------------------------
For 2 days the table given_up_addresses leads from a scrambled address to what its account was
counted under, see backend/accounts/store.py.  That is enough for limits that end within a day.
This count lasts a month.  So while that entry is there, the count is copied to a row under a hash
of the scrambled address, and the row of an account that is gone is deleted.  Whoever signs up
with the address again goes on from that number, see keeper.py.  It goes when the month ends.

While the check is off, or refused because of a wrong setting, nothing of an account is needed.
Then the counts of accounts and the matches are deleted too.
"""

from __future__ import annotations

import threading
from typing import Optional

from sqlalchemy import case, delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.community_db.db_connector import get_db
from backend.community_db.models import GivenUpAddress, KnownListMatch, KnownListState, User
from backend.community_db.models import KnownListAccountUsage as AccountUsage
from backend.known_lists import tables
from backend.known_lists.keeper import Keeper
from backend.known_lists.switch import Switch
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

EVERY_SECONDS = 60.0
_NO_SYNC = {"synchronize_session": False}


def _carry_over(session: Session) -> None:
    month = tables.this_month()
    entries = session.execute(select(GivenUpAddress.address_hash, GivenUpAddress.limit_key)
                              .where(GivenUpAddress.expires_at > func.now())).all()
    for entry in entries:
        of_owner = (AccountUsage.month == month, AccountUsage.owner_hash == tables.owner_of(entry.limit_key))
        rows = session.execute(select(AccountUsage.list, AccountUsage.used).where(*of_owner).with_for_update()).all()
        for row in rows:
            session.execute(
                insert(AccountUsage).values(list=row.list, month=month, used=row.used,
                                            owner_hash=tables.given_up(entry.address_hash))
                .on_conflict_do_update(index_elements=[AccountUsage.list, AccountUsage.month, AccountUsage.owner_hash],
                                       set_={"used": row.used}, where=AccountUsage.used < row.used))
        if rows and session.scalar(select(User.id).where(User.counted_as() == entry.limit_key).limit(1)) is None:
            session.execute(delete(AccountUsage).where(*of_owner).execution_options(**_NO_SYNC))


def _write_state(session: Session, switch: Switch, keeper: Optional[Keeper]) -> None:
    values = {"state": switch.mode, "problem": switch.problem or (keeper.problem if keeper else None),
              "monthly_limit": switch.monthly_limit}
    last_ok_at = keeper.last_ok_at if keeper else None
    is_new = (KnownListState.state.is_distinct_from(values["state"])
              | KnownListState.problem.is_distinct_from(values["problem"]))
    session.execute(insert(KnownListState).values(list=tables.GOOGLE, last_ok_at=last_ok_at, **values)
                    .on_conflict_do_update(index_elements=[KnownListState.list], set_={
                        **values, "last_ok_at": func.coalesce(last_ok_at, KnownListState.last_ok_at),
                        "changed_at": case((is_new, func.now()), else_=KnownListState.changed_at)}))


def run_once(switch: Switch, keeper: Optional[Keeper]) -> None:
    """Each part on its own, so that one that fails does not keep the others from running."""
    with get_db() as session:
        tables.do_not_wait(session)
        if switch.is_active:
            session.execute(delete(KnownListMatch).where(KnownListMatch.expires_at <= func.now())
                            .execution_options(**_NO_SYNC))
            session.execute(delete(AccountUsage).where(AccountUsage.month < tables.this_month())
                            .execution_options(**_NO_SYNC))
        else:
            session.execute(delete(KnownListMatch).execution_options(**_NO_SYNC))
            session.execute(delete(AccountUsage).execution_options(**_NO_SYNC))
    with get_db() as session:
        tables.do_not_wait(session)
        _write_state(session, switch, keeper)
    if switch.is_active:
        with get_db() as session:
            tables.do_not_wait(session)
            _carry_over(session)


_stop = threading.Event()


def start(switch: Switch, keeper: Optional[Keeper]) -> threading.Thread:
    """For the process that serves the site, see backend/wsgi.py.  Runs at once and then every minute."""
    _stop.clear()

    def loop() -> None:
        last: Optional[str] = None
        while True:
            try:
                run_once(switch, keeper)
                last = None
            except Exception as exc:  # noqa: BLE001 - the next minute is another try
                problem = describe_exception(exc)
                if problem != last:             # not the same line every minute
                    log.warning("The tables of the known lists could not be tidied up: %s", problem)
                last = problem
            if _stop.wait(EVERY_SECONDS):
                return

    thread = threading.Thread(target=loop, name="known-lists", daemon=True)
    thread.start()
    return thread


def stop() -> None:
    """For tests."""
    _stop.set()
