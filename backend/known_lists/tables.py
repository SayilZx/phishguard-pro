"""
backend/known_lists/tables.py
=============================
What keeper.py, check.py and upkeep.py share about the tables known_list_*.

Every hash is keyed and has a purpose of its own, so nobody can compare one with another table.
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterable, Optional

from sqlalchemy import Date, cast, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.accounts.keyed import keyed_hash
from backend.community_db.models import KnownListCounts, KnownListMatch

GOOGLE, GOOGLE_TEST = "google", "google-test"


def list_name(is_test: bool) -> str:
    """Answers of the stand-in are kept apart, so that they can never pass for real ones."""
    return GOOGLE_TEST if is_test else GOOGLE


# --- Hashes ------------------------------------------------------------------

def fingerprint_of(address: str) -> str:
    return keyed_hash("known-list-address", address)


def owner_of(limit_key: str) -> str:
    """``limit_key`` is what all limits of the account are counted under, see User.counted_as()."""
    return keyed_hash("known-list-owner", limit_key)


def given_up(address_hash: str) -> str:
    """Where the count of a given-up email address waits.  ``address_hash`` as in given_up_addresses."""
    return keyed_hash("known-list-given-up", address_hash)


# --- Time, always that of the database and in UTC ----------------------------

def this_month():
    return cast(func.date_trunc("month", func.timezone("UTC", func.now())), Date)


def today():
    return cast(func.timezone("UTC", func.now()), Date)


def do_not_wait(session: Session) -> None:
    """A row that somebody holds, or a slow database, must not hold up a check."""
    session.execute(text("SET LOCAL lock_timeout = '1000ms'"))
    session.execute(text("SET LOCAL statement_timeout = '1500ms'"))


# --- Numbers and matches -----------------------------------------------------

def count(session: Session, name: str, kind: str) -> None:
    query = insert(KnownListCounts).values(list=name, day=today(), kind=kind, count=1)
    session.execute(query.on_conflict_do_update(
        index_elements=[KnownListCounts.list, KnownListCounts.day, KnownListCounts.kind],
        set_={"count": KnownListCounts.count + 1}))


def set_count(session: Session, name: str, kind: str, number: int) -> None:
    """A number of now instead of one that grows."""
    session.execute(insert(KnownListCounts).values(list=name, day=today(), kind=kind, count=number).on_conflict_do_update(
        index_elements=[KnownListCounts.list, KnownListCounts.day, KnownListCounts.kind], set_={"count": number}))


def save_match(session: Session, name: str, fingerprint: str, kinds: Iterable[str], expires_at: datetime) -> None:
    values = {"kinds": ",".join(kinds), "expires_at": expires_at}
    session.execute(insert(KnownListMatch).values(list=name, fingerprint=fingerprint, **values)
                    .on_conflict_do_update(index_elements=[KnownListMatch.list, KnownListMatch.fingerprint], set_=values))


def find_matches(session: Session, name: str, fingerprints: Iterable[str]) -> dict[str, dict]:
    """The matches that are still in date, in the form of an answer of the keeper."""
    wanted = set(fingerprints)
    if not wanted:
        return {}
    rows = session.execute(select(KnownListMatch.fingerprint, KnownListMatch.kinds, KnownListMatch.expires_at).where(
        KnownListMatch.list == name, KnownListMatch.fingerprint.in_(wanted), KnownListMatch.expires_at > func.now()))
    return {row.fingerprint: match_answer(row.kinds.split(","), row.expires_at) for row in rows}


def match_answer(kinds: Iterable[str], expires_at: datetime) -> dict:
    return {"state": "match", "kinds": list(kinds), "expires_at": expires_at.isoformat()}


def answer(state: str, reason: Optional[str] = None) -> dict:
    return {"state": state, "reason": reason}
