"""
backend/community_db/feedback.py
================================
What people say a scan really was, and how many say so about a link.

    phishing    reported_at is set, report_confirmed is true
    genuine     reported_at is set, report_confirmed is false
    unsure      reported_at is set, report_confirmed is NULL: it counts for nothing

Every scan has at most one answer, and its owner may change it at any time.  The answer stays
with the scan.  phishing_reports and genuine_reports hold only the site and path of a link and
how many people said so, never who.

Counts
------
An owner is an account with all its tokens, or a key without an account.  Each owner counts
once for a link and an answer, however many scans of the link they have.  So a count changes by
(the owner has such a scan now) minus (they had one before), and the same goes for
improve_count and the scans whose owner lets us use them.  scan_records.feedback_link holds what
an answer counts for, so nothing has to be worked out again to take it back.

A row that nobody stands behind any more is removed.  Deleting scans or an account takes back
the answers first.  A row that an admin removed is not counted down later: the scans that
counted for it forget their link, see remove_link().

Locks are taken in this order: the owner, the links (queries.lock_links), and then rows.  With the
first, two answers of one owner cannot both think that they are the only one.

The caller commits, see get_db().
"""

from __future__ import annotations

from typing import Any, NamedTuple, Optional

from sqlalchemy import Integer, cast, delete, func, select, update
from sqlalchemy.orm import Session

from backend.community_db.models import APIConsumer, GenuineReport, PhishingReport, ScanRecord, User
from backend.community_db.queries import get_owned_scan, lock_links, owned_by
from backend.community_db.shared_link import shared_link
from backend.url_extractor.url_risk import MEDIUM_FROM
from backend.utils.logger import get_logger

log = get_logger(__name__)

PHISHING, GENUINE, UNSURE = "phishing", "genuine", "unsure"
_SAVED_AS = {PHISHING: True, GENUINE: False, UNSURE: None}
TABLES = {PHISHING: PhishingReport, GENUINE: GenuineReport}

_NO_SYNC = {"synchronize_session": False}


class Saved(NamedTuple):
    link: Optional[str]         # what the answer counts for
    report_id: Optional[int]
    is_new: bool                # somebody who did not count before counts now
    may_improve: bool


class AlreadyAnswered(Exception):
    """Only for a caller that wants to answer once."""


# --- What is shared ---------------------------------------------------------------------

def link_to_share(answer: str, url: Optional[str], message: Optional[str],
                  url_score: Optional[float]) -> Optional[str]:
    """
    Site and path of the submitted link that this answer counts for, or None.

    When a scan had a message too, "phishing" counts for the link only if its own score was at
    least MEDIUM_RISK.  Otherwise a harmless link that was sent with a dangerous message would
    be listed as phishing for everyone.
    """
    if answer == UNSURE or not url:
        return None
    if answer == PHISHING and message and (url_score or 0.0) < MEDIUM_FROM:
        return None
    return shared_link(url)


def shares(url: Optional[str], message: Optional[str], url_score: Optional[float]) -> dict[str, Optional[str]]:
    """What each answer would share, so that a page can show it before anybody answers."""
    return {answer: link_to_share(answer, url, message, url_score) for answer in (PHISHING, GENUINE)}


# --- Answering ----------------------------------------------------------------------------

def lock_owner(session: Session, consumer_id: Optional[int] = None, user_id: Optional[int] = None) -> bool:
    """
    One change of answers at a time for this owner, until the transaction ends.

    Returns:
        True if an admin has paused the account.  Nobody can pause it before the end either.
    """
    if user_id is not None:
        row = session.execute(select(User.paused_at).where(User.id == user_id)
                              .with_for_update(key_share=True)).first()
        return row is not None and row.paused_at is not None
    session.execute(select(APIConsumer.id).where(APIConsumer.id == consumer_id).with_for_update(key_share=True))
    return False


def _standing(session: Session, owner: dict[str, Any], links: set[str]) -> dict[tuple[str, bool], bool]:
    """``(link, is phishing) -> may be used to improve`` for what this owner says about these links."""
    rows = session.execute(
        select(ScanRecord.feedback_link, ScanRecord.report_confirmed,
               func.bool_or(func.coalesce(ScanRecord.feedback_may_improve, False)))
        .where(owned_by(**owner), ScanRecord.feedback_link.in_(links), ScanRecord.report_confirmed.is_not(None))
        .group_by(ScanRecord.feedback_link, ScanRecord.report_confirmed))
    return {(link, confirmed): may_improve for link, confirmed, may_improve in rows}


def _count(session: Session, answer: str, link: str, people: int, improve: int, scan: ScanRecord) -> Optional[int]:
    """Change the counts of a link.  Returns the number of its row, None if there is none."""
    table = TABLES[answer]
    row = session.scalars(select(table).where(table.url == link).order_by(table.id).limit(1).with_for_update()
                          .execution_options(populate_existing=True)).first()
    if row is None:
        if people <= 0:
            return None
        row = table(url=link, report_count=0, improve_count=0)
        if answer == PHISHING:
            row.source, row.attack_types, row.confidence = "community", [], 0.0
        session.add(row)
    row.report_count += people
    if row.report_count <= 0:
        session.delete(row)
        session.flush()
        return None
    row.improve_count = min(max(row.improve_count + improve, 0), row.report_count)
    if people > 0:
        # Not the start of the transaction: an admin may have looked at the row since then
        row.updated_at = func.clock_timestamp()
        if answer == PHISHING:
            _describe(row, scan)
    elif improve or people:
        row.updated_at = table.updated_at       # as it was: this is no new report
    session.flush()
    return row.id


def _describe(row: PhishingReport, scan: ScanRecord) -> None:
    """The kinds of pressure, and the scores of the scan that was surest."""
    row.attack_types = sorted({*(row.attack_types or []), *(scan.cues_detected or [])})
    confidence = (scan.url_score if scan.message_scanned else scan.combined_score) or 0.0
    if confidence > (row.confidence or 0.0) or row.combined_score is None:
        row.confidence = max(confidence, row.confidence or 0.0)
        row.url_score, row.nlp_score, row.combined_score = scan.url_score, scan.nlp_score, scan.combined_score


def save_answer(session: Session, scan_id: int, owner: dict[str, Any], answer: str, may_improve: bool,
                once: bool = False, counts: bool = True) -> Optional[Saved]:
    """
    Save the owner's answer on a scan, or put it in the place of an earlier one.

    Take lock_owner() first.

    Args:
        owner:       ``user_id`` or ``consumer_id``, see queries.owned_by().
        may_improve: The owner lets us use the link and the answer to improve the checks.
        once:        Refuse if the scan has an answer already.
        counts:      False for an answer that only stays with the scan.

    Returns:
        None if there is no such scan of this owner.

    Raises:
        AlreadyAnswered: With ``once``.
    """
    scan = get_owned_scan(session, scan_id, **owner)
    if scan is None:
        return None
    link = (link_to_share(answer, scan.url_scanned, scan.message_scanned, scan.url_score) if counts else None)
    may_improve = may_improve and link is not None      # without a link there is nothing to use
    # Because of the lock on the owner the old link can only be forgotten now, not become another
    links = {found for found in (scan.feedback_link, link) if found}
    lock_links(session, *links)
    scan = session.scalars(select(ScanRecord).where(ScanRecord.id == scan_id).with_for_update()
                           .execution_options(populate_existing=True)).first()
    if scan is None:
        return None
    if once and scan.reported_at is not None:
        raise AlreadyAnswered
    before = _standing(session, owner, links)
    scan.reported_at, scan.report_confirmed = func.now(), _SAVED_AS[answer]
    scan.feedback_link, scan.feedback_may_improve = link, may_improve
    session.flush()
    after = _standing(session, owner, links)

    report_id, is_new = None, False
    for link_of, is_phishing in sorted({*before, *after}):
        key, kind = (link_of, is_phishing), PHISHING if is_phishing else GENUINE
        people = (key in after) - (key in before)
        number = _count(session, kind, link_of, people,
                        int(after.get(key, False)) - int(before.get(key, False)), scan)
        if link_of == link and kind == answer:
            report_id, is_new = number, people > 0
    # Without the answer and the scan: next to the line about the check they would tell who said what
    log.info("An answer about a result was saved.")
    return Saved(link, report_id, is_new, may_improve)


# --- Taking back ----------------------------------------------------------------------------

def take_back_all(session: Session, user_id: int) -> None:
    """
    Nothing that this account said counts any more.  Lock the account first, and then delete
    its scans or the account.
    """
    mine = (ScanRecord.user_id == user_id, ScanRecord.feedback_link.is_not(None))
    links = session.scalars(select(ScanRecord.feedback_link).where(*mine).distinct()).all()
    if not links:
        return
    lock_links(session, *links)
    for answer, table in TABLES.items():
        # Read after the locks: an admin may have removed a report meanwhile
        said = (select(ScanRecord.feedback_link.label("link"),
                       cast(func.bool_or(func.coalesce(ScanRecord.feedback_may_improve, False)), Integer)
                       .label("improve"))
                .where(*mine, ScanRecord.report_confirmed.is_(_SAVED_AS[answer]))
                .group_by(ScanRecord.feedback_link).subquery())
        first = select(func.min(table.id)).where(table.url == said.c.link).correlate(said).scalar_subquery()
        changed = session.execute(
            update(table).where(table.url == said.c.link, table.id == first)
            .values(report_count=table.report_count - 1, updated_at=table.updated_at,
                    improve_count=func.greatest(table.improve_count - said.c.improve, 0))
            .returning(table.id, table.report_count).execution_options(**_NO_SYNC)).all()
        empty = [row.id for row in changed if row.report_count <= 0]
        if empty:
            session.execute(delete(table).where(table.id.in_(empty)).execution_options(**_NO_SYNC))
    session.execute(update(ScanRecord).where(*mine).values(feedback_link=None).execution_options(**_NO_SYNC))


def remove_link(session: Session, link: str) -> dict[str, int]:
    """
    Remove both kinds of report of a link, for an admin.  Lock the link first.

    The scans keep their answers.  They count for nothing now, and a new answer counts again.
    """
    removed = {}
    for answer, table in TABLES.items():
        rows = session.execute(delete(table).where(table.url == link).returning(table.report_count)
                               .execution_options(**_NO_SYNC)).scalars().all()
        removed[answer] = sum(rows)
    session.execute(update(ScanRecord).where(ScanRecord.feedback_link == link).values(feedback_link=None)
                    .execution_options(**_NO_SYNC))
    return removed
