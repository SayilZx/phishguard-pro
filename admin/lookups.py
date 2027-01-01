"""
What the pages show.  Every query names its columns: password and token hashes, IP addresses,
scanned links and messages, sessions and email links are never read for a page.
"""

from __future__ import annotations

from datetime import datetime, time, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import Date, and_, case, cast, func, literal, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from admin.changes import RIGHT_PASSWORD
from admin.models import Admin, AdminLog
from backend import corrections as corrections_of
from backend.accounts import invitations as invitations_of
from backend.community_db.models import (
    APIConsumer, GenuineReport, Invitation, KnownListCounts, KnownListState, KnownListUsage, LimitHits, PhishingReport,
    ScanRecord, SiteCorrection, User,
)
from backend.community_db.shared_link import shared_link
from backend.limit_hits import KINDS
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM
from backend.utils.logger import describe_exception, get_logger

log = get_logger(__name__)

PAGE_SIZE = 50
MAX_ID = 2 ** 31 - 1        # of an integer column


def _page(session: Session, query, page: int) -> tuple[list, bool]:
    rows = session.execute(query.limit(PAGE_SIZE + 1).offset((page - 1) * PAGE_SIZE)).all()
    return rows[:PAGE_SIZE], len(rows) > PAGE_SIZE


# --- Overview ---------------------------------------------------------------------------

def google_check(session: Session, first) -> dict[str, Any]:
    """How the check against Google's list stands.  Only totals: no link, no account, no value of a setting."""
    try:
        with session.begin_nested():
            state = session.get(KnownListState, "google")
            if state is None:
                return {"state": "off", "problem": None}
            name = "google-test" if state.state == "stand-in" else "google"
            month = cast(func.date_trunc("month", func.timezone("UTC", func.now())), Date)
            used = session.scalar(select(KnownListUsage.used).where(KnownListUsage.list == name, KnownListUsage.month == month))
            kinds = session.execute(
                select(KnownListCounts.kind, func.sum(KnownListCounts.count).label("count"))
                .where(KnownListCounts.list == name, KnownListCounts.day >= first)
                .group_by(KnownListCounts.kind).order_by(KnownListCounts.kind)).all()
            return {"state": state.state, "problem": state.problem, "used": used or 0, "limit": state.monthly_limit,
                    "last_ok": state.last_ok_at, "kinds": [{"kind": row.kind, "count": int(row.count)} for row in kinds]}
    except SQLAlchemyError as exc:
        log.warning("The state of the Google check could not be read: %s", describe_exception(exc))
        return {"state": "unknown", "problem": None}


def cert_list(session: Session, first) -> dict[str, Any]:
    """How our copy of the CERT Polska Warning List stands.  Only totals: no link and no entry."""
    try:
        with session.begin_nested():
            state = session.get(KnownListState, "cert")
            if state is None:
                return {"state": "off", "problem": None}
            name = "cert-test" if state.state == "stand-in" else "cert"
            rows = session.execute(select(KnownListCounts.kind, KnownListCounts.day, KnownListCounts.count).where(
                KnownListCounts.list == name, KnownListCounts.day >= first)).all()
            # Numbers of now are those of the last day on which the public site wrote them
            now: dict[str, int] = {}
            for row in sorted(rows, key=lambda row: row.day):
                if row.kind.startswith("now-"):
                    now[row.kind.removeprefix("now-").replace("-", "_")] = int(row.count)
            kinds: dict[str, int] = {}
            for row in rows:
                if not row.kind.startswith("now-"):
                    kinds[row.kind] = kinds.get(row.kind, 0) + int(row.count)
            return {"state": state.state, "problem": state.problem, "list_from": state.last_ok_at, "now": now, "kinds": kinds}
    except SQLAlchemyError as exc:
        log.warning("The state of the CERT list could not be read: %s", describe_exception(exc))
        return {"state": "unknown", "problem": None}


def overview(session: Session, days: int) -> dict[str, Any]:
    today = session.scalar(select(cast(func.timezone("UTC", func.now()), Date)))
    first = today - timedelta(days=days - 1)
    start = datetime.combine(first, time.min, timezone.utc)
    score = ScanRecord.combined_score
    day = cast(func.timezone("UTC", ScanRecord.scanned_at), Date)
    counted = {row.day: row for row in session.execute(
        select(day.label("day"), func.count(ScanRecord.id).label("total"),
               func.count(ScanRecord.id).filter(score < MEDIUM_FROM).label("low"),
               func.count(ScanRecord.id).filter(score > HIGH_ABOVE).label("high"))
        .where(ScanRecord.scanned_at >= start).group_by(day))}
    checks = []
    for past in range(days):
        date = today - timedelta(days=past)
        row = counted.get(date)
        total, low, high = (row.total, row.low, row.high) if row else (0, 0, 0)
        checks.append({"day": date, "total": total, "low": low, "medium": total - low - high, "high": high})
    accounts = session.execute(select(
        func.count(User.id).label("total"), func.count(User.confirmed_at).label("confirmed"),
        func.count(User.id).filter(User.created_at >= start).label("new"),
        func.count(User.paused_at).label("paused"))).one()
    hits = dict(session.execute(select(LimitHits.kind, func.sum(LimitHits.count))
                                .where(LimitHits.day >= first).group_by(LimitHits.kind)).all())
    return {"accounts": dict(accounts._mapping), "checks": checks,
            "totals": {name: sum(row[name] for row in checks) for name in ("total", "low", "medium", "high")},
            "limits": [{"kind": kind, "count": int(hits.get(kind, 0))} for kind in KINDS],
            "google": google_check(session, first),
            "cert": cert_list(session, first),
            "limits_since": session.scalar(select(func.min(LimitHits.day))),
            "wrong_codes": session.scalar(select(func.count(AdminLog.id)).where(
                AdminLog.at >= start, AdminLog.action == "sign-in-failed", AdminLog.detail == RIGHT_PASSWORD))}


# --- Accounts ---------------------------------------------------------------------------

def person(session: Session, user_id: Optional[int]) -> Optional[dict[str, Any]]:
    row = session.execute(select(User.id, User.email, User.created_at, User.confirmed_at, User.paused_at,
                                 User.checks_per_minute, User.checks_per_day).where(User.id == (user_id or 0))).first()
    if row is None:
        return None
    return {"id": row.id, "email": row.email, "joined": row.created_at, "confirmed": row.confirmed_at is not None,
            "paused": row.paused_at is not None, "checks_per_minute": row.checks_per_minute,
            "checks_per_day": row.checks_per_day,
            "checks": session.scalar(select(func.count(ScanRecord.id)).where(ScanRecord.user_id == row.id)),
            "token_count": session.scalar(select(func.count(APIConsumer.id)).where(_tokens_of(row.id)))}


def _tokens_of(user_id: int):
    return and_(APIConsumer.user_id == user_id, APIConsumer.is_active.is_(True))


def tokens(session: Session, user_id: int) -> list[dict[str, Any]]:
    rows = session.execute(select(APIConsumer.id, APIConsumer.org_name.label("name"), APIConsumer.created_at,
                                  APIConsumer.last_seen_at.label("last_used_at"))
                           .where(_tokens_of(user_id)).order_by(APIConsumer.id))
    return [dict(row._mapping) for row in rows]


# --- Keys of organisations ----------------------------------------------------------------

def _keys():
    checks = (select(func.count(ScanRecord.id)).where(ScanRecord.consumer_id == APIConsumer.id)
              .correlate(APIConsumer).scalar_subquery())
    return select(
        APIConsumer.id, APIConsumer.org_name.label("name"),
        func.coalesce(APIConsumer.contact_note, APIConsumer.email).label("contact"),
        APIConsumer.rate_limit_rpm.label("limit"), APIConsumer.checks_per_day.label("day_limit"), APIConsumer.created_at,
        APIConsumer.last_seen_at.label("last_used_at"), checks.label("checks"), APIConsumer.is_active,
    ).where(APIConsumer.user_id.is_(None))


def keys(session: Session, page: int) -> tuple[list[dict], bool]:
    rows, has_next = _page(session, _keys().order_by(APIConsumer.id.desc()), page)
    return [dict(row._mapping) for row in rows], has_next


def key(session: Session, key_id: int) -> Optional[dict[str, Any]]:
    row = session.execute(_keys().where(APIConsumer.id == key_id)).first() if key_id <= MAX_ID else None
    return dict(row._mapping) if row else None


# --- Reports --------------------------------------------------------------------------------

def _pairs(one, other):
    """Rows of one table of reports, each with the row of the other one for the same link."""
    phishing, genuine = (one, other) if one is PhishingReport else (other, one)
    return select(
        one.id.label("id"), literal(_KINDS[one]).label("kind"), one.url.label("url"),
        func.coalesce(phishing.report_count, 0).label("said_phishing"),
        func.coalesce(genuine.report_count, 0).label("said_genuine"),
        func.coalesce(phishing.improve_count, 0).label("improve_phishing"),
        func.coalesce(genuine.improve_count, 0).label("improve_genuine"),
        # These two leave out a row that does not exist
        func.least(one.created_at, other.created_at).label("first"),
        func.greatest(one.updated_at, other.updated_at).label("last"),
        func.greatest(one.reviewed_at, other.reviewed_at).label("reviewed"),
        or_(*(and_(table.id.is_not(None), or_(table.reviewed_at.is_(None), table.updated_at > table.reviewed_at))
              for table in (one, other))).label("is_new"),
    ).select_from(one).outerjoin(other, other.url == one.url)


_KINDS = {PhishingReport: "phishing", GenuineReport: "genuine"}
REPORTS = {kind: table for table, kind in _KINDS.items()}


def _address(url: Optional[str]) -> Optional[str]:
    """Older rows hold a full link, with whatever was in it."""
    try:
        return shared_link(url) if url else None
    except Exception as exc:  # noqa: BLE001 - one odd link must not hide the whole list
        log.warning("A reported link could not be shortened: %s", describe_exception(exc))
        return None


def _report(row) -> dict[str, Any]:
    found = dict(row._mapping)
    found["address"] = _address(found.pop("url"))
    found["href"] = f"/reports/{'genuine/' if row.kind == 'genuine' else ''}{row.id}"
    return found


def reports(session: Session, page: int) -> tuple[list[dict], bool]:
    """One entry for each link, whatever people said about it."""
    only_genuine = _pairs(GenuineReport, PhishingReport).where(PhishingReport.id.is_(None))
    found = _pairs(PhishingReport, GenuineReport).union_all(only_genuine).subquery()
    rows, has_next = _page(session, select(found).order_by(found.c.last.desc(), found.c.kind, found.c.id.desc()), page)
    return [_report(row) for row in rows], has_next


def report(session: Session, kind: str, report_id: int) -> Optional[dict[str, Any]]:
    if report_id > MAX_ID:
        return None
    one, other = ((PhishingReport, GenuineReport) if kind == "phishing" else (GenuineReport, PhishingReport))
    row = session.execute(_pairs(one, other).where(one.id == report_id).limit(1)).first()
    return _report(row) if row else None


# --- Corrections ------------------------------------------------------------------------------

_HAS_EXPIRED = SiteCorrection.expires_at <= func.now()
_CORRECTIONS = select(
    SiteCorrection.id, SiteCorrection.kind, SiteCorrection.host, SiteCorrection.path,
    SiteCorrection.created_at.label("started"), SiteCorrection.expires_at.label("ends"),
    SiteCorrection.ended_at.label("ended"),
    # One that expired gets the same time as its end when its address is used again
    case((and_(SiteCorrection.expires_at.is_not(None), _HAS_EXPIRED,
               or_(SiteCorrection.ended_at.is_(None), SiteCorrection.ended_at >= SiteCorrection.expires_at)), "expired"),
         (SiteCorrection.ended_at.is_not(None), "ended"), else_="active").label("state"))


def _correction(row) -> dict[str, Any]:
    found = dict(row._mapping)
    found["address"] = corrections_of.written(found.pop("host"), found.pop("path"))
    found["href"] = f"/corrections/{row.id}"
    return found


def corrections(session: Session, page: int) -> tuple[list[dict], bool]:
    rows, has_next = _page(session, _CORRECTIONS.order_by(SiteCorrection.id.desc()), page)
    return [_correction(row) for row in rows], has_next


def correction(session: Session, correction_id: int) -> Optional[dict[str, Any]]:
    row = (session.execute(_CORRECTIONS.where(SiteCorrection.id == correction_id)).first()
           if correction_id <= MAX_ID else None)
    return _correction(row) if row else None


# --- Invitations ------------------------------------------------------------------------------

# Without the hashes: nobody needs them to look after invitations
_INVITATIONS = select(Invitation.id, invitations_of.STATE.label("state"), Invitation.created_at,
                      Invitation.expires_at, Invitation.used_at, Invitation.cancelled_at)


def invitations(session: Session, page: int) -> tuple[list[dict], bool]:
    rows, has_next = _page(session, _INVITATIONS.order_by(Invitation.id.desc()), page)
    return [dict(row._mapping) for row in rows], has_next


def invitation(session: Session, invitation_id: int) -> Optional[dict[str, Any]]:
    row = (session.execute(_INVITATIONS.where(Invitation.id == invitation_id)).first()
           if invitation_id <= MAX_ID else None)
    return dict(row._mapping) if row else None


# --- The log ----------------------------------------------------------------------------------

def entries(session: Session, page: int) -> tuple[list[dict], bool]:
    rows, has_next = _page(session, select(
        AdminLog.at, Admin.name.label("who"), AdminLog.action, AdminLog.target_type, AdminLog.target_id,
        AdminLog.detail, AdminLog.reason,
    ).outerjoin(Admin, Admin.id == AdminLog.admin_id).order_by(AdminLog.id.desc()), page)
    return [dict(row._mapping) for row in rows], has_next
