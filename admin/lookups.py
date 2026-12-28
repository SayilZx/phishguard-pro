"""
What the pages show.  Every query names its columns: password and token hashes, IP addresses,
scanned links and messages, sessions and email links are never read for a page.
"""

from __future__ import annotations

from datetime import datetime, time, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import Date, and_, cast, func, select
from sqlalchemy.orm import Session

from admin.changes import RIGHT_PASSWORD
from admin.models import Admin, AdminLog
from backend.community_db.models import APIConsumer, LimitHits, PhishingReport, ScanRecord, User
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
            "limits_since": session.scalar(select(func.min(LimitHits.day))),
            "wrong_codes": session.scalar(select(func.count(AdminLog.id)).where(
                AdminLog.at >= start, AdminLog.action == "sign-in-failed", AdminLog.detail == RIGHT_PASSWORD))}


# --- Accounts ---------------------------------------------------------------------------

def person(session: Session, user_id: Optional[int]) -> Optional[dict[str, Any]]:
    row = session.execute(select(User.id, User.email, User.created_at, User.confirmed_at, User.paused_at,
                                 User.checks_per_minute).where(User.id == (user_id or 0))).first()
    if row is None:
        return None
    return {"id": row.id, "email": row.email, "joined": row.created_at, "confirmed": row.confirmed_at is not None,
            "paused": row.paused_at is not None, "checks_per_minute": row.checks_per_minute,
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
        APIConsumer.rate_limit_rpm.label("limit"), APIConsumer.created_at,
        APIConsumer.last_seen_at.label("last_used_at"), checks.label("checks"), APIConsumer.is_active,
    ).where(APIConsumer.user_id.is_(None))


def keys(session: Session, page: int) -> tuple[list[dict], bool]:
    rows, has_next = _page(session, _keys().order_by(APIConsumer.id.desc()), page)
    return [dict(row._mapping) for row in rows], has_next


def key(session: Session, key_id: int) -> Optional[dict[str, Any]]:
    row = session.execute(_keys().where(APIConsumer.id == key_id)).first() if key_id <= MAX_ID else None
    return dict(row._mapping) if row else None


# --- Reports --------------------------------------------------------------------------------

_REPORTS = select(PhishingReport.id, PhishingReport.url, PhishingReport.report_count,
                  PhishingReport.created_at, PhishingReport.updated_at)


def _address(url: Optional[str]) -> Optional[str]:
    """Older rows hold a full link, with whatever was in it."""
    try:
        return shared_link(url) if url else None
    except Exception as exc:  # noqa: BLE001 - one odd link must not hide the whole list
        log.warning("A reported link could not be shortened: %s", describe_exception(exc))
        return None


def _report(row) -> dict[str, Any]:
    return {"id": row.id, "address": _address(row.url), "count": row.report_count, "first": row.created_at,
            "last": row.updated_at}


def reports(session: Session, page: int) -> tuple[list[dict], bool]:
    rows, has_next = _page(session, _REPORTS.order_by(PhishingReport.updated_at.desc(),
                                                      PhishingReport.id.desc()), page)
    return [_report(row) for row in rows], has_next


def report(session: Session, report_id: int) -> Optional[dict[str, Any]]:
    row = session.execute(_REPORTS.where(PhishingReport.id == report_id)).first() if report_id <= MAX_ID else None
    return _report(row) if row else None


# --- The log ----------------------------------------------------------------------------------

def entries(session: Session, page: int) -> tuple[list[dict], bool]:
    rows, has_next = _page(session, select(
        AdminLog.at, Admin.name.label("who"), AdminLog.action, AdminLog.target_type, AdminLog.target_id,
        AdminLog.detail, AdminLog.reason,
    ).outerjoin(Admin, Admin.id == AdminLog.admin_id).order_by(AdminLog.id.desc()), page)
    return [dict(row._mapping) for row in rows], has_next
