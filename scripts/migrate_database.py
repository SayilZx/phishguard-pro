"""
scripts/migrate_database.py
============================
Bring an existing Tabbas database up to the current schema.

    python scripts/migrate_database.py
    python scripts/migrate_database.py --undo-known-lists delete-known-lists
    python scripts/migrate_database.py --undo-guidance
    python scripts/migrate_database.py --undo-invitations delete-invitations
    python scripts/migrate_database.py --undo-feedback delete-feedback
    python scripts/migrate_database.py --undo-admin delete-admin-log
    python scripts/migrate_database.py --undo-email-change
    python scripts/migrate_database.py --undo-accounts delete-all-accounts

Back up the database and stop the application first.

What it does, in one transaction
--------------------------------
  1. Creates any missing tables.
  2. api_consumers: replaces the plain-text api_token column with token_hash.
     Existing tokens are hashed in place, so they keep working, except tokens
     containing whitespace: those cannot be sent any more and must be reissued.
  3. Deactivates the fixed seed token that was published in the source code.
  4. scan_records: adds consumer_id, reported_at and report_confirmed.  Older scans have no known
     owner, so they stay stored but no API caller can read them.
  5. Accounts: adds the tables users, user_sessions, email_links and known_browsers, and an
     empty column user_id to api_consumers and scan_records.  Existing tokens and scans keep
     their values and belong to no account.
  6. Changing the email address: adds the table given_up_addresses and the empty columns
     users.limit_key, users.limit_key_until and email_links.new_email.  With this update
     the limits of an account are counted under its number and no longer under its address,
     so the counts of all accounts start anew once.  The version of the app before this
     step also works with the updated database.
  7. The admin site: adds the empty columns users.paused_at, users.checks_per_minute and
     api_consumers.contact_note, the table limit_hits, and the tables of admin/models.py with
     the triggers that protect the action log.  Running this again puts the triggers back if
     somebody changed them.
  8. Feedback and corrections: adds the tables genuine_reports and site_corrections, the columns
     improve_count and reviewed_at to phishing_reports, feedback_link and feedback_may_improve to
     scan_records, and checks_per_day to users and api_consumers.  Each older scan that was
     confirmed as phishing gets the link that its answer counts for, so that the answer can be
     changed or taken back.  The version of the app before this step also works with the updated
     database.  Answers that it saves are filled in when this is run again.
  9. Invitations: adds the table invitations.  No other table changes, and the version of the
     app before this step also works with the updated database, but there everybody can sign up.
 10. What to do about a result: adds the empty column medium_because to scan_records.  New
     scans of MEDIUM_RISK note there in one word why, so that the history can say the same as
     the new result.  Older scans keep the empty value.  The version of the app before this step
     also works with the updated database.

 11. The check against Google's list: adds five tables that begin with known_list_ and the empty
     column users.google_check, where a person's choice is saved.  It is needed even while that
     check is off.  The version of the app before this step also works with the updated database.

It is safe to run again: steps that are already done are skipped.  Afterwards
api_consumers is rewritten (VACUUM FULL) because PostgreSQL otherwise keeps
the old plain-text values in the table file.  Existing backups and WAL archives
still contain them.

--undo-known-lists takes back step 11 and nothing else.  It DELETES everybody's choice about
Google, the matches that are still in date and the number of calls of this month, so the words
"delete-known-lists" are needed.  After the step is made again everybody is asked again, and the
count of this month starts at 0: Google's own count does not.

--undo-guidance takes back step 10 and nothing else.  Every scan stays, without that one word.

--undo-invitations takes back step 9 and nothing else.  It DELETES every invitation, also the open
ones, so the words "delete-invitations" are needed.  Accounts that were made with one stay.

--undo-feedback takes back step 8 and nothing else.  It DELETES every report of a link as
genuine, every correction and every daily limit that an admin set, so the words
"delete-feedback" are needed.  Reports of phishing and their counts stay, and each scan still
knows its answer.

--undo-admin takes back steps 7 to 11.  It DELETES every admin, the whole action
log and every invitation, which nobody could make or cancel without the admin site, so the words "delete-admin-log" are needed.  Paused accounts are active again, because
the older app does not know what a pause is.  Accounts, scans, tokens and reports of phishing
stay.

--undo-email-change takes back step 6 and nothing else.  Links for a change that is still
open stop working.  Every account, scan and API token stays.

--undo-accounts takes back steps 5 to 11.  It DELETES every account with its
scans and API tokens, the admins with their log and every invitation, so the words "delete-all-accounts" are
needed.  Tokens without an
account, their scans and the confirmed reports stay.
"""

import argparse

import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import SQLAlchemyError

import backend.community_db.models  # noqa: F401  (registers the tables)
from admin.models import create_admin_tables, drop_admin_tables
from backend.community_db.db_connector import SCHEMA_LOCK_ID, Base, engine
from backend.community_db.feedback import PHISHING, link_to_share
from backend.utils.logger import describe_exception

# SHA-256 of the fixed token that scripts/seed_database.py used to insert
PUBLISHED_SEED_TOKEN_HASH = "ab9ff2c4541141a1b5fbd3989f9856b9156b2a1b622e2f72954c162302b066ee"


def _columns(conn: Connection, table: str) -> set[str]:
    return {column["name"] for column in inspect(conn).get_columns(table)}


def _migrate_tokens(conn: Connection) -> list[int]:
    """Hash plain-text tokens.  Returns consumers whose token needs reissuing."""
    columns = _columns(conn, "api_consumers")
    unusable: list[int] = []

    if "token_hash" not in columns:
        conn.execute(text("ALTER TABLE api_consumers ADD COLUMN token_hash VARCHAR(64)"))
    if "api_token" in columns:
        # While the old column exists it is the truth: recompute every hash, in
        # case an interrupted earlier attempt left wrong ones behind.
        conn.execute(text(
            "ALTER TABLE api_consumers DROP CONSTRAINT IF EXISTS uq_api_consumers_token_hash"
        ))
        conn.execute(text(
            "UPDATE api_consumers SET token_hash = "
            "coalesce(encode(sha256(convert_to(api_token, 'UTF8')), 'hex'), token_hash)"
        ))
        unusable = list(conn.execute(text(
            "SELECT id FROM api_consumers WHERE api_token ~ '[[:space:]]' ORDER BY id"
        )).scalars())
        # Also drops the old column's index and unique constraints
        conn.execute(text("ALTER TABLE api_consumers DROP COLUMN api_token"))

    conn.execute(text("ALTER TABLE api_consumers ALTER COLUMN token_hash SET NOT NULL"))
    unique = {c["name"] for c in inspect(conn).get_unique_constraints("api_consumers")}
    if "uq_api_consumers_token_hash" not in unique:
        conn.execute(text(
            "ALTER TABLE api_consumers "
            "ADD CONSTRAINT uq_api_consumers_token_hash UNIQUE (token_hash)"
        ))
    return unusable


def _migrate_scans(conn: Connection) -> None:
    conn.execute(text("ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS consumer_id INTEGER"))
    conn.execute(text(
        "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS reported_at TIMESTAMP WITH TIME ZONE"
    ))
    conn.execute(text(
        "ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS report_confirmed BOOLEAN"
    ))
    foreign_keys = {fk["name"] for fk in inspect(conn).get_foreign_keys("scan_records")}
    if "fk_scan_records_consumer_id" not in foreign_keys:
        conn.execute(text(
            "ALTER TABLE scan_records ADD CONSTRAINT fk_scan_records_consumer_id "
            "FOREIGN KEY (consumer_id) REFERENCES api_consumers (id) ON DELETE SET NULL"
        ))
    conn.execute(text(
        "CREATE INDEX IF NOT EXISTS ix_scan_records_consumer_scanned "
        "ON scan_records (consumer_id, scanned_at)"
    ))


# The account parts of the two older tables: table -> constraint and index
_USER_COLUMNS = {
    "api_consumers": ("fk_api_consumers_user_id", "ix_api_consumers_user_id", "user_id"),
    "scan_records": ("fk_scan_records_user_id", "ix_scan_records_user_scanned", "user_id, scanned_at"),
}
_ACCOUNT_TABLES = ("given_up_addresses", "known_browsers", "email_links", "user_sessions", "users")
# What changing the email address needs: (table, column, type)
_EMAIL_CHANGE_COLUMNS = (
    ("users", "limit_key", "VARCHAR(64)"),
    ("users", "limit_key_until", "TIMESTAMP WITH TIME ZONE"),
    ("email_links", "new_email", "VARCHAR(254)"),
)
# What the admin site needs in the tables of the public app
_ADMIN_COLUMNS = (
    ("users", "paused_at", "TIMESTAMP WITH TIME ZONE"),
    ("users", "checks_per_minute", "INTEGER"),
    ("api_consumers", "contact_note", "VARCHAR(200)"),
)
# What feedback, corrections and daily limits need in the older tables
_FEEDBACK_COLUMNS = (
    ("phishing_reports", "improve_count", "INTEGER NOT NULL DEFAULT 0"),
    ("phishing_reports", "reviewed_at", "TIMESTAMP WITH TIME ZONE"),
    ("scan_records", "feedback_link", "VARCHAR(2048)"),
    ("scan_records", "feedback_may_improve", "BOOLEAN"),
    ("users", "checks_per_day", "INTEGER"),
    ("api_consumers", "checks_per_day", "INTEGER"),
)
_FEEDBACK_TABLES = ("genuine_reports", "site_corrections")
_INVITATION_TABLE = "invitations"
_GUIDANCE_COLUMN = "medium_because"
_KNOWN_LIST_TABLES = ("known_list_matches", "known_list_state", "known_list_counts", "known_list_account_usage",
                      "known_list_usage")
_CHOICE_COLUMN = "google_check"
UNDO_WORDS = "delete-all-accounts"
UNDO_FEEDBACK_WORDS = "delete-feedback"
UNDO_ADMIN_WORDS = "delete-admin-log"
UNDO_INVITATIONS_WORDS = "delete-invitations"
UNDO_KNOWN_LISTS_WORDS = "delete-known-lists"


def _migrate_accounts(conn: Connection) -> None:
    """The new tables exist already, see create_all() in migrate()."""
    for table, (constraint, index, indexed) in _USER_COLUMNS.items():
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS user_id INTEGER"))
        if constraint not in {fk["name"] for fk in inspect(conn).get_foreign_keys(table)}:
            conn.execute(text(
                f"ALTER TABLE {table} ADD CONSTRAINT {constraint} "
                "FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE"
            ))
        conn.execute(text(f"CREATE INDEX IF NOT EXISTS {index} ON {table} ({indexed})"))


def _migrate_email_change(conn: Connection) -> None:
    """The new table exists already, see create_all() in migrate()."""
    for table, column, kind in _EMAIL_CHANGE_COLUMNS:
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {kind}"))


def _migrate_admin(conn: Connection) -> None:
    """The table limit_hits exists already, see create_all() in migrate()."""
    for table, column, kind in _ADMIN_COLUMNS:
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {kind}"))
    create_admin_tables(conn)


def _migrate_feedback(conn: Connection) -> None:
    """The two new tables exist already, see create_all() in migrate()."""
    for table, column, kind in _FEEDBACK_COLUMNS:
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {kind}"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_scan_records_feedback_link ON scan_records (feedback_link)"))
    # This app always writes feedback_may_improve with an answer, so without it the answer is
    # from an older version.  One that was handled here gets it too and is never looked at again.
    older = conn.execute(text(
        "SELECT id, url_scanned, message_scanned, url_score, reported_at FROM scan_records "
        "WHERE report_confirmed AND feedback_may_improve IS NULL ORDER BY id")).all()
    if not older:
        return
    reported = dict(conn.execute(text(
        "SELECT url, min(created_at) FROM phishing_reports WHERE url IS NOT NULL GROUP BY url")).all())
    for row in older:
        shared = link_to_share(PHISHING, row.url_scanned, row.message_scanned, row.url_score)
        # Before shared links there were rows with the full link.  Without a row it counts for nothing.
        # One that is newer than the answer replaces a row that an admin removed: the answer isn't in it.
        link = next((link for link in (shared, row.url_scanned) if shared and link in reported
                     and row.reported_at and row.reported_at >= reported[link]), None)
        conn.execute(text("UPDATE scan_records SET feedback_link = :link, feedback_may_improve = FALSE "
                          "WHERE id = :id"), {"link": link, "id": row.id})


def _migrate_guidance(conn: Connection) -> None:
    conn.execute(text(f"ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS {_GUIDANCE_COLUMN} VARCHAR(16)"))


def _migrate_known_lists(conn: Connection) -> None:
    """The new tables exist already, see create_all() in migrate()."""
    conn.execute(text(f"ALTER TABLE users ADD COLUMN IF NOT EXISTS {_CHOICE_COLUMN} BOOLEAN"))


def _remove_known_lists(conn: Connection) -> dict[str, int]:
    """Take back step 11.  Returns how much of it is gone."""
    tables = set(inspect(conn).get_table_names())
    removed = {"choices": 0, "calls": 0}
    if "users" in tables and _CHOICE_COLUMN in _columns(conn, "users"):
        removed["choices"] = conn.execute(text(f"SELECT count({_CHOICE_COLUMN}) FROM users")).scalar_one()
    if "known_list_usage" in tables:
        removed["calls"] = conn.execute(text(
            "SELECT coalesce(sum(used), 0) FROM known_list_usage WHERE list = 'google'"
            " AND month = date_trunc('month', timezone('UTC', now()))::date")).scalar_one()
    for table in _KNOWN_LIST_TABLES:
        conn.execute(text(f"DROP TABLE IF EXISTS {table}"))
    conn.execute(text(f"ALTER TABLE IF EXISTS users DROP COLUMN IF EXISTS {_CHOICE_COLUMN}"))
    return removed


def undo_known_lists() -> dict[str, int]:
    """Remove what step 11 added.  All of it or nothing."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        return _remove_known_lists(conn)


def _remove_guidance(conn: Connection) -> None:
    """Take back step 10."""
    conn.execute(text(f"ALTER TABLE IF EXISTS scan_records DROP COLUMN IF EXISTS {_GUIDANCE_COLUMN}"))


def undo_guidance() -> None:
    """Remove what step 10 added.  All of it or nothing."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        _remove_guidance(conn)


def _remove_feedback(conn: Connection) -> dict[str, int]:
    """Take back step 8.  Returns how much of it is gone."""
    tables = set(inspect(conn).get_table_names())
    removed = {table: conn.execute(text(f"SELECT count(*) FROM {table}")).scalar_one() if table in tables else 0
               for table in _FEEDBACK_TABLES}
    removed["limits"] = sum(
        conn.execute(text(f"SELECT count(checks_per_day) FROM {table}")).scalar_one()
        for table in ("users", "api_consumers")
        if table in tables and "checks_per_day" in _columns(conn, table))
    conn.execute(text("DROP INDEX IF EXISTS ix_scan_records_feedback_link"))
    for table, column, _ in _FEEDBACK_COLUMNS:
        conn.execute(text(f"ALTER TABLE IF EXISTS {table} DROP COLUMN IF EXISTS {column}"))
    for table in _FEEDBACK_TABLES:
        conn.execute(text(f"DROP TABLE IF EXISTS {table}"))
    return removed


def undo_feedback() -> dict[str, int]:
    """Remove what step 8 added.  All of it or nothing."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        return _remove_feedback(conn)


def _remove_invitations(conn: Connection) -> int:
    """Take back step 9.  Returns how many invitations are gone."""
    if not inspect(conn).has_table(_INVITATION_TABLE):
        return 0
    count = conn.execute(text(f"SELECT count(*) FROM {_INVITATION_TABLE}")).scalar_one()
    conn.execute(text(f"DROP TABLE {_INVITATION_TABLE}"))
    return count


def undo_invitations() -> int:
    """Remove what step 9 added.  All of it or nothing."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        return _remove_invitations(conn)


def _remove_admin(conn: Connection) -> dict[str, int]:
    """
    Take back steps 7 to 11: without the admin site nobody could end a correction or cancel an
    invitation.  Returns how many accounts were paused, and how many log entries and invitations
    are gone.
    """
    removed = {"paused": 0, "entries": 0, "invitations": _remove_invitations(conn)}
    _remove_known_lists(conn)
    _remove_guidance(conn)
    _remove_feedback(conn)
    tables = set(inspect(conn).get_table_names())
    if "users" in tables and "paused_at" in _columns(conn, "users"):
        removed["paused"] = conn.execute(
            text("SELECT count(*) FROM users WHERE paused_at IS NOT NULL")).scalar_one()
    if "admin_log" in tables:
        removed["entries"] = conn.execute(text("SELECT count(*) FROM admin_log")).scalar_one()
    drop_admin_tables(conn)
    for table, column, _ in _ADMIN_COLUMNS:
        conn.execute(text(f"ALTER TABLE IF EXISTS {table} DROP COLUMN IF EXISTS {column}"))
    conn.execute(text("DROP TABLE IF EXISTS limit_hits"))
    return removed


def undo_admin() -> dict[str, int]:
    """Remove what steps 7 to 11 added.  All of it or nothing."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        return _remove_admin(conn)


def undo_email_change() -> None:
    """Remove what step 6 added.  All of it or nothing."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        if inspect(conn).has_table("email_links"):
            # Without the new address nobody could tell what these links are for
            conn.execute(text("DELETE FROM email_links WHERE purpose = 'change'"))
        for table, column, _ in _EMAIL_CHANGE_COLUMNS:
            conn.execute(text(f"ALTER TABLE IF EXISTS {table} DROP COLUMN IF EXISTS {column}"))
        conn.execute(text("DROP TABLE IF EXISTS given_up_addresses"))


def undo_accounts() -> dict[str, int]:
    """Remove all accounts and everything that steps 5 to 11 added.  All of it or nothing."""
    removed = {"accounts": 0, "scans": 0, "tokens": 0}
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        if inspect(conn).has_table("users"):
            removed["accounts"] = conn.execute(text("SELECT count(*) FROM users")).scalar_one()
        admin = _remove_admin(conn)
        for name, table in (("scans", "scan_records"), ("tokens", "api_consumers")):
            if "user_id" in _columns(conn, table):
                # Without the column these would turn into tokens that are nobody's
                removed[name] = conn.execute(
                    text(f"DELETE FROM {table} WHERE user_id IS NOT NULL")).rowcount
                conn.execute(text(f"ALTER TABLE {table} DROP COLUMN user_id"))
        for table in _ACCOUNT_TABLES:
            conn.execute(text(f"DROP TABLE IF EXISTS {table}"))
    return removed | {"entries": admin["entries"], "invitations": admin["invitations"]}


def migrate() -> dict[str, Any]:
    """Update the schema.  Any failure rolls everything back."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        Base.metadata.create_all(bind=conn)
        plain_text = "api_token" in _columns(conn, "api_consumers")
        unusable = _migrate_tokens(conn)
        _migrate_scans(conn)
        _migrate_accounts(conn)
        _migrate_email_change(conn)
        _migrate_admin(conn)
        _migrate_feedback(conn)
        _migrate_guidance(conn)
        _migrate_known_lists(conn)
        deactivated = conn.execute(
            text("UPDATE api_consumers SET is_active = FALSE "
                 "WHERE token_hash = :hash AND is_active"),
            {"hash": PUBLISHED_SEED_TOKEN_HASH},
        ).rowcount
        ownerless = conn.execute(
            text("SELECT count(*) FROM scan_records WHERE consumer_id IS NULL AND user_id IS NULL")
        ).scalar_one()

    return {"tokens_hashed": int(plain_text), "deactivated": deactivated, "ownerless": ownerless,
            "unusable": unusable}


def scrub_old_tokens() -> None:
    """Rewrite api_consumers so its file no longer holds plain-text tokens."""
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(text("VACUUM FULL api_consumers"))


def _undo() -> int:
    try:
        removed = undo_accounts()
    except SQLAlchemyError as exc:
        print(f"Undo failed, nothing was changed: {describe_exception(exc)}", file=sys.stderr)
        return 1
    print("The account tables and columns were removed, with {accounts} accounts, {scans} of their "
          "scans and {tokens} of their API tokens.".format(**removed))
    print("What the admin site needs was removed too, with {entries} entries of its log, and so were reports "
          "of links as genuine, corrections and {invitations} invitations.".format(**removed))
    return 0


def _undo_known_lists() -> int:
    try:
        removed = undo_known_lists()
    except SQLAlchemyError as exc:
        print(f"Undo failed, nothing was changed: {describe_exception(exc)}", file=sys.stderr)
        return 1
    print("What the check against Google's list needs was removed, with the choices of {choices} accounts and "
          "the count of {calls} calls this month.".format(**removed))
    print("If you add it again, everybody is asked again and the count starts at 0. Google's own count does not.")
    print("Accounts, scans and everything else are as before.")
    return 0


def _undo_guidance() -> int:
    try:
        undo_guidance()
    except SQLAlchemyError as exc:
        print(f"Undo failed, nothing was changed: {describe_exception(exc)}", file=sys.stderr)
        return 1
    print("The column that says why a scan is medium risk was removed. Every scan and its scores are as before.")
    return 0


def _undo_invitations() -> int:
    try:
        removed = undo_invitations()
    except SQLAlchemyError as exc:
        print(f"Undo failed, nothing was changed: {describe_exception(exc)}", file=sys.stderr)
        return 1
    print(f"The table of the invitations was removed, with {removed} invitations.")
    print("Everything else is as before, also accounts that were made with an invitation.")
    return 0


def _undo_feedback() -> int:
    try:
        removed = undo_feedback()
    except SQLAlchemyError as exc:
        print(f"Undo failed, nothing was changed: {describe_exception(exc)}", file=sys.stderr)
        return 1
    print("What feedback and corrections need was removed, with {genuine_reports} links reported as genuine, "
          "{site_corrections} corrections and {limits} daily limits.".format(**removed))
    print("Accounts, scans, API tokens and reports of phishing are as before.")
    return 0


def _undo_admin() -> int:
    try:
        removed = undo_admin()
    except SQLAlchemyError as exc:
        print(f"Undo failed, nothing was changed: {describe_exception(exc)}", file=sys.stderr)
        return 1
    print("What the admin site needs was removed, with every admin and {entries} log entries. "
          "{paused} paused accounts are active again.".format(**removed))
    print("Reports of links as genuine, corrections, daily limits and {invitations} invitations were removed "
          "too.".format(**removed))
    print("Accounts, scans, API tokens and reports of phishing are as before.")
    return 0


def _undo_email_change() -> int:
    try:
        undo_email_change()
    except SQLAlchemyError as exc:
        print(f"Undo failed, nothing was changed: {describe_exception(exc)}", file=sys.stderr)
        return 1
    print("What changing the email address needs was removed. Accounts, scans and API tokens are as before.")
    return 0


def main(argv: tuple[str, ...] | list[str] = ()) -> int:
    parser = argparse.ArgumentParser(description="Bring the database up to the current schema.",
                                     allow_abbrev=False)
    undo = parser.add_mutually_exclusive_group()
    undo.add_argument("--undo-email-change", action="store_true",
                      help="remove what changing the email address needs; every account stays")
    undo.add_argument("--undo-guidance", action="store_true",
                      help="remove the note on why a scan is medium risk; every scan stays")
    undo.add_argument("--undo-accounts", metavar=UNDO_WORDS, choices=[UNDO_WORDS],
                      help="remove the account tables again, WITH every account")
    undo.add_argument("--undo-admin", metavar=UNDO_ADMIN_WORDS, choices=[UNDO_ADMIN_WORDS],
                      help="remove what the admin site needs, WITH every admin and the action log")
    undo.add_argument("--undo-feedback", metavar=UNDO_FEEDBACK_WORDS, choices=[UNDO_FEEDBACK_WORDS],
                      help="remove reports of links as genuine, corrections and daily limits")
    undo.add_argument("--undo-invitations", metavar=UNDO_INVITATIONS_WORDS, choices=[UNDO_INVITATIONS_WORDS],
                      help="remove the invitations; every account stays")
    undo.add_argument("--undo-known-lists", metavar=UNDO_KNOWN_LISTS_WORDS, choices=[UNDO_KNOWN_LISTS_WORDS],
                      help="remove what the check against Google's list needs, WITH everybody's choice")
    chosen = parser.parse_args(list(argv))
    if chosen.undo_known_lists:
        return _undo_known_lists()
    if chosen.undo_guidance:
        return _undo_guidance()
    if chosen.undo_invitations:
        return _undo_invitations()
    if chosen.undo_feedback:
        return _undo_feedback()
    if chosen.undo_admin:
        return _undo_admin()
    if chosen.undo_accounts:
        return _undo()
    if chosen.undo_email_change:
        return _undo_email_change()

    try:
        result = migrate()
    except SQLAlchemyError as exc:
        print(f"Migration failed: {describe_exception(exc)}", file=sys.stderr)
        print("Schema changes are applied together or not at all. "
              "Fix the cause and run the script again.", file=sys.stderr)
        return 1

    print("Database schema is up to date.")
    if result["tokens_hashed"]:
        print("Existing API tokens were hashed and keep working.")
        try:
            scrub_old_tokens()
        except SQLAlchemyError as exc:
            print(f"Warning: clean-up failed ({describe_exception(exc)}). Run this in psql to "
                  "remove the old plain-text values: VACUUM FULL api_consumers;", file=sys.stderr)
    if result["unusable"]:
        ids = ", ".join(f"#{consumer_id}" for consumer_id in result["unusable"])
        print(f"{len(result['unusable'])} tokens contain whitespace, are no longer accepted and "
              f"must be reissued with scripts/create_token.py (consumers {ids}).")
    if result["deactivated"]:
        print("The published seed token was deactivated. "
              "Issue a new one with scripts/create_token.py.")
    if result["ownerless"]:
        print(f"{result['ownerless']} older scans have no owner and are not returned by the API.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
