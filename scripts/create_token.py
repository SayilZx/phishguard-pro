"""
scripts/create_token.py
========================
Issue an API token for PhishGuard Pro.

    python scripts/create_token.py --org "Example Ltd" [--email a@b.c] [--rpm 60]

The token is printed once.  Only its SHA-256 hash is stored, so it cannot be
shown again: if it is lost, issue a new one.
"""

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sqlalchemy.exc import SQLAlchemyError

from backend.community_db.db_connector import SchemaOutdatedError, get_db, init_db
from backend.community_db.queries import create_api_consumer


def _text(value: str) -> str:
    value = value.strip()
    if not value or len(value) > 256:
        raise argparse.ArgumentTypeError("must be 1 to 256 characters")
    return value


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if not 1 <= number <= 1_000_000:
        raise argparse.ArgumentTypeError("must be a whole number from 1 to 1000000")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Issue an API token and print it once.")
    parser.add_argument("--org", required=True, type=_text, help="owner of the token")
    parser.add_argument("--email", type=_text, help="contact address")
    parser.add_argument("--rpm", type=_positive_int,
                        help="requests per minute (default: the global limits)")
    args = parser.parse_args(argv)

    try:
        init_db()
        with get_db() as session:
            consumer, token = create_api_consumer(
                session, org_name=args.org, email=args.email, rate_limit_rpm=args.rpm,
            )
            consumer_id = consumer.id
    except SchemaOutdatedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except SQLAlchemyError:
        print("Error: the database is not available. Check the DB_ settings.", file=sys.stderr)
        return 1

    # Printed only after the commit, so a token that is shown always works
    print(f"\nToken for {args.org} (consumer #{consumer_id}). Copy it now; it is not shown again:")
    print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
