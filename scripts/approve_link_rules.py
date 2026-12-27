"""
scripts/approve_link_rules.py
=============================
Write the approval record of the link rules from the files on disk.

    python scripts/approve_link_rules.py                        "approved": false
    python scripts/approve_link_rules.py --approve              "approved": true
    python scripts/approve_link_rules.py --approve --replace    replaces the record

The record lists the checksums of the rules, their lists and the link model they are used
with; see backend/link_rules/approval.py.  Approve only what passed the fair test
(data/processed/url_test_plan_everyday.json), and commit the record.
"""

import argparse
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.link_rules.approval import APPROVAL_RECORD, make_record


def main(arguments: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Write the approval record of the link rules.")
    parser.add_argument("--approve", action="store_true", help='write "approved": true')
    parser.add_argument("--replace", action="store_true", help="replace an existing record")
    parser.add_argument("--record", type=Path, default=APPROVAL_RECORD)
    options = parser.parse_args(arguments)

    if options.record.exists() and not options.replace:
        raise SystemExit(f"{options.record.name} exists.  Nothing was changed.  Use --replace to replace it.")
    try:
        record = make_record(options.approve)
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"The rules cannot be used: {type(exc).__name__}: {exc}  Nothing was written.") from exc

    # Complete or not at all: the app must never see half a record
    draft = options.record.with_suffix(".draft")
    draft.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    os.replace(draft, options.record)
    print(f"{options.record.name}: rules {record['version']} with link model {record['link_model']}, "
          f"approved: {str(record['approved']).lower()}")


if __name__ == "__main__":
    main()
