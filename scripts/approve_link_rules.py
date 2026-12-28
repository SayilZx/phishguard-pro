"""
scripts/approve_link_rules.py
=============================
Write the approval record of the link rules from the files on disk.

    python scripts/approve_link_rules.py                        "approved": false
    python scripts/approve_link_rules.py --approve              "approved": true
    python scripts/approve_link_rules.py --approve --replace    replaces the record

The record lists the checksums of the rules, their lists and the link model they are used
with; see backend/link_rules/approval.py.  --approve is refused unless the committed result
of the test of this version says that it passed, and the code, the lists and the link model
are still those that were locked for it.  Version 1.1 has its own test plan,
data/processed/url_test_plan_link_rules_1_1.json.  Commit the record afterwards.
"""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.link_rules.approval import APPROVAL_RECORD, make_record
from scripts.committed_files import require_committed

PROCESSED = PROJECT_ROOT / "data" / "processed"
# Version -> its lock, its result, and the answer in the result that has to be true
TESTS = {"1.1": ("url_lock_link_rules_1_1.json", "url_evaluation_link_rules_1_1.json", "link_rules_1_1_may_go_live")}


def require_passed_test(record: dict) -> None:
    """Refuses a record of anything but what passed the test of its version."""
    if record["version"] not in TESTS:
        raise SystemExit(f"No test of version {record['version']} is known.  Nothing was written.")
    lock_name, result_name, answer = TESTS[record["version"]]
    lock_path, result_path = PROCESSED / lock_name, PROCESSED / result_name
    if not lock_path.exists() or not result_path.exists():
        raise SystemExit(f"Version {record['version']} has not been tested.  Nothing was written.")
    require_committed([lock_path, result_path])
    lock, result = (json.loads(path.read_text(encoding="utf-8")) for path in (lock_path, result_path))
    if result["decision"].get(answer) is not True:
        raise SystemExit(f"Version {record['version']} did not pass its test.  Nothing was written.")
    if result["lock"]["sha256"] != hashlib.sha256(lock_path.read_bytes()).hexdigest():
        raise SystemExit("The result belongs to another lock.  Nothing was written.")
    parts = ("code_sha256", "link_model", "link_model_files_sha256")
    if changed := [part for part in parts if record[part] != lock.get(part)]:
        raise SystemExit(f"Changed since the test: {', '.join(changed)}.  Nothing was written.")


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

    if options.approve:
        require_passed_test(record)

    # Complete or not at all: the app must never see half a record
    draft = options.record.with_suffix(".draft")
    draft.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    os.replace(draft, options.record)
    print(f"{options.record.name}: rules {record['version']} with link model {record['link_model']}, "
          f"approved: {str(record['approved']).lower()}")


if __name__ == "__main__":
    main()
