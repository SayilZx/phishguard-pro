"""
scripts/approve_link_model.py
=============================
Write the approval record of link model 3 from the files on disk.

    python scripts/approve_link_model.py                        "approved": false
    python scripts/approve_link_model.py --approve              "approved": true
    python scripts/approve_link_model.py --approve --replace    replaces the record

The record lists the checksums of the model files and of the code that decides a score,
and the package versions; see backend/url_extractor/approved_link_model.py.  The model is
loaded and tried first: if that fails, nothing is written.  Approve only a model that
passed its test, and commit the record.
"""

import argparse
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.approved_link_model import APPROVAL_RECORD, MODEL_FOLDER, make_record


def main(arguments: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Write the approval record of link model 3.")
    parser.add_argument("--approve", action="store_true", help='write "approved": true')
    parser.add_argument("--replace", action="store_true", help="replace an existing record")
    parser.add_argument("--details", default="url_model_v3.1.details.json", help="name of the details file")
    parser.add_argument("--folder", type=Path, default=MODEL_FOLDER)
    parser.add_argument("--record", type=Path, default=APPROVAL_RECORD)
    options = parser.parse_args(arguments)

    if options.record.exists() and not options.replace:
        raise SystemExit(f"{options.record.name} exists.  Nothing was changed.  Use --replace to replace it.")
    try:
        record = make_record(options.folder, options.details, options.approve)
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"The model cannot be used: {type(exc).__name__}: {exc}  Nothing was written.") from exc

    # Complete or not at all: the app must never see half a record
    draft = options.record.with_suffix(".draft")
    draft.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    os.replace(draft, options.record)
    print(f"{options.record.name}: version {record['version']}, approved: {str(record['approved']).lower()}")


if __name__ == "__main__":
    main()
