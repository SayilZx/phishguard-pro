"""
Check the model files of the live app, for example after copying them to a server.

    python scripts/check_models.py                      check the five files in models/
    python scripts/check_models.py --folder /some/copy  check them somewhere else
    python scripts/check_models.py --list               only print their names

The app uses three files of the link model in use and two of version 2.1, which steps in if the
other cannot be used.  Their checksums stand in committed records.  The script also checks that
the code is still the one those records approve: with any other the app would go back to version
2.1, or leave out the link rules.

It needs no package, so it runs before anything is installed.  The result is 0 only if
everything is right.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RECORDS = Path("data") / "processed"
MODEL_RECORD = "url_model_v3_approval.json"
RULES_RECORD = "link_rules_approval.json"
LOCK_FILE = "url_lock_v3.1.json"        # the only committed record with the checksums of version 2.1

OLDER_MODEL = ("xgboost_url_classifier.json", "xgboost_url_classifier.details.json")


def read_record(name: str, root: Path = PROJECT_ROOT) -> dict[str, Any]:
    return json.loads((root / RECORDS / name).read_text(encoding="utf-8"))


def approved_versions(root: Path = PROJECT_ROOT) -> tuple[str, str]:
    """
    The versions of the link model and of the link rules that the live app has to use.

    Raises:
        OSError, KeyError, TypeError, ValueError: If a record is missing or damaged, or does not approve them.
    """
    model, rules = read_record(MODEL_RECORD, root), read_record(RULES_RECORD, root)
    if model["approved"] is not True or rules["approved"] is not True:
        raise ValueError("The link model or the link rules are not approved.")
    if (rules["link_model"], rules["link_model_files_sha256"]) != (model["version"], model["files_sha256"]):
        raise ValueError("The link rules were approved with another link model.")
    return model["version"], rules["version"]


def model_checksums(root: Path = PROJECT_ROOT) -> dict[str, str]:
    """The five files and their checksums."""
    older = read_record(LOCK_FILE, root)["models_sha256"]
    return {**read_record(MODEL_RECORD, root)["files_sha256"], **{name: older[name] for name in OLDER_MODEL}}


def code_checksums(root: Path = PROJECT_ROOT) -> dict[str, str]:
    """The code files of both records.  Raises ValueError if the two do not fit together."""
    model, rules = (read_record(name, root)["code_sha256"] for name in (MODEL_RECORD, RULES_RECORD))
    if any(rules.get(name) != checksum for name, checksum in model.items()):
        raise ValueError("The two approval records are for different code.")
    return rules


def look_at(path: Path, checksum: str, is_code: bool = False) -> str:
    """"OK", "missing" or "wrong".  Line endings of code do not count, as in the app."""
    try:
        content = path.read_bytes()
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "wrong"
    if is_code:
        content = content.replace(b"\r\n", b"\n")
    return "OK" if hashlib.sha256(content).hexdigest() == checksum else "wrong"


def main(arguments: Optional[list[str]] = None, root: Path = PROJECT_ROOT) -> int:
    parser = argparse.ArgumentParser(description="Check the model files of the live app.", allow_abbrev=False)
    parser.add_argument("--folder", type=Path, default=root / "models", help="where the files are (default: models)")
    parser.add_argument("--list", action="store_true", help="only print the names of the files")
    options = parser.parse_args(arguments)

    try:
        approved_versions(root)
        models, code = model_checksums(root), code_checksums(root)
    except (OSError, AttributeError, KeyError, TypeError, ValueError) as exc:
        print(f"The records in {RECORDS} cannot be used ({type(exc).__name__}).", file=sys.stderr)
        return 1
    if options.list:
        print("\n".join(models))
        return 0

    results = [(name, look_at(options.folder / name, checksum)) for name, checksum in models.items()]
    results += [(name, look_at(root / name, checksum, is_code=True)) for name, checksum in code.items()]
    for name, result in results:
        print(f"{result:<8} {name}")
    bad = sum(result != "OK" for _, result in results)
    print(f"{bad} of {len(results)} files are not right." if bad else f"All {len(results)} files are right.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
