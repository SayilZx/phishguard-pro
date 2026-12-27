"""
backend/url_extractor/approved_link_model.py
============================================
Decides whether link model 3 may be used, and loads it.

It is used only if the committed record data/processed/url_model_v3_approval.json
approves it and lists the SHA-256 of all three files in models/, and of every file of
this repository that decides a score (CODE_FILES)::

    {
      "approved": true,
      "version": "3.0",
      "details": "url_model_v3.details.json",
      "files_sha256": {
        "url_model_v3.details.json": "<sha256>",
        "url_model_v3_trees.json": "<sha256>",
        "url_model_v3_text.safetensors": "<sha256>"
      },
      "code_sha256": {"backend/url_extractor/link_signals.py": "<sha256>", ...},
      "package_versions": {"python": "3.10.14", "xgboost": "2.1.1", ...}
    }

scripts/approve_link_model.py writes it from the files on disk.  "version" must be the
version in the details file.  The record may hold more keys.  Without a record,
or with "approved": false, the app uses version 2.1 (see backend/app.py).

Each file is read once.  The bytes that were checked are the bytes that are used:
load_link_model() gets them in a private folder, so a file that is swapped after the
check changes nothing.

Code and lists
--------------
The model learned from the numbers that the files in CODE_FILES gave at the time.  After
any edit of them, also of a comment or of a reason text, the model needs a new approval;
until then version 2.1 is used.  Line endings do not count: "\\r\\n" and "\\n" give the
same checksum, because git may change them from one machine to the next.

Other versions of Python or of the packages in PACKAGES can change a score too, for
example through the Public Suffix List in tldextract.  They only cause a warning.

A text model that needs PyTorch is refused.  PyTorch and XGBoost each bring their own
OpenMP library, and on a Mac the two can crash a program that uses both.
"""

from __future__ import annotations

import hashlib
import json
import platform
import tempfile
from importlib import metadata
from pathlib import Path
from typing import Any

from backend.url_extractor.link_model import LinkModel, load_link_model
from backend.utils.logger import get_logger
from config.settings import PROJECT_ROOT

log = get_logger(__name__)

APPROVAL_RECORD = PROJECT_ROOT / "data" / "processed" / "url_model_v3_approval.json"
MODEL_FOLDER = PROJECT_ROOT / "models"

# Everything of this repository between a link and its score.  A test follows the imports.
CODE_FILES: tuple[str, ...] = (
    "backend/message_checks/companies.json",
    "backend/message_checks/user_pages.json",
    "backend/message_checks/user_pages.py",
    "backend/url_extractor/feature_extractor.py",
    "backend/url_extractor/link_model.py",
    "backend/url_extractor/link_signals.py",
    "backend/url_extractor/link_text_model.py",
    "backend/url_extractor/url_risk.py",
    "backend/utils/helpers.py",
)
PACKAGES: tuple[str, ...] = ("idna", "numpy", "scikit-learn", "tldextract", "xgboost")

# Reads the characters of a link without PyTorch, see link_text_model.py
_TEXT_MODEL_KIND = "letter_groups"

# Scored once at the start, so that a model that cannot score is noticed there
_TRIAL_LINKS = ["https://www.example.com/", "http://example.org:8080/a%20b?c=d"]


class LinkModelNotApproved(Exception):
    """No record approves version 3.  This is not an error."""


def code_checksums(root: Path = PROJECT_ROOT) -> dict[str, str]:
    """SHA-256 of every file in CODE_FILES, with "\\n" at the end of each line."""
    return {name: hashlib.sha256((root / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for name in CODE_FILES}


def package_versions() -> dict[str, str]:
    return {"python": platform.python_version(), **{name: metadata.version(name) for name in PACKAGES}}


def _check_code(approved: Any) -> None:
    if not isinstance(approved, dict):
        raise ValueError("The approval record lists no code files.")
    if set(approved) != set(CODE_FILES):
        raise ValueError("The approval record lists other code files than the app uses.")
    changed = [name for name, checksum in code_checksums().items() if approved[name] != checksum]
    if changed:
        raise ValueError(f"Changed since the approval: {', '.join(changed)}.")


def _compare_versions(approved: Any) -> None:
    """Only warns: most updates change nothing."""
    approved = approved if isinstance(approved, dict) else {}
    differences = [f"{name} {version} (approved with {approved.get(name, 'an unknown version')})"
                   for name, version in package_versions().items() if approved.get(name) != version]
    if differences:
        log.warning("Link model 3 may give other scores than when it was approved: %s.",
                    ", ".join(differences))


def make_record(folder: Path, details_name: str, is_approved: bool = False) -> dict[str, Any]:
    """
    An approval record for the files as they are on disk now.

    Raises:
        Exception: If a file is missing or damaged, or the model cannot be loaded.
    """
    details = json.loads((folder / details_name).read_bytes())
    names = [details_name, *(details["files"][part]["name"] for part in ("trees", "text"))]
    record = {
        "approved": is_approved, "version": details["version"], "details": details_name,
        "files_sha256": {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in names},
        "code_sha256": code_checksums(), "package_versions": package_versions(),
    }
    _load(record, folder)
    return record


def _read_record(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise LinkModelNotApproved("There is no approval record.") from None
    record = json.loads(text)
    if not isinstance(record, dict):
        raise ValueError("The approval record is damaged.")
    if record.get("approved") is not True:
        raise LinkModelNotApproved("The record does not approve it.")
    return record


def _read_files(folder: Path, checksums: dict[str, str]) -> dict[str, bytes]:
    contents = {}
    for name, checksum in checksums.items():
        if not name or Path(name).name != name or "\\" in name:
            raise ValueError("The approval record has an unusable file name.")
        contents[name] = (folder / name).read_bytes()
        if hashlib.sha256(contents[name]).hexdigest() != checksum:
            raise ValueError(f"{name} is not the approved file.")
    return contents


def _check_text_model(data: bytes) -> None:
    """The kind is in the header: its length in 8 bytes, then JSON."""
    header = json.loads(data[8:8 + int.from_bytes(data[:8], "little")])
    if header["__metadata__"]["kind"] != _TEXT_MODEL_KIND:
        raise ValueError("The text model is of a kind that the app does not use.")


def load_approved_link_model(record_path: Path, folder: Path) -> LinkModel:
    """
    Raises:
        LinkModelNotApproved: If no record approves the model.
        Exception:            If it is approved, but a file is missing, damaged or not
                              the approved one, the code has changed, or the model
                              cannot score a link.
    """
    return _load(_read_record(record_path), folder)


def _load(record: dict[str, Any], folder: Path) -> LinkModel:
    _check_code(record.get("code_sha256"))
    _compare_versions(record.get("package_versions"))
    try:
        checksums, details_name = dict(record["files_sha256"]), record["details"]
        contents = _read_files(folder, checksums)
        details = json.loads(contents[details_name])
        parts = {part: details["files"][part] for part in ("trees", "text")}
        named = {part["name"]: part["sha256"] for part in parts.values()}
        if {**named, details_name: checksums[details_name]} != checksums:
            raise ValueError("The approval record and the details file name other files.")
        if details["version"] != record["version"]:
            raise ValueError("The approval record is for another version.")
        _check_text_model(contents[parts["text"]["name"]])
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("The approval record or a model file is damaged.") from exc

    with tempfile.TemporaryDirectory(prefix="link-model-") as private:
        for name, data in contents.items():
            (Path(private) / name).write_bytes(data)
        model = load_link_model(Path(private) / details_name)
    if len(model.scores(_TRIAL_LINKS)) != len(_TRIAL_LINKS):
        raise ValueError("The model does not answer for every link.")
    return model
