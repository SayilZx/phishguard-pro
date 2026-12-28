"""
backend/link_rules/approval.py
==============================
Decides whether the link rules may change scores.

They do so only if the committed record data/processed/link_rules_approval.json approves
them and matches what is there now::

    {
      "approved": true,
      "version": "1.1",
      "link_model": "3.1",
      "link_model_files_sha256": {"url_model_v3.1.details.json": "<sha256>", ...},
      "code_sha256": {"backend/link_rules/rules.py": "<sha256>", ...},
      "package_versions": {"python": "3.10.14", ...}
    }

The rules were tested together with one link model, so they are used with that one only.
If version 2.1 has to step in for a link, its score stays as it is.

"code_sha256" covers every file that decides a result: this package, and the files that
the approval of the link model covers too.  After any edit of them, also of a text or a
list, the rules need a new approval.  Until then the link model decides alone, as before.

scripts/approve_link_rules.py writes the record.  It may hold more keys.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, NamedTuple, Optional

from backend.link_rules.rules import RULES_VERSION, shared_place_limits
from backend.url_extractor import approved_link_model as link_model
from backend.utils.logger import get_logger
from config.settings import PROJECT_ROOT

log = get_logger(__name__)

APPROVAL_RECORD = PROJECT_ROOT / "data" / "processed" / "link_rules_approval.json"

CODE_FILES: tuple[str, ...] = (
    "backend/link_rules/before_at.py",
    "backend/link_rules/companies_more.json",
    "backend/link_rules/names.py",
    "backend/link_rules/names_before_at.json",
    "backend/link_rules/places.py",
    "backend/link_rules/rules.py",
    "backend/link_rules/settings.json",
    "backend/link_rules/shared_places.json",
    *link_model.CODE_FILES,
)


class RulesNotApproved(Exception):
    """No record approves the rules.  This is not an error."""


class LinkRules(NamedTuple):
    """Rules that are in use."""

    version: str
    link_model: Optional[str]       # the only model they are used with; None: with any
    is_preview: bool = False

    @property
    def label(self) -> str:
        return f"{self.version} (preview, not approved)" if self.is_preview else self.version

    def fit(self, model_version: Optional[str]) -> bool:
        return self.link_model is None or self.link_model == model_version


def preview_rules() -> LinkRules:
    """
    The rules as they are, without an approval, with whichever link model is in use.

    Raises:
        OSError, ValueError: If a list is damaged.
    """
    shared_place_limits()
    return LinkRules(RULES_VERSION, None, True)


def code_checksums(root: Path = PROJECT_ROOT) -> dict[str, str]:
    """SHA-256 of every file in CODE_FILES, with "\\n" at the end of each line."""
    return {name: hashlib.sha256((root / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for name in CODE_FILES}


def make_record(is_approved: bool = False) -> dict[str, Any]:
    """
    A record for the rules as they are on disk now and the link model that is approved now.

    Raises:
        OSError, ValueError: If a file is missing or damaged, or no link model 3 is approved.
    """
    model = json.loads(link_model.APPROVAL_RECORD.read_text(encoding="utf-8"))
    if model.get("approved") is not True:
        raise ValueError("The link model is not approved, so there is nothing to use the rules with.")
    shared_place_limits()
    return {
        "approved": is_approved, "version": RULES_VERSION, "link_model": model["version"],
        "link_model_files_sha256": model["files_sha256"], "code_sha256": code_checksums(),
        "package_versions": link_model.package_versions(),
    }


def load_approved_rules(record_path: Path) -> LinkRules:
    """
    Raises:
        RulesNotApproved: If no record approves the rules.
        Exception:        If they are approved, but something is not what was approved.
    """
    try:
        text = record_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise RulesNotApproved("There is no approval record.") from None
    record = json.loads(text)
    if not isinstance(record, dict):
        raise ValueError("The approval record is damaged.")
    if record.get("approved") is not True:
        raise RulesNotApproved("The record does not approve them.")

    now = make_record(True)
    if record.get("version") != now["version"]:
        raise ValueError("The approval record is for another version.")
    for part in ("link_model", "link_model_files_sha256"):
        if record.get(part) != now[part]:
            raise ValueError("The rules were approved with another link model.")
    approved = record.get("code_sha256")
    if not isinstance(approved, dict) or set(approved) != set(CODE_FILES):
        raise ValueError("The approval record lists other code files than the app uses.")
    if changed := [name for name, checksum in now["code_sha256"].items() if approved[name] != checksum]:
        raise ValueError(f"Changed since the approval: {', '.join(changed)}.")
    if record.get("package_versions") != now["package_versions"]:
        # Most updates change nothing
        log.warning("The link rules were approved with other versions of Python or of its packages.")
    return LinkRules(now["version"], now["link_model"])
