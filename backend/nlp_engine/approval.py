"""
backend/nlp_engine/approval.py
==============================
Decides whether a message model or a sentence encoder may be loaded.

A model folder is used only if a committed record approves it and lists the
SHA-256 checksum of every file in it.  Without a record, the model stays off.

data/processed/message_model_v1.json, for the message model::

    {
      "approved": true,
      "version": "1.0",
      "files_sha256": {"config.json": "<sha256>", "model.safetensors": "<sha256>", ...},
      "risk_cutoffs": {"medium": 0.5, "high": 0.9},
      "text_preparation": "masked_and_removed",
      "masking_sha256": "<sha256 of backend/nlp_engine/message_masking.py>",
      "max_tokens": 256
    }

scripts/evaluate_message_model.py writes it.

``risk_cutoffs`` are raw model outputs, converted with url_risk.RiskCutoffs.
``text_preparation`` names the entry of TEXT_PREPARATIONS that the model was
trained with, because a score for text prepared in another way means nothing.  For
the same reason ``masking_sha256`` must match when the preparation masks the text.
``max_tokens`` is the length used in training, at most 512.

data/processed/attack_stories_v1.json, for the sentence encoder and the stories,
is written by scripts/build_attack_stories.py::

    {
      "enabled": true,
      "version": "1",
      "checksums": {
        "library": "<sha256 of data/attack_stories_v1.json>",
        "encoder_files": {"config.json": "<sha256>", "1_Pooling/config.json": "<sha256>", ...}
      },
      "chosen": {"method": "relative", "nearest": 5, "cut_off_real_mail": 0.05}
    }

``cut_off_real_mail`` exists only after a benefit was measured on real mail.  The
cut-off found with invented messages is never used.  With ``"enabled": false``
the encoder stays off too, and with it the comparison with community reports.

The message model is built from the same bytes that were checked, so a file changed
after the check is not used.  The encoder is still opened by its folder after the
check: whoever can write to that folder in between could swap a file.

Both records may hold more keys, such as measurements.  File names are relative
to the model folder, with "/".  Weights must be safetensors: other formats can
run code when they are loaded.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any, Callable, NamedTuple, Optional

from backend.nlp_engine.message_masking import masked_and_removed, masking_checksum
from backend.nlp_engine.preprocessor import clean_text
from backend.url_extractor.url_risk import RiskCutoffs, read_cutoffs
from config.settings import PROJECT_ROOT

MESSAGE_RECORD = PROJECT_ROOT / "data" / "processed" / "message_model_v1.json"
STORIES_RECORD = PROJECT_ROOT / "data" / "processed" / "attack_stories_v1.json"
STORIES_FILE = PROJECT_ROOT / "data" / "attack_stories_v1.json"
ENCODER_FOLDER = PROJECT_ROOT / "models" / "base" / "all-MiniLM-L6-v2"

TEXT_PREPARATIONS: dict[str, Callable[[str], str]] = {
    "clean_text": clean_text,
    "masked_and_removed": masked_and_removed,
}

# Notes the download tool leaves in a folder.  Nothing loads them.
_DOWNLOAD_NOTES = ".cache/"

_ALLOWED_ENDINGS = {".json", ".safetensors", ".txt", ".md"}


class NotApproved(Exception):
    """The model must stay off.  The text says why and holds no user data."""


class MessageApproval(NamedTuple):
    version: str
    cutoffs: RiskCutoffs
    prepare: Callable[[str], str]
    max_tokens: int
    contents: dict[str, bytes]      # the checked files, to build the model from


class StoriesApproval(NamedTuple):
    version: str
    method: str              # "nearest" or "relative", see attack_stories.py
    nearest: int             # number of stories the closeness is averaged over
    cutoff: float


def file_checksum(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def check_model_folder(folder: Path, files: Any, ignored: Optional[str] = None,
                       keep: bool = False) -> dict[str, bytes]:
    """
    Returns:
        With ``keep``, the bytes that were checked, by file name.

    Raises:
        NotApproved: Unless the folder holds exactly the listed files, unchanged.
    """
    if not isinstance(files, dict) or not files:
        raise NotApproved("The approval record lists no model files.")
    for name in files:
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or "\\" in name or str(path) != name:
            raise NotApproved("The approval record has an unusable file name.")
        if path.suffix not in _ALLOWED_ENDINGS:
            raise NotApproved(f"{name} is not an accepted kind of file.")
    if not any(name.endswith(".safetensors") for name in files):
        raise NotApproved("The approval record lists no safetensors weights.")

    if folder.is_symlink():
        raise NotApproved("The model folder is a symbolic link.")
    if not folder.is_dir():
        raise NotApproved("The model folder does not exist.")
    present = {}
    for path in folder.rglob("*"):
        name = path.relative_to(folder).as_posix()
        if ignored and name.startswith(ignored):
            continue
        if path.is_symlink():
            raise NotApproved("The model folder holds a symbolic link.")
        if not path.is_dir():
            present[name] = path
    if unlisted := sorted(set(present) - set(files)):
        raise NotApproved(f"The model folder holds a file that is not in the record: {unlisted[0]}")
    if missing := sorted(set(files) - set(present)):
        raise NotApproved(f"The model folder lacks {missing[0]}.")
    contents = {}
    for name, checksum in files.items():
        if keep:
            contents[name] = present[name].read_bytes()
            found = hashlib.sha256(contents[name]).hexdigest()
        else:
            found = file_checksum(present[name])
        if found != checksum:
            raise NotApproved(f"{name} is not the approved file.")
    return contents


def _read_record(path: Path) -> dict:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise NotApproved("There is no approval record.") from None
    except (OSError, ValueError) as exc:
        raise NotApproved("The approval record cannot be read.") from exc
    if not isinstance(record, dict):
        raise NotApproved("The approval record is damaged.")
    return record


def _read_version(record: dict) -> str:
    version = record.get("version")
    if not isinstance(version, str) or not version:
        raise NotApproved("The approval record has no version.")
    return version


def approve_message_model(folder: Path, record_path: Path) -> MessageApproval:
    """
    Raises:
        NotApproved: If the message model must stay off.
    """
    record = _read_record(record_path)
    if record.get("approved") is not True:
        raise NotApproved("The record does not approve the message model.")
    version = _read_version(record)
    try:
        cutoffs = read_cutoffs(record.get("risk_cutoffs"))
    except ValueError as exc:
        raise NotApproved(str(exc)) from exc
    preparation = record.get("text_preparation")
    if not isinstance(preparation, str) or preparation not in TEXT_PREPARATIONS:
        raise NotApproved("The model was trained on text prepared in an unknown way.")
    if preparation == "masked_and_removed" and record.get("masking_sha256") != masking_checksum():
        raise NotApproved("The masking is not the one that the model was trained with.")
    max_tokens = record.get("max_tokens")
    if type(max_tokens) is not int or not 8 <= max_tokens <= 512:
        raise NotApproved("The approval record has no usable max_tokens.")
    contents = check_model_folder(folder, record.get("files_sha256"), keep=True)
    return MessageApproval(version, cutoffs, TEXT_PREPARATIONS[preparation], max_tokens, contents)


def _enabled_record(path: Path) -> dict:
    record = _read_record(path)
    if record.get("enabled") is not True:
        raise NotApproved("The record does not turn the attack stories on.")
    if not all(isinstance(record.get(name), dict) for name in ("checksums", "chosen")):
        raise NotApproved("The approval record is incomplete.")
    return record


def approve_encoder(folder: Path, record_path: Path) -> None:
    """
    Raises:
        NotApproved: If the sentence encoder must stay off.
    """
    files = _enabled_record(record_path)["checksums"].get("encoder_files")
    if isinstance(files, dict):
        files = {name: value for name, value in files.items() if not name.startswith(_DOWNLOAD_NOTES)}
    check_model_folder(folder, files, ignored=_DOWNLOAD_NOTES)


def approve_stories(stories_path: Path, record_path: Path) -> StoriesApproval:
    """
    Raises:
        NotApproved: If messages must not be compared with the attack stories.
    """
    record = _enabled_record(record_path)
    chosen = record["chosen"]
    method, nearest, cutoff = (
        chosen.get(name) for name in ("method", "nearest", "cut_off_real_mail"))
    if (method not in ("nearest", "relative") or type(nearest) is not int or nearest < 1
            or type(cutoff) is not float or not 0 < cutoff < 1):
        raise NotApproved("The approval record has no usable setting from real mail.")
    if (not stories_path.is_file()
            or file_checksum(stories_path) != record["checksums"].get("library")):
        raise NotApproved("The attack stories are not the approved file.")
    return StoriesApproval(_read_version(record), method, nearest, cutoff)
