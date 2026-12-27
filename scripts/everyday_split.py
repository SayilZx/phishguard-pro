"""
scripts/everyday_split.py
=========================
What the two tests of data/processed/url_test_plan_everyday_2.json share: which sealed row
belongs to which test, and the checks that make each test usable once.

    Test 1, the link rules:  scripts/evaluate_link_rules.py
    Test 2, the link model:  scripts/evaluate_everyday_links.py

The sealed genuine links are divided once, when test 1 is locked:

    short links                              test 1
    random; random, known sites              one third test 1, two thirds test 2
    shared hosting; favoured endings         test 2

Thirds are drawn separately for homepages and for links with a path, and rounded to whole
links.  Each part is a file of its own in data/raw, which git ignores, and the lock of
test 1 holds the checksum of both.  Test 1 opens only its own file, so it cannot score a
row of test 2.  The two sealed sets of names belong to test 1 alone.

Nothing here scores a link.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from scripts import build_everyday_data as everyday
from scripts.evaluate_url_model_v3 import save, sha256
from scripts.train_url_model_v3_2 import PROCESSED

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = everyday.RAW_DIR
PLAN, FIRST_PLAN = PROCESSED / "url_test_plan_everyday_2.json", PROCESSED / "url_test_plan_everyday.json"
RESERVED, VALIDATED = PROCESSED / "url_reserved_everyday.json", PROCESSED / "url_validation_everyday.json"
RULES_LOCK, RULES_RESULTS = PROCESSED / "url_lock_link_rules.json", PROCESSED / "url_evaluation_link_rules.json"
SETS = ("SEALED_genuine", "SEALED_lookalikes", "SEALED_similar_names")
PARTS = {"test 1": "SEALED_part_test_1", "test 2": "SEALED_part_test_2"}

SEED = 20261227
KNOWN_SITES = "random, known sites"
DIVIDED = ("random", KNOWN_SITES)
WHOLE = {"short links": "test 1", "shared hosting": "test 2", "favoured endings": "test 2"}


def split(genuine: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """The rows of each test.  The order of ``genuine`` makes no difference."""
    if unknown := set(genuine["group"]) - {*DIVIDED, *WHOLE}:
        raise ValueError(f"Groups that the plan does not name: {sorted(unknown)}")
    if genuine["key"].duplicated().any():
        raise ValueError("A link occurs twice.")
    genuine = genuine.sort_values("key", kind="stable").reset_index(drop=True)
    chance, belongs = np.random.default_rng(SEED), genuine["group"].map(WHOLE)
    for group in DIVIDED:
        for kind in ("homepage", "path"):
            rows = np.flatnonzero((genuine["group"] == group) & (genuine["kind"] == kind))
            belongs.iloc[rows] = "test 2"
            belongs.iloc[chance.permutation(rows)[:round(len(rows) / 3)]] = "test 1"
    return {name: genuine[belongs == name].reset_index(drop=True) for name in PARTS}


def counts(rows: pd.DataFrame) -> dict[str, dict[str, int]]:
    return {group: {"homepages": int((part["kind"] == "homepage").sum()), "with_a_path": int((part["kind"] == "path").sum())}
            for group, part in rows.groupby("group")}


def write_split() -> dict:
    """Both parts into data/raw.  Returns what the lock says about them: counts and checksums, no address."""
    parts = split(read_checked("SEALED_genuine", sealed_checksums()["SEALED_genuine"]))
    paths = {name: RAW_DIR / f"{file}.parquet" for name, file in PARTS.items()}
    for name, rows in parts.items():
        if not paths[name].exists():
            rows.to_parquet(paths[name])
            paths[name].chmod(0o444)
        elif not pd.read_parquet(paths[name]).equals(rows):         # left by a lock that stopped half way
            raise SystemExit(f"{paths[name].name} exists with other rows.  Nothing was changed.")
    return {"seed": SEED, "rows": {name: counts(rows) for name, rows in parts.items()},
            "sha256": {PARTS[name]: sha256(path) for name, path in paths.items()}}


def sealed_checksums() -> dict[str, str]:
    """
    Checksums of the three sealed sets.

    Raises:
        SystemExit: If a set is not the one that was sealed.
    """
    now = {name: sha256(RAW_DIR / f"{name}.parquet") for name in SETS}
    recorded = json.loads(VALIDATED.read_text(encoding="utf-8"))["checksums"]["sets_sha256"]
    reserved = json.loads(RESERVED.read_text(encoding="utf-8"))["sha256"]
    if now != recorded or now["SEALED_genuine"] != reserved:
        raise SystemExit("A sealed set is not the one that was sealed.  Nothing was measured.")
    return now


def read_checked(name: str, expected: str) -> pd.DataFrame:
    """The rows of a file in data/raw/everyday, if it is the one with this checksum."""
    data = (RAW_DIR / f"{name}.parquet").read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"{name} is not the file that was locked.  Nothing was measured.")
    return pd.read_parquet(io.BytesIO(data))


def git(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *arguments], cwd=PROJECT_ROOT, capture_output=True)


def require_committed(paths: list[Path]) -> None:
    """Refuses files that are not byte for byte those of the last commit."""
    for path in paths:
        found = git("show", f"HEAD:{path.relative_to(PROJECT_ROOT).as_posix()}")
        if found.returncode or not path.exists() or found.stdout != path.read_bytes():
            raise SystemExit(f"{path.name} is not committed as it is now.  Nothing was measured.")


def compare(lock: dict, now: dict) -> None:
    """Refuses if anything that was locked is different now."""
    if changed := [name for name in now if now[name] != lock.get(name)]:
        raise SystemExit(f"Changed since the lock: {', '.join(changed)}.  Nothing was measured.")


def require_unused(*paths: Path) -> None:
    if any(path.exists() for path in paths):
        raise SystemExit("The test has already been used.  Nothing was measured.")


def write_start(path: Path, lock: Path) -> None:
    """Before the first score.  From here on the test counts as used, also if it stops half way."""
    try:
        save(path, {"started": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"),
                    "lock_sha256": sha256(lock), "commit": git("rev-parse", "HEAD").stdout.decode().strip(),
                    "note": "The test counts as used from this moment, also if no result was written."})
    except FileExistsError:
        raise SystemExit("The test has already been used.  Nothing was measured.") from None
