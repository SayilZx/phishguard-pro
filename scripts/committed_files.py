"""
scripts/committed_files.py
==========================
Checks that files are committed as they are.  Needs nothing but git, so that a small
script such as approve_link_rules.py does not have to load pandas.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def git(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *arguments], cwd=PROJECT_ROOT, capture_output=True)


def require_committed(paths: list[Path]) -> None:
    """Refuses files that are not byte for byte those of the last commit."""
    for path in paths:
        found = git("show", f"HEAD:{path.relative_to(PROJECT_ROOT).as_posix()}")
        if found.returncode or not path.exists() or found.stdout != path.read_bytes():
            raise SystemExit(f"{path.name} is not committed as it is now.  Nothing was done.")
