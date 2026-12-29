"""
Write requirements-server.txt: every package of the live app for a Linux server, with checksums.

    python scripts/lock_server_requirements.py            write the file
    python scripts/lock_server_requirements.py --check    only say whether it is up to date

It holds the versions of requirements.txt and what a server needs besides.  The checksums are
those of the wheels that fit Python 3.11 on Ubuntu 24.04, with an ARM or an Intel/AMD processor.
The script asks the package index (PyPI) for them and installs nothing.  On the server:

    pip install --require-hashes --no-deps --only-binary :all: -r requirements-server.txt

--no-deps because of xgboost: on Intel and AMD it asks for nvidia-nccl-cu12, a large package for
several graphics cards that scoring on the processor does not need.  With it pip no longer looks
for missing packages, so this script does, and stops if one is not in the list.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterable

from packaging.requirements import Requirement
from packaging.tags import Tag, compatible_tags, cpython_tags
from packaging.utils import canonicalize_name, parse_wheel_filename

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SOURCE = PROJECT_ROOT / "requirements.txt"
TARGET = PROJECT_ROOT / "requirements-server.txt"

PYTHON = (3, 11)
PROCESSORS = ("aarch64", "x86_64")
NEWEST_GLIBC = 39           # Ubuntu 24.04 has 2.39

# Only on a server.  gunicorn runs the app; sqlalchemy asks for greenlet on these processors.
SERVER_ONLY = ("gunicorn==27.0.1", "greenlet==3.5.6")
# Asked for by a package, and left out on purpose
NOT_NEEDED = frozenset({"nvidia-nccl-cu12"})

HEADER = """\
# ============================================================
#  Tabbas: every package for a Linux server, with checksums
#  For Python 3.11 on Ubuntu 24.04, ARM (aarch64) or Intel/AMD (x86_64).
#
#  Made by scripts/lock_server_requirements.py from requirements.txt.
#  Do not change it by hand: change requirements.txt and run the script again.
#
#  Install:
#    pip install --require-hashes --no-deps --only-binary :all: -r requirements-server.txt
#
#  nvidia-nccl-cu12 is missing on purpose, see the script.
# ============================================================
"""


def pins(text: str) -> list[str]:
    """The lines "name==version" of a requirements file."""
    lines = (line.split("#")[0].strip() for line in text.splitlines())
    return [line for line in lines if line]


def fitting_tags(processor: str) -> set[Tag]:
    """What pip on such a server accepts."""
    platforms = [f"manylinux_2_{minor}_{processor}" for minor in range(NEWEST_GLIBC, 16, -1)]
    platforms += [f"manylinux2014_{processor}", f"linux_{processor}"]
    return {*cpython_tags(PYTHON, platforms=platforms), *compatible_tags(PYTHON, "cp311", platforms)}


def ask_index(pin: str) -> dict[str, Any]:
    """
    Raises:
        SystemExit: If the index does not answer, also not at the third try.
    """
    name, version = pin.split("==")
    for _ in range(3):
        try:
            with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=30) as answer:
                return json.load(answer)
        except OSError as exc:
            problem = exc
    raise SystemExit(f"PyPI gave no answer about {pin}: {problem}")


def checksums(pin: str, files: Iterable[dict[str, Any]]) -> list[str]:
    """
    Checksums of the wheels that fit.

    Raises:
        SystemExit: If a processor has none.
    """
    found: set[str] = set()
    wheels = [file for file in files if file["packagetype"] == "bdist_wheel" and not file["yanked"]]
    for processor in PROCESSORS:
        tags = fitting_tags(processor)
        fitting = {file["digests"]["sha256"] for file in wheels if tags & parse_wheel_filename(file["filename"])[3]}
        if not fitting:
            raise SystemExit(f"{pin} has no wheel for {processor}.")
        found |= fitting
    return sorted(found)


def _needed_on(server: dict[str, str], needs: dict[str, list[str]]) -> list[tuple[str, Requirement]]:
    """(who asks, what for).  "b[x]" also asks for what b wants for its extra x."""
    wanted = {pin: [Requirement(line) for line in lines] for pin, lines in needs.items()}
    extras = {canonicalize_name(pin.split("==")[0]): {""} for pin in needs}
    while True:
        found = [(pin, requirement) for pin, lines in wanted.items() for requirement in lines
                 if requirement.marker is None or any(requirement.marker.evaluate({**server, "extra": extra})
                                                      for extra in extras[canonicalize_name(pin.split("==")[0])])]
        before = sum(map(len, extras.values()))
        for _, requirement in found:
            extras.setdefault(canonicalize_name(requirement.name), {""}).update(
                map(canonicalize_name, requirement.extras))
        if sum(map(len, extras.values())) == before:
            return found


def missing_packages(needs: dict[str, list[str]]) -> list[str]:
    """What the listed packages ask for on such a server and the list lacks, or has in a wrong version."""
    listed = {canonicalize_name(pin.split("==")[0]): pin.split("==")[1] for pin in needs}
    problems = set()
    for processor in PROCESSORS:
        server = {"python_version": "3.11", "python_full_version": "3.11.9", "os_name": "posix",
                  "sys_platform": "linux", "platform_system": "Linux", "platform_machine": processor,
                  "implementation_name": "cpython", "platform_python_implementation": "CPython"}
        for pin, requirement in _needed_on(server, needs):
            name = canonicalize_name(requirement.name)
            if name not in NOT_NEEDED and (
                    name not in listed or not requirement.specifier.contains(listed[name], prereleases=True)):
                problems.add(f"{pin} needs {requirement}")
    return sorted(problems)


def make_file() -> str:
    """
    Raises:
        SystemExit: If a wheel or a package is missing.
    """
    listed = sorted([*pins(SOURCE.read_text(encoding="utf-8")), *SERVER_ONLY], key=str.lower)
    with ThreadPoolExecutor(8) as pool:
        answers = dict(zip(listed, pool.map(ask_index, listed)))
    if problems := missing_packages({pin: answer["info"]["requires_dist"] or [] for pin, answer in answers.items()}):
        raise SystemExit("The list is not complete:\n  " + "\n  ".join(problems))
    blocks = [" \\\n    ".join([pin, *(f"--hash=sha256:{value}" for value in checksums(pin, answers[pin]["urls"]))])
              for pin in listed]
    return HEADER + "\n" + "\n".join(blocks) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Write requirements-server.txt with checksums from PyPI.")
    parser.add_argument("--check", action="store_true", help="change nothing, exit code 1 if the file is out of date")
    options = parser.parse_args()
    text = make_file()
    count = len(re.findall(r"(?m)^[A-Za-z]", text))
    if options.check:
        same = TARGET.is_file() and TARGET.read_text(encoding="utf-8") == text
        print("Up to date." if same else "Out of date: run this script without --check.")
        return 0 if same else 1
    TARGET.write_text(text, encoding="utf-8")
    print(f"{TARGET.name}: {count} packages.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
