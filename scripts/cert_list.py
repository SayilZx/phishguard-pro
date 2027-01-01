"""
scripts/cert_list.py
====================
Looks after the copy of the CERT Polska Warning List.  It downloads nothing.

    python scripts/cert_list.py status FOLDER
        the list in use, and a list that was refused because too much changed

    python scripts/cert_list.py accept FOLDER FINGERPRINT
        use the refused list after all.  The fingerprint is the one that "status" shows, and you
        type the number of names.  If another list was refused since then, nothing happens

    python scripts/cert_list.py invent FOLDER NAMES.txt [--hours-old N]
        make a list of invented entries for CERT_WARNING_LIST=stand-in, from a file with one name
        on each line.  Production never uses it
"""

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.known_lists.cert import list_file  # noqa: E402
from backend.known_lists.cert.list_file import NotUsed  # noqa: E402

WORDS = {
    list_file.ANOTHER_FILE: "This is not the list that is refused now. Nothing was changed. Run status again and look at the new numbers.",
    list_file.NOTHING_REFUSED: "No list is waiting to be accepted.",
    list_file.NOT_NEWER: "The list in use is newer than the refused one. Nothing was changed.",
    list_file.BUSY: "Another run is replacing the list right now. Try again in a minute.",
    list_file.NO_FOLDER: "There is no such folder, or it is a link to another one.",
    list_file.NOT_WRITTEN: "The file could not be written. The list in use is as it was, unless status shows the new one.",
    list_file.BAD_FILE: "The file is damaged or is not a normal file. Nothing was changed.",
    list_file.OTHER_SOURCE: "This folder holds a list of the other kind, invented or real. Use another folder.",
}


def _when(at: datetime) -> str:
    return at.strftime("%Y-%m-%d %H:%M UTC")


def status(folder: str) -> None:
    try:
        copy = list_file.read(folder)
        hours = list_file.seconds_old(copy) / 3600
        print(f"In use: {len(copy.names):,} names, {'INVENTED, ' if copy.source == list_file.INVENTED else ''}"
              f"download began {_when(copy.fetched_at)}, {hours:.1f} hours ago, fingerprint {copy.fingerprint}")
        if not 0 <= hours <= 24:
            print("It is too old or from the future, so the site doesn't use it.")
    except NotUsed as exc:
        if exc.reason != list_file.MISSING:
            raise
        print("In use: nothing yet")
    last = list_file.read_status(folder)
    if last:
        print(f"Last try: {last.get('result')}, {last.get('tried_at')}")
    found = list_file.refusal(folder)
    if found is None:
        print("Refused: nothing")
        return
    of = found.numbers
    print(f"Refused: {of['now']:,} names, download began {_when(found.fetched_at)}, fingerprint {found.fingerprint}\n"
          f"  before {of['before']:,}, gone {of['gone']:,}, new {of['added']:,}\n"
          f"  since about a day ago: gone {of['day_gone']:,}, new {of['day_added']:,}\n"
          f"To use it: python scripts/cert_list.py accept {folder} {found.fingerprint}")


def accept(folder: str, fingerprint: str) -> None:
    typed = input("Type the number of names of the refused list, as status shows it: ").replace(",", "").strip()
    if not typed.isascii() or not typed.isdigit():
        raise NotUsed(list_file.ANOTHER_FILE)
    copy = list_file.accept(folder, fingerprint.strip().lower(), int(typed))
    print(f"Done. {len(copy.names):,} names are in use. The download began {_when(copy.fetched_at)}, and the 24 hours count from then.")


def invent(folder: str, names: str, hours: float) -> None:
    raw = Path(names).read_bytes()
    copy = list_file.install(folder, raw, list_file.INVENTED, datetime.now(timezone.utc) - timedelta(hours=hours))
    print(f"Done. {len(copy.names):,} invented names, as if downloaded {_when(copy.fetched_at)}.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    jobs = parser.add_subparsers(dest="job", required=True)
    for name in ("status", "accept", "invent"):
        jobs.add_parser(name).add_argument("folder")
    jobs.choices["accept"].add_argument("fingerprint")
    jobs.choices["invent"].add_argument("names")
    jobs.choices["invent"].add_argument("--hours-old", type=float, default=0.0)
    chosen = parser.parse_args()
    try:
        if chosen.job == "status":
            status(chosen.folder)
        elif chosen.job == "accept":
            accept(chosen.folder, chosen.fingerprint)
        else:
            invent(chosen.folder, chosen.names, chosen.hours_old)
    except NotUsed as exc:
        print(WORDS.get(exc.reason, f"Nothing was changed: {exc.reason}."), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
