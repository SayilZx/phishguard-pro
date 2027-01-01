"""
scripts/cert_list.py
====================
Looks after the copy of the CERT Polska Warning List.  It downloads nothing, and it prints no name from
the list except entries that are held back.  On the server, "sudo tabbas cert-list" runs it.

    python scripts/cert_list.py status FOLDER
        the list in use, and a list that was refused because too much changed

    python scripts/cert_list.py accept FOLDER FINGERPRINT
        use the refused list after all.  The fingerprint is the one that "status" shows, and you
        type the number of names.  If another list was refused since then, nothing happens

    python scripts/cert_list.py review FOLDER
        both in one: shows the refused list and its entries that would be held back, and asks

    python scripts/cert_list.py check FOLDER
        one sentence for everything that the owner of the server should know, and nothing if all is well

    python scripts/cert_list.py usable FOLDER
        ends with 0 if there is a real list in date, otherwise it says why not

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
    list_file.MISSING: "There is no list yet.",
    "too-old": "The list is too old or from the future.",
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
          f"To look at it and decide: sudo tabbas cert-list review, or python scripts/cert_list.py review {folder}")


def accept(folder: str, fingerprint: str) -> None:
    _accept(folder, fingerprint, input("Type the number of names of the refused list, as status shows it: "))


def _accept(folder: str, fingerprint: str, typed: str) -> None:
    typed = typed.replace(",", "").strip()
    if not typed.isascii() or not typed.isdigit():
        raise NotUsed(list_file.ANOTHER_FILE)
    copy = list_file.accept(folder, fingerprint.strip().lower(), int(typed))
    print(f"Done. {len(copy.names):,} names are in use. The download began {_when(copy.fetched_at)}, and the 24 hours count from then.")


def _print_held_back(copy: list_file.Copy) -> None:
    from backend.known_lists.cert.held_back import why_held_back
    from backend.utils.helpers import extract_hostname

    found = []
    for name in copy.names:
        try:
            if why_held_back(extract_hostname(name)):
                found.append(name)
        except ValueError:
            continue
    print(f"Entries that don't count, because they would hit everybody on a shared service or a company: {len(found):,}")
    for name in sorted(found):
        print(f"  {name}")


def review(folder: str) -> None:
    status(folder)
    found = list_file.refusal(folder)
    if found is None:
        return
    _print_held_back(list_file.read(folder, list_file.REFUSED))
    print("\nA big change can be real, or a mistake at CERT Polska. If you are not sure, leave it: the list in use\n"
          "stays until it is 24 hours old, and a list that changed less is taken by itself.")
    try:
        typed = input("To use the refused list, type its number of names. To leave it, press Return: ").strip()
    except EOFError:
        typed = ""
    if not typed:
        print("Nothing was changed.")
        return
    _accept(folder, found.fingerprint, typed)


def problems(folder: str) -> list[str]:
    """For the alerts.  One missed download is none: what counts is the age."""
    said = []
    try:
        copy = list_file.read(folder)
        age = list_file.seconds_old(copy)
        if copy.source != list_file.CERT:
            said.append("The list on the server is an invented one.")
        elif age > list_file.MAX_AGE.total_seconds():
            said.append(f"The CERT list is {age / 3600:.0f} hours old, so the site doesn't use it any more.")
        elif age >= list_file.WARN_AGE.total_seconds():
            said.append(f"The CERT list is {age / 3600:.0f} hours old. After 24 hours the site stops using it.")
        elif age < -60:
            said.append("The CERT list is from the future, so the clock of the server is or was wrong.")
    except NotUsed as exc:
        said.append("There is no CERT list on the server." if exc.reason == list_file.MISSING else
                    f"The CERT list on the server can't be used ({exc.reason}).")
    last = list_file.read_status(folder)
    if said and last.get("result") not in (None, "ok"):
        said.append(f"The last try ended with: {last['result']}.")
    try:
        if list_file.refusal(folder):
            said.append("A new CERT list was refused, because too much changed. Run: sudo tabbas cert-list review")
    except NotUsed:
        said.append("The refused CERT list can't be read.")
    return said


def check(folder: str) -> None:
    if said := problems(folder):
        print(" ".join(said))


def usable(folder: str) -> None:
    copy = list_file.read(folder)
    if copy.source != list_file.CERT:
        raise NotUsed(list_file.OTHER_SOURCE)
    if not -60 <= list_file.seconds_old(copy) <= list_file.MAX_AGE.total_seconds():
        raise NotUsed("too-old")


def invent(folder: str, names: str, hours: float) -> None:
    raw = Path(names).read_bytes()
    copy = list_file.install(folder, raw, list_file.INVENTED, datetime.now(timezone.utc) - timedelta(hours=hours))
    print(f"Done. {len(copy.names):,} invented names, as if downloaded {_when(copy.fetched_at)}.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    jobs = parser.add_subparsers(dest="job", required=True)
    for name in ("status", "accept", "review", "check", "usable", "invent"):
        jobs.add_parser(name).add_argument("folder")
    jobs.choices["accept"].add_argument("fingerprint")
    jobs.choices["invent"].add_argument("names")
    jobs.choices["invent"].add_argument("--hours-old", type=float, default=0.0)
    chosen = parser.parse_args()
    try:
        if chosen.job in ("status", "review", "check", "usable"):
            {"status": status, "review": review, "check": check, "usable": usable}[chosen.job](chosen.folder)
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
