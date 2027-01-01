"""
scripts/cert_download.py
========================
Downloads the CERT Polska Warning List once, for the timer on the server:

    python3.11 -E -s -B scripts/cert_download.py FOLDER

It runs as the user tabbas-cert, and for every other user the download is locked.  It needs only the
standard library, and nothing of the app.  A try that fails is written down in FOLDER/status.json and
is no failure of the program: the next one comes in 5 minutes, and scripts/cert_list.py says when the
copy gets too old.  It never prints a name from the list.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.known_lists.cert import fetch, list_file  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print("Say the folder of the list.", file=sys.stderr)
        return 2
    result = fetch.run(sys.argv[1])
    print(f"CERT list: {result}")
    if result == list_file.NO_FOLDER or result == fetch.LOCKED:
        return 1                    # the setup is wrong, and another try would not help
    return 0


if __name__ == "__main__":
    sys.exit(main())
