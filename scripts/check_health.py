"""
Ask the running public app whether it checks links with everything that was approved.

    python scripts/check_health.py --socket /run/tabbas-web/web.sock [--host tabbas.example.com]

/api/v1/health also answers with code 200 when the older link model had to step in or the link
rules had to be left out.  For a new version on a server that is not enough.  This script says yes,
with the result 0, only if the status is "ok" and the versions are those of the approval records.

It asks over the Unix socket, as the proxy does, and needs no package.  It asks once: right after
a start the app is still loading its models, so whatever calls it should try again for a while.
"""

from __future__ import annotations

import argparse
import http.client
import json
import socket
import sys
import time
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.check_models import PROJECT_ROOT, approved_versions  # noqa: E402

ADDRESS = "/api/v1/health"
SECONDS = 20                # for the whole answer
MOST_BYTES = 100_000


class SocketWithDeadline(socket.socket):
    """One time limit for everything.  An ordinary one starts anew with every byte that comes in."""

    ends = 0.0

    def wait_no_longer(self) -> None:
        left = self.ends - time.monotonic()
        if left <= 0:
            raise TimeoutError("The answer took too long.")
        self.settimeout(left)

    def recv_into(self, *arguments: Any) -> int:        # what http.client reads with
        self.wait_no_longer()
        return super().recv_into(*arguments)


class SocketConnection(http.client.HTTPConnection):
    """HTTP over a Unix socket."""

    def __init__(self, path: str, host: str) -> None:
        super().__init__(host)
        self.path = path

    def connect(self) -> None:
        self.sock = SocketWithDeadline(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.ends = time.monotonic() + SECONDS
        self.sock.wait_no_longer()
        self.sock.connect(self.path)


def ask(path: str, host: str) -> tuple[int, Any]:
    """The code of the answer and what it says."""
    connection = SocketConnection(path, host)
    try:
        connection.request("GET", ADDRESS, headers={"X-Forwarded-Proto": "https", "Connection": "close"})
        answer = connection.getresponse()
        return answer.status, json.loads(answer.read(MOST_BYTES))
    finally:
        connection.close()


def main(arguments: Optional[list[str]] = None, root: Path = PROJECT_ROOT) -> int:
    parser = argparse.ArgumentParser(description="Ask the running app whether it is ready.", allow_abbrev=False)
    parser.add_argument("--socket", required=True, help="path of the Unix socket, with or without unix: in front")
    parser.add_argument("--host", default="localhost", help="host name to ask for (default: localhost)")
    options = parser.parse_args(arguments)

    try:
        model, rules = approved_versions(root)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"The approval records cannot be used ({type(exc).__name__}).", file=sys.stderr)
        return 1
    try:
        code, health = ask(options.socket[5:] if options.socket.startswith("unix:") else options.socket, options.host)
    except Exception as exc:  # noqa: BLE001 - whatever it is, the app is not ready
        print(f"No usable answer from the app ({type(exc).__name__}).", file=sys.stderr)
        return 1

    expected = {"status": "ok", "link_model_version": model, "link_rules_version": rules}
    found = {name: health.get(name) if isinstance(health, dict) else None for name in expected}
    if code == 200 and found == expected:
        print(f"Ready: link model {model}, link rules {rules}.")
        return 0
    print(f"Not ready (code {code}):", file=sys.stderr)
    for name, value in expected.items():
        print(f"  {name} is {json.dumps(found[name])}, expected {json.dumps(value)}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
