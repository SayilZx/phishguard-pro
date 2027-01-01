"""Helpers for the tests of the CERT list.  Every entry is invented, and nothing reaches CERT Polska: see FakeCert."""

import json
import socketserver
import threading
import time
from datetime import datetime, timedelta, timezone
from email.utils import formatdate
from http.client import HTTPConnection
from pathlib import Path

import pytest

from backend.known_lists.cert import list_file

TABLE = json.loads((Path(__file__).parent / "cert_links.json").read_text(encoding="utf-8"))
ENTRIES = TABLE["entries"]


def ago(**delta):
    return datetime.now(timezone.utc) - timedelta(**delta)


def as_bytes(names):
    return ("\n".join(names) + "\n").encode()


def many(count, first=0):
    return [f"site{number}.example" for number in range(first, first + count)]


def write_list(folder, names=ENTRIES, source=list_file.INVENTED, **delta):
    """Put a list in place without the comparison with an earlier one."""
    data = list_file._as_file(set(names), source, ago(**delta))
    with list_file._locked(str(folder)) as inside:
        list_file._write(inside, list_file.LIST, data)


class FakeCert:
    """A server on this computer that stands where CERT Polska would be.  ``answer`` is what it writes, byte by byte."""

    def __init__(self):
        self.asked, self.answer, self.wait, self.drip = [], b"", 0.0, None
        fake = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                request = b""
                while not request.endswith(b"\r\n\r\n"):
                    line = self.rfile.readline()
                    if not line:
                        return
                    request += line
                fake.asked.append(request.decode())
                time.sleep(fake.wait)
                try:
                    if fake.drip:
                        for byte in fake.answer:
                            self.wfile.write(bytes([byte]))
                            time.sleep(fake.drip)
                    else:
                        self.wfile.write(fake.answer)
                except OSError:
                    pass

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def says(self, body=b"", status="200 OK", clock=0.0, without=(), **headers):
        found = {"Date": formatdate(time.time() + clock, usegmt=True), "Content-Type": "text/plain; charset=utf-8",
                 "Content-Length": str(len(body))} | {name.replace("_", "-"): value for name, value in headers.items()}
        lines = [f"{name}: {value}" for name, value in found.items() if name not in without]
        self.answer = "\r\n".join([f"HTTP/1.1 {status}", *lines, "Connection: close", "", ""]).encode() + body

    def says_in_pieces(self, body, is_cut=False, size=5000):
        pieces = [body[at:at + size] for at in range(0, len(body), size)]
        sent = b"".join(b"%x\r\n%s\r\n" % (len(piece), piece) for piece in pieces)
        self.says(sent if is_cut else sent + b"0\r\n\r\n", without=("Content-Length",), Transfer_Encoding="chunked")

    def connect(self, seconds):
        return HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=seconds)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_cert():
    fake = FakeCert()
    yield fake
    fake.close()


@pytest.fixture
def cert_folder(tmp_path):
    folder = tmp_path / "cert"
    folder.mkdir()
    return folder


@pytest.fixture
def cert_app(make_app, cert_folder, monkeypatch):
    """
    cert_app() uses the invented entries of cert_links.json.  cert_app("on") shows what the real wording
    would be: as if the download job were installed, and still with nothing but invented entries.
    """
    def build(mode="stand-in", names=ENTRIES, age=None, **environment):
        if mode == "on":
            from backend.known_lists.cert import fetch

            monkeypatch.setattr(fetch, "is_installed", lambda folder: True)
        if names is not None:
            write_list(cert_folder, names, list_file.CERT if mode == "on" else list_file.INVENTED, **(age or {"hours": 1}))
        return make_app(CERT_WARNING_LIST=mode, CERT_WARNING_LIST_FOLDER=str(cert_folder), **environment)

    return build


def cert_of(response):
    return response.get_json()["known_lists"]["cert"]


# --- Programs that a test starts -----------------------------------------------------------------

_GUARD = '''
import os, socket
def stop(self, *a):
    at = a[-1] if a else None
    if self.family in (socket.AF_INET, socket.AF_INET6) and at and at[0] not in ("127.0.0.1", "localhost", "::1"):
        open(os.environ["GUARD_LOG"], "a").write(str(at[0]) + "\\n")
        raise OSError("Outside network access is blocked in tests")
def guard(name):
    real = getattr(socket.socket, name)
    def guarded(self, *a):
        stop(self, *a)
        return real(self, *a)
    setattr(socket.socket, name, guarded)
for name in ("connect", "connect_ex", "sendto"):
    guard(name)
def no_lookup(host, *a, **k):
    if host in ("127.0.0.1", "localhost", "::1", "", None):
        return real_lookup(host, *a, **k)
    open(os.environ["GUARD_LOG"], "a").write(str(host) + "\\n")
    raise OSError("Outside network access is blocked in tests")
real_lookup, socket.getaddrinfo = socket.getaddrinfo, no_lookup
socket.gethostbyname = socket.gethostbyname_ex = socket.gethostbyaddr = no_lookup
'''


@pytest.fixture
def child(tmp_path):
    """
    child(*arguments, input="") runs Python in a program of its own.  It can't reach anything outside this
    computer either, and trying to fails the test.  child.attempts() has what it tried.
    """
    import os
    import subprocess
    import sys

    guard, log = tmp_path / "guard", tmp_path / "guard.log"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(_GUARD)
    log.write_text("")
    root = str(Path(__file__).resolve().parent.parent)
    environment = {"PATH": os.environ["PATH"], "PYTHONPATH": os.pathsep.join([str(guard), root]), "GUARD_LOG": str(log),
                   "PYTHONDONTWRITEBYTECODE": "1", "LANG": "en_US.UTF-8"}

    def run(*arguments, input=""):
        return subprocess.run([sys.executable, *map(str, arguments)], input=input, capture_output=True, text=True,
                              timeout=60, cwd=root, env=environment)

    run.attempts = lambda: log.read_text().split()
    run.may_try = False
    yield run
    assert run.may_try or not run.attempts(), "A program started by a test tried to reach the internet."
