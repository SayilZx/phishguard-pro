"""
What a server uses: the gunicorn files, the locked packages, logs without anybody's words, and
Redis over a Unix socket.  gunicorn itself is not needed and does not run here.
"""

import logging
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from tests.conftest import PROJECT_ROOT, TEST_ENV
from tests.test_config import MARKER, SAFE_PRODUCTION, assert_private
from tests.test_frontend_and_docs import TRAINING_ONLY, normalise, pinned_in, requirement_lines

LOCK_FILE = "requirements-server.txt"


# --- The gunicorn files ------------------------------------------------------

@pytest.fixture
def gunicorn_file(monkeypatch):
    """Read a file as gunicorn does, and put back what it changed in this process."""
    root, gunicorn = logging.getLogger(), logging.getLogger("gunicorn.error")
    before = list(root.handlers), list(gunicorn.filters), logging.raiseExceptions
    for owner, name in ((sys, "excepthook"), (threading, "excepthook"), (sys, "unraisablehook"), (__import__("warnings"), "showwarning")):
        monkeypatch.setattr(owner, name, getattr(owner, name))
    monkeypatch.setattr(sys, "path", list(sys.path))

    def read(name, **environment):
        for variable in ("TABBAS_SOCKET", "TABBAS_THREADS"):
            monkeypatch.delenv(variable, raising=False)
        for variable, value in environment.items():
            monkeypatch.setenv(variable, value)
        return runpy.run_path(str(PROJECT_ROOT / "deploy" / f"gunicorn_{name}.py"))

    yield read
    root.handlers[:], gunicorn.filters[:], logging.raiseExceptions = before


@pytest.mark.parametrize("name, threads", [("web", 16), ("admin", 2)])
def test_each_app_is_one_process_behind_a_socket(gunicorn_file, name, threads):
    values = gunicorn_file(name)
    assert (values["workers"], values["worker_class"], values["threads"]) == (1, "gthread", threads)
    assert values["bind"] == f"unix:/run/tabbas-{name}/{name}.sock"
    assert 0o777 & ~values["umask"] == 0o660        # owner and group, nobody else
    assert values["accesslog"] is None and values["control_socket_disable"] is True
    assert "max_requests" not in values and "preload_app" not in values
    # There has to be time left for open requests before the emails, and after them
    assert values["graceful_timeout"] >= 60 and values["timeout"] >= 60
    # Nobody may move the app to another path or pretend https with another header
    assert values["forwarder_headers"] == "" and values["secure_scheme_headers"] == {"X-FORWARDED-PROTO": "https"}


def test_socket_and_threads_come_from_the_environment(gunicorn_file):
    values = gunicorn_file("web", TABBAS_SOCKET="unix:/tmp/other.sock", TABBAS_THREADS="3")
    assert (values["bind"], values["threads"]) == ("unix:/tmp/other.sock", 3)


def test_reading_the_file_again_adds_nothing_twice(gunicorn_file):
    gunicorn_file("web")
    count = len(logging.getLogger().handlers), len(logging.getLogger("gunicorn.error").filters)
    gunicorn_file("web")
    assert (len(logging.getLogger().handlers), len(logging.getLogger("gunicorn.error").filters)) == count


def test_waiting_emails_are_finished_at_a_stop(gunicorn_file, app):
    """The email comes from work that is still running when the process is told to stop."""
    from backend.accounts import background

    done, go = [], threading.Event()

    def sign_up():
        go.wait(5)
        background.send_later(done.append, "email")

    background.later(sign_up)
    threading.Timer(0.1, go.set).start()
    gunicorn_file("web")["worker_exit"](None, None)
    assert done == ["email"]


def test_a_stop_does_not_wait_for_ever(app, logs):
    from backend.accounts import background

    go = threading.Event()
    background.later(go.wait, 5)
    background.finish(0.05)
    go.set()
    assert "1 pieces of background work" in logs.text


def test_address_behind_a_unix_socket(app, make_app):
    """gunicorn gives an empty address there.  Only the entry of our own proxy counts."""
    from backend.extensions import client_ip, client_network
    from flask import request

    application = make_app(TRUSTED_PROXY_COUNT="1")

    @application.route("/test-address")
    def address():
        return f"{client_ip()} {client_network()} {request.scheme}"

    def ask(**headers):
        return application.test_client().get("/test-address", environ_overrides={"REMOTE_ADDR": ""},
                                             headers={name.replace("_", "-"): value for name, value in headers.items()}).text

    assert ask() == "unknown unknown http"
    assert ask(X_Forwarded_For="203.0.113.7", X_Forwarded_Proto="https") == "203.0.113.7 203.0.113.7 https"
    assert ask(X_Forwarded_For="198.51.100.1, 203.0.113.7") == "203.0.113.7 203.0.113.7 http"
    assert ask(X_Forwarded_For="2001:db8:1:2::3") == "2001:db8:1:2::3 2001:db8:1:2::/64 http"
    assert application.test_client().get("/", environ_overrides={"REMOTE_ADDR": ""}).status_code == 200


# --- Nobody's words in the output of a server --------------------------------

def gunicorn_says(caplog_lines, message, *arguments, error=None):
    from config.private_log import GunicornFilter

    record = logging.LogRecord("gunicorn.error", logging.WARNING, "glogging.py", 1, message, arguments,
                               (type(error), error, error.__traceback__) if error else None)
    assert GunicornFilter().filter(record)
    caplog_lines.append(logging.Formatter("%(message)s").format(record))
    return caplog_lines[-1]


def test_gunicorn_quotes_no_request():
    """The messages are those of gunicorn 27.0.1."""
    lines = []
    try:
        raise ValueError(MARKER)
    except ValueError as exc:
        error = exc
    assert gunicorn_says(lines, f"Invalid request from ip=: Invalid HTTP request line: 'GET /{MARKER}'") == (
        "A request that is not valid HTTP was refused.")
    failed = gunicorn_says(lines, "Error handling request %s %s", "GET", f"/{MARKER}", error=error)
    assert failed.startswith("A request failed outside the app. ValueError at test_server_files.py:")
    gunicorn_says(lines, f"anything else {MARKER}")
    gunicorn_says(lines, "Exception during worker exit:\n%s", MARKER)
    assert gunicorn_says(lines, "Booting worker with pid: %s", 12) == "Booting worker with pid: 12"
    assert gunicorn_says(lines, "Worker (pid:%s) was sent %s!", 12, "SIGTERM") == "Worker (pid:12) was sent SIGTERM!"
    assert MARKER not in "\n".join(lines)


NOISE = """
import gc, logging, sys, threading, warnings
import {module} as wsgi

words = {marker!r}
logging.getLogger("sqlalchemy.pool").error("lost %s", words, exc_info=ValueError(words))
logging.getLogger("urllib3.connectionpool").warning("Retrying: " + words)
logging.getLogger("whois").error("Error: " + words)
logging.getLogger("any").warning("%d", words)
warnings.warn(words)
def fail(*_):
    raise ValueError(words)
thread = threading.Thread(target=fail); thread.start(); thread.join()
class Odd:
    __del__ = fail
odd = Odd(); del odd; gc.collect()
kinds = [type(handler).__name__ for handler in logging.getLogger("phishguard").handlers]
print("HANDLERS", kinds, type(wsgi.app).__name__)
"""


@pytest.mark.parametrize("error, shown", [
    ("ValueError('ada@example.com')", "ValueError at <string>:"),
    ("ConfigurationError('SITE_URL must be set.')", "SITE_URL must be set.")])
def test_last_words_of_a_program(error, shown):
    """What ends a program says no words, except why the settings were refused."""
    result = subprocess.run(
        [sys.executable, "-B", "-c", "from config.private_log import set_up; set_up()\n"
         f"from config.settings import ConfigurationError\nraise {error}"],
        cwd=PROJECT_ROOT, env={**os.environ, **TEST_ENV}, capture_output=True, text=True, timeout=30)
    assert result.returncode == 1 and shown in result.stderr
    assert "ada@example.com" not in result.stderr and "Traceback" not in result.stderr


def test_errors_are_described_with_the_same_words_as_in_the_app():
    from backend.utils.logger import describe_exception
    from config.private_log import _describe

    class DatabaseError(Exception):
        orig = type("Original", (Exception,), {"pgcode": "23505"})()

    def raised(error):
        try:
            raise error
        except Exception as exc:  # noqa: BLE001
            return exc

    try:
        int(MARKER)
    except ValueError as exc:
        deeper = exc
    errors = [ValueError(MARKER), raised(ValueError(MARKER)), DatabaseError(MARKER), raised(DatabaseError(MARKER)),
              raised(KeyError()), deeper]
    texts = [_describe(error) for error in errors]
    assert texts == [describe_exception(error) for error in errors]
    assert texts[0] == "ValueError" and texts[2] == "DatabaseError (SQLSTATE 23505)"
    assert re.fullmatch(r"DatabaseError \(SQLSTATE 23505\) at test_server_files\.py:\d+", texts[3])
    assert MARKER not in "".join(texts)


def test_gunicorn_says_why_the_settings_were_refused():
    from config.settings import ConfigurationError

    try:
        raise ConfigurationError("SITE_URL must be set.")
    except ConfigurationError as exc:
        assert "SITE_URL must be set." in gunicorn_says([], "Exception in worker process", error=exc)


@pytest.mark.parametrize("module, kind", [("backend.wsgi", "PhishGuardFlask"), ("admin.wsgi", "AdminFlask")])
def test_nothing_quotes_anybody_in_the_output(app, module, kind):
    """A process as gunicorn starts it, in which everything that prints on its own has something to say."""
    done = subprocess.run([sys.executable, "-B", "-c", NOISE.format(module=module, marker=MARKER)], cwd=PROJECT_ROOT,
                          env={**os.environ, "LOG_TO_FILE": "off"}, capture_output=True, text=True, timeout=60)
    printed = done.stdout + done.stderr
    assert done.returncode == 0, printed
    assert MARKER not in printed
    assert f"HANDLERS ['StreamHandler'] {kind}" in printed          # no file, and no word about it
    assert "log file" not in printed
    for line in ("[sqlalchemy.pool] A message from <string>", ": ValueError", "[urllib3.connectionpool]",
                 "UserWarning at", "Error in a thread: ValueError at", "Error that could not be raised: ValueError at"):
        assert line in printed, line


# --- Redis over a Unix socket ------------------------------------------------

@pytest.fixture
def redis_socket():
    """A Redis of our own, without a port, that ends with the test."""
    server = shutil.which("redis-server") or "/opt/homebrew/bin/redis-server"
    if not Path(server).is_file():
        pytest.skip("redis-server is not on this computer")
    folder = tempfile.mkdtemp(prefix="tabbas_redis_", dir="/tmp")       # a socket path has to be short
    path = Path(folder) / "redis.sock"
    process = subprocess.Popen([server, "--port", "0", "--unixsocket", str(path), "--save", "", "--appendonly", "no",
                                "--dir", folder], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.monotonic() + 10
        while not path.exists():
            assert process.poll() is None and time.monotonic() < end, "Redis did not start"
            time.sleep(0.02)
        yield path, process
    finally:
        process.terminate()
        process.wait(10)
        shutil.rmtree(folder)


def test_limits_are_counted_in_redis_over_a_unix_socket(app, make_app, redis_socket):
    from backend.accounts import limits as account_limits
    from backend.extensions import limiter

    path, process = redis_socket
    application = make_app(**{**SAFE_PRODUCTION, "RATE_LIMIT_STORAGE_URI": f"redis+unix://{path}?db=0"})
    client = application.test_client()
    assert type(limiter.storage).__name__ == "RedisStorage" and limiter.storage.check()
    with application.test_request_context("/sign-in"):
        assert account_limits.email_request("sign-up") is None
    assert limiter.storage.storage.dbsize() >= 1

    def wrong_token():
        return client.get("/api/v1/stats", headers={"Authorization": "Bearer x"}).status_code

    assert [wrong_token() for _ in range(21)] == [401] * 20 + [429]
    process.terminate()
    process.wait(10)
    assert wrong_token() == 503


def test_admin_tries_are_counted_in_redis_over_a_unix_socket(app, redis_socket, monkeypatch):
    from admin import tries
    from config.settings import settings

    monkeypatch.setattr(settings, "RATE_LIMIT_STORAGE_URI", f"redis+unix://{redis_socket[0]}?db=0")
    assert tries.make_counter().storage.check()


# --- The locked packages -----------------------------------------------------

def locked():
    """{"name==version": [checksums]}"""
    text = (PROJECT_ROOT / LOCK_FILE).read_text(encoding="utf-8")
    blocks = [line for line in text.replace("\\\n", " ").splitlines() if line.strip() and not line.startswith("#")]
    return {block.split()[0]: block.split()[1:] for block in blocks}


def test_server_file_has_the_versions_of_the_live_app():
    """It stands apart from the other three files: they are for people, this one is made by a script."""
    pins = set(locked())
    assert pins == {*requirement_lines("requirements.txt"), "gunicorn==27.0.1", "greenlet==3.5.6"}, (
        "Run scripts/lock_server_requirements.py")
    names = {normalise(pin.split("==")[0]) for pin in pins}
    assert len(names) == len(pins)
    # greenlet is there for Playwright too, and in the same version
    others = {*TRAINING_ONLY, *pinned_in("requirements-dev.txt"), *pinned_in("requirements-training.txt")}
    assert not names & (others - {"greenlet"})
    assert not [name for name in names if "nvidia" in name]


def test_every_locked_package_has_checksums():
    for pin, sums in locked().items():
        assert sums and all(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", value) for value in sums), pin


def test_lock_script_finds_a_missing_package():
    from scripts.lock_server_requirements import missing_packages

    needs = {"one==1.0": ["two>=2", "three; extra == 'more'", "four; sys_platform == 'win32'", "nvidia-nccl-cu12"],
             "two==2.1": ["Five_Six"]}
    assert missing_packages(needs) == ["two==2.1 needs Five_Six"]
    assert missing_packages({"one==1.0": ["two>=3"], "two==2.1": []}) == ["one==1.0 needs two>=3"]


def test_lock_script_follows_extras():
    from scripts.lock_server_requirements import missing_packages

    needs = {"a==1": ["b[X]"], "b==1": ["c; extra == 'x'", "d; extra == 'other'"]}
    assert missing_packages(needs) == ["b==1 needs c; extra == \"x\""]
    assert missing_packages({**needs, "c==1": ["b[other]"]}) == ["b==1 needs d; extra == \"other\""]
    assert missing_packages({**needs, "a==1": ["b"]}) == []


def test_lock_script_takes_only_wheels_that_fit():
    from scripts.lock_server_requirements import checksums

    def file(name, kind="bdist_wheel", yanked=False):
        return {"filename": name, "packagetype": kind, "yanked": yanked, "digests": {"sha256": name}}

    good = ["a-1-cp311-cp311-manylinux_2_17_aarch64.manylinux2014_aarch64.whl", "a-1-cp39-abi3-manylinux_2_28_x86_64.whl"]
    bad = ["a-1-cp312-cp312-manylinux_2_17_aarch64.whl", "a-1-cp311-cp311-macosx_11_0_arm64.whl",
           "a-1-cp311-cp311-musllinux_1_2_x86_64.whl", "a-1-cp311-cp311-manylinux_2_41_x86_64.whl"]
    files = [*map(file, good + bad), file("a-1.tar.gz", "sdist"), file("a-1-py3-none-any.whl", yanked=True)]
    assert checksums("a==1", files) == sorted(good)
    with pytest.raises(SystemExit, match="aarch64"):
        checksums("a==1", [file(good[1])])
