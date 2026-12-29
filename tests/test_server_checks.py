"""The two checks for a new version on a server: the model files, and the running app."""

import json
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler

import pytest

from scripts import check_health, check_models
from tests.conftest import PROJECT_ROOT

MODELS = ["url_model_v3.1.details.json", "url_model_v3.1_trees.json", "url_model_v3.1_text.safetensors",
          "xgboost_url_classifier.json", "xgboost_url_classifier.details.json"]
READY = {"status": "ok", "link_model_version": "3.1", "link_rules_version": "1.1", "database": True}


# --- The model files ---------------------------------------------------------

@pytest.fixture
def copy(tmp_path):
    """A project with the real records and code, and small invented models that fit changed records."""
    for name in (*check_models.code_checksums(), *(f"data/processed/{record}" for record in (
            check_models.MODEL_RECORD, check_models.RULES_RECORD, check_models.LOCK_FILE))):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PROJECT_ROOT / name, tmp_path / name)
    (tmp_path / "models").mkdir()
    checksums = {}
    for name in MODELS:
        (tmp_path / "models" / name).write_text(f"invented {name}")
        checksums[name] = check_models.hashlib.sha256(f"invented {name}".encode()).hexdigest()
    change(tmp_path, check_models.MODEL_RECORD, files_sha256={name: checksums[name] for name in MODELS[:3]})
    change(tmp_path, check_models.RULES_RECORD, link_model_files_sha256={name: checksums[name] for name in MODELS[:3]})
    change(tmp_path, check_models.LOCK_FILE, models_sha256=checksums)
    return tmp_path


def change(root, record, **values):
    path = root / "data" / "processed" / record
    path.write_text(json.dumps({**json.loads(path.read_text()), **values}))


def results(capsys):
    lines = capsys.readouterr().out.splitlines()
    return {name: result for result, name in (line.split() for line in lines[:-1])}


def test_everything_is_right(copy, capsys):
    assert check_models.main([], copy) == 0
    found = results(capsys)
    assert list(found)[:5] == MODELS and set(found.values()) == {"OK"}
    assert "backend/link_rules/rules.py" in found and "backend/utils/helpers.py" in found


def test_missing_damaged_and_swapped_files(copy, capsys):
    folder = copy / "models"
    (folder / MODELS[0]).unlink()
    (folder / MODELS[1]).write_text("invented")
    (folder / MODELS[3]).rename(folder / "other")
    (folder / MODELS[4]).rename(folder / MODELS[3])
    (folder / "other").rename(folder / MODELS[4])
    assert check_models.main([], copy) == 1
    found = results(capsys)
    assert [found[name] for name in MODELS] == ["missing", "wrong", "OK", "wrong", "wrong"]


def test_a_folder_in_place_of_a_file(copy, capsys):
    (copy / "models" / MODELS[2]).unlink()
    (copy / "models" / MODELS[2]).mkdir()
    assert check_models.main([], copy) == 1 and results(capsys)[MODELS[2]] == "wrong"


def test_another_folder(copy, tmp_path, capsys):
    (copy / "models").rename(copy / "elsewhere")
    assert check_models.main([], copy) == 1
    assert set(list(results(capsys).values())[:5]) == {"missing"}
    assert check_models.main(["--folder", str(copy / "elsewhere")], copy) == 0


def test_changed_code(copy, capsys):
    path = copy / "backend" / "link_rules" / "rules.py"
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    assert check_models.main([], copy) == 0             # line endings do not count
    path.write_bytes(path.read_bytes() + b"# one more line\n")
    capsys.readouterr()
    assert check_models.main([], copy) == 1
    assert [name for name, result in results(capsys).items() if result != "OK"] == ["backend/link_rules/rules.py"]


@pytest.mark.parametrize("record, values", [
    (check_models.MODEL_RECORD, {"approved": False}), (check_models.RULES_RECORD, {"approved": "yes"}),
    (check_models.RULES_RECORD, {"link_model": "3.0"}), (check_models.RULES_RECORD, {"link_model_files_sha256": {}}),
    (check_models.MODEL_RECORD, {"code_sha256": {"backend/utils/helpers.py": "0"}}),
    (check_models.LOCK_FILE, {"models_sha256": {}}), (check_models.LOCK_FILE, {"models_sha256": None})])
def test_records_that_approve_nothing(copy, capsys, record, values):
    change(copy, record, **values)
    for arguments in ([], ["--list"]):
        assert check_models.main(arguments, copy) == 1
        printed = capsys.readouterr()
        assert printed.out == "" and "cannot be used" in printed.err


def test_a_missing_record(copy, capsys):
    (copy / "data" / "processed" / check_models.RULES_RECORD).unlink()
    assert check_models.main([], copy) == 1 and "cannot be used" in capsys.readouterr().err


def test_names_for_the_copy_script():
    """With the real records, and in a Python that has no packages at all."""
    answer = subprocess.run([sys.executable, "-S", "-B", "scripts/check_models.py", "--list"], cwd=PROJECT_ROOT,
                            capture_output=True, text=True, timeout=20)
    assert (answer.returncode, answer.stdout.split(), answer.stderr) == (0, MODELS, "")


def test_the_same_code_files_as_the_app():
    from backend.link_rules import approval

    assert set(check_models.code_checksums()) == set(approval.CODE_FILES)
    assert check_models.code_checksums() == approval.code_checksums()


# --- The running app ---------------------------------------------------------

@pytest.fixture
def serve():
    """serve(code, body) answers on a Unix socket.  Returns its path and the requests."""
    servers = []
    folder = tempfile.mkdtemp(prefix="tabbas")          # short: the path of a socket has a limit

    def start(code, body):
        requests = []

        class Answer(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append((self.path, dict(self.headers)))
                self.send_response(code)
                self.end_headers()
                self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())

            def log_message(self, *_):
                pass

            def address_string(self):
                return ""

        server = socketserver.UnixStreamServer(f"{folder}/{len(servers)}.sock", Answer)
        servers.append(server)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return server.server_address, requests

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()
    shutil.rmtree(folder)


@pytest.mark.parametrize("prefix", ["", "unix:"])
def test_app_is_ready(serve, capsys, prefix):
    path, requests = serve(200, READY)
    assert check_health.main(["--socket", prefix + path, "--host", "tabbas.example.com"]) == 0
    assert "link model 3.1, link rules 1.1" in capsys.readouterr().out
    [(address, headers)] = requests
    assert address == "/api/v1/health"
    assert (headers["Host"], headers["X-Forwarded-Proto"]) == ("tabbas.example.com", "https")


@pytest.mark.parametrize("code, body", [
    (200, {**READY, "status": "degraded", "link_model_version": "2.1"}), (200, {**READY, "status": "degraded"}),
    (200, {**READY, "link_model_version": "2.1"}), (200, {**READY, "link_rules_version": None}),
    (200, {**READY, "link_rules_version": "1.1 (preview, not approved)"}), (503, READY), (302, READY),
    (200, []), (200, b"<html>"), (200, b"\xff"), (200, b"[" * 99_000), (200, b"")])
def test_app_is_not_ready(serve, capsys, code, body):
    assert check_health.main(["--socket", serve(code, body)[0]]) == 1
    printed = capsys.readouterr()
    assert printed.out == "" and printed.err


def test_a_slow_answer_has_one_deadline(tmp_path, monkeypatch, capsys):
    """Every byte comes in time, but the whole answer does not."""
    monkeypatch.setattr(check_health, "SECONDS", 0.4)
    folder = tempfile.mkdtemp(prefix="tabbas")
    try:
        for number, start in enumerate((b"HTTP/1.1 200 OK\r\n\r\n", b"HTTP/1.1 200 OK\r\nX-A: ")):
            server = socket.socket(socket.AF_UNIX)
            server.bind(f"{folder}/{number}")
            server.listen(1)

            def drip():
                connection, _ = server.accept()
                try:
                    connection.sendall(start)
                    for _ in range(40):
                        connection.sendall(b" ")
                        time.sleep(0.05)
                except OSError:
                    pass
                finally:
                    connection.close()

            thread = threading.Thread(target=drip)
            thread.start()
            began = time.monotonic()
            assert check_health.main(["--socket", f"{folder}/{number}"]) == 1
            assert time.monotonic() - began < 1
            assert "No usable answer" in capsys.readouterr().err
            thread.join()
            server.close()
    finally:
        shutil.rmtree(folder)


def test_no_app_at_all(tmp_path, capsys):
    assert check_health.main(["--socket", str(tmp_path / "none.sock")]) == 1
    assert "No usable answer" in capsys.readouterr().err


def test_what_the_app_says_after_a_fallback(app, client, serve, capsys):
    """Code 200 and version 2.1: links are checked, but this is not what was approved."""
    from tests.conftest import FakeUrlModel, attach_models

    attach_models(app, FakeUrlModel(0.1))
    app.config["LINK_MODEL_V3_FAILED"] = True
    answer = client.get("/api/v1/health")
    assert answer.status_code == 200
    assert check_health.main(["--socket", serve(200, answer.get_json())[0]]) == 1
    printed = capsys.readouterr().err
    assert "Not ready (code 200)" in printed and 'status is "degraded"' in printed


def test_health_script_needs_no_package(serve):
    answer = subprocess.run([sys.executable, "-S", "-B", "scripts/check_health.py", "--socket", serve(200, READY)[0]],
                            cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=20)
    assert (answer.returncode, answer.stderr) == (0, "")
