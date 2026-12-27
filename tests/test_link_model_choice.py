"""
Which link model the app uses: version 3 only with a matching approval record,
version 2.1 otherwise.  Model files are small, made in the test and temporary.
"""

import hashlib
import json
import subprocess
import sys
from types import SimpleNamespace

import numpy as np
import pytest

from backend.url_extractor import approved_link_model as approved
from backend.url_extractor import link_text_model as text_model
from backend.url_extractor.link_model import INPUT_NAMES
from tests.conftest import PROJECT_ROOT, FakeClassifier, FakeUrlModel, attach_models, run_sql

URL = "https://news.example/a"
DETAILS, TREES, TEXT = "url_model_v3.details.json", "url_model_v3_trees.json", "url_model_v3_text.safetensors"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Booster:
    """Stands in for xgboost: a "model" file holds the one margin it answers."""

    def load_model(self, data):
        self.margin = json.loads(bytes(data))["margin"]

    def predict(self, rows, output_margin=False):
        return np.full(len(rows), self.margin, dtype=np.float32)


class Files:
    """The three model files and the approval record in a temporary folder."""

    def __init__(self, folder):
        self.folder, self.record_path = folder, folder / "approval.json"
        (folder / TREES).write_text('{"margin": 0.0}')
        text_model.save_text_model(text_model.LetterGroups(np.zeros(2 ** 8), 0.0), folder / TEXT)
        self.write_details()
        self.approve()

    def write_details(self, **changes):
        (self.folder / DETAILS).write_text(json.dumps({
            "version": "3.0", "features": INPUT_NAMES, "mix": {"trees": 0.5, "text": 0.5, "bias": 0.0},
            "risk_cutoffs": {"medium": 0.6, "high": 0.8},
            "files": {"trees": {"name": TREES, "sha256": sha256(self.folder / TREES)},
                      "text": {"name": TEXT, "sha256": sha256(self.folder / TEXT)}}, **changes}))

    def approve(self, **changes):
        self.record_path.write_text(json.dumps({
            "approved": True, "version": "3.0", "details": DETAILS,
            "files_sha256": {name: sha256(self.folder / name) for name in (DETAILS, TREES, TEXT)},
            "code_sha256": approved.code_checksums(), "package_versions": approved.package_versions(),
            **changes}))


@pytest.fixture
def files(app, tmp_path, monkeypatch):
    import xgboost
    from config.settings import settings

    monkeypatch.setattr(xgboost, "Booster", Booster, raising=False)
    monkeypatch.setattr(settings, "LINK_MODEL", "auto")
    made = Files(tmp_path)
    monkeypatch.setattr(approved, "APPROVAL_RECORD", made.record_path)
    monkeypatch.setattr(approved, "MODEL_FOLDER", tmp_path)
    monkeypatch.setitem(app.config, "MODEL_VERSIONS", {"url": "2.1", "message": None, "attack_stories": None})
    attach_models(app, FakeUrlModel(0.1))
    return made


def load(app):
    from backend.app import _load_link_model_v3

    _load_link_model_v3(app)
    return app.config["LINK_MODEL_V3"]


def health(client):
    body = client.get("/api/v1/health").get_json()
    return body["xgboost_loaded"], body["link_model_version"], body["link_model_fallback"]


def scan_with(app, version, score):
    """A stand-in for a loaded version 3."""
    calls = []

    def scores(urls):
        calls.append(list(urls))
        return [score(url) if callable(score) else score for url in urls]

    app.config["LINK_MODEL_V3"] = SimpleNamespace(version=version, scores=scores)
    return calls


# --- Loading ---------------------------------------------------------------------

def test_approved_model_is_used(app, user, client, files):
    assert load(app).version == "3.0"
    assert health(client) == (True, "3.0", False)
    body = user.scan(url=URL).get_json()
    assert body["model_versions"]["url"] == "3.0"
    assert body["url_result"]["url_score"] == pytest.approx(0.5 / 0.6 * 0.4, abs=1e-4)
    assert app.config["XGB_MODEL"].calls == 0


@pytest.mark.parametrize("change", [
    lambda files: files.record_path.unlink(),
    lambda files: files.approve(approved=False),
    lambda files: files.approve(approved="true"),
    lambda files: files.approve(approved=1),
], ids=["no record", "false", "text", "number"])
def test_without_an_approval_version_2_1_is_used_as_before(app, user, client, files, logs, change):
    change(files)
    assert load(app) is None
    assert health(client) == (True, "2.1", False)
    body = user.scan(url=URL).get_json()
    assert (body["model_versions"]["url"], body["url_result"]["url_score"]) == ("2.1", 0.1)
    assert "[ERROR]" not in logs.text


def other_text_model(files):
    path = files.folder / TEXT
    path.unlink()
    text_model.save_text_model(text_model.LetterGroups(np.ones(2 ** 8), 1.0), path)


def torch_text_model(files):
    from safetensors.numpy import save

    (files.folder / TEXT).write_bytes(save({"x": np.zeros(1, np.float32)},
                                           {"kind": "letter_network", "settings": "{}"}))
    files.write_details()
    files.approve()


def useless_trees(files):
    (files.folder / TREES).write_text('{"margin": NaN}')
    files.write_details()
    files.approve()


DAMAGE = {
    "record is no JSON": lambda files: files.record_path.write_text("{"),
    "record is a list": lambda files: files.record_path.write_text("[]"),
    "record without files": lambda files: files.approve(files_sha256=None),
    "record without details": lambda files: files.approve(details=None),
    "record for another version": lambda files: files.approve(version="3.1"),
    "details missing": lambda files: (files.folder / DETAILS).unlink(),
    "details changed": lambda files: files.write_details(risk_cutoffs={"medium": 0.1, "high": 0.2}),
    "details damaged": lambda files: ((files.folder / DETAILS).write_text("{"), files.approve()),
    "trees missing": lambda files: (files.folder / TREES).unlink(),
    "trees changed": lambda files: (files.folder / TREES).write_text('{"margin": -9}'),
    # The details file fits the changed trees, but the committed record does not
    "trees and details changed": lambda files: ((files.folder / TREES).write_text('{"margin": -9}'),
                                                files.write_details()),
    "text missing": lambda files: (files.folder / TEXT).unlink(),
    "text cut off": lambda files: (files.folder / TEXT).write_bytes((files.folder / TEXT).read_bytes()[:-9]),
    "text changed": other_text_model,
    "text model needs torch": torch_text_model,
    "no usable score": useless_trees,
    "other features": lambda files: (files.write_details(features=INPUT_NAMES[::-1]), files.approve()),
    "name leaves the folder": lambda files: files.approve(files_sha256={"../" + TREES: "0"}),
    "no code list": lambda files: files.approve(code_sha256=None),
    "code list is empty": lambda files: files.approve(code_sha256={}),
    "code file missing in the record": lambda files: files.approve(
        code_sha256=dict(list(approved.code_checksums().items())[1:])),
    "code file too many in the record": lambda files: files.approve(
        code_sha256={**approved.code_checksums(), "backend/app.py": "0"}),
    "code changed": lambda files: files.approve(
        code_sha256={**approved.code_checksums(), "backend/message_checks/companies.json": "0"}),
    "file not in the details": lambda files: files.approve(
        files_sha256={name: sha256(files.folder / name) for name in (DETAILS, TREES)}),
}


@pytest.mark.parametrize("damage", DAMAGE)
def test_damaged_version_3_falls_back_and_says_so(app, user, client, files, logs, damage):
    DAMAGE[damage](files)
    assert load(app) is None
    assert "Falling back to version 2.1" in logs.text and "[ERROR]" in logs.text
    assert health(client) == (True, "2.1", True)
    body = user.scan(url=URL).get_json()
    assert (body["model_versions"]["url"], body["url_result"]["url_score"]) == ("2.1", 0.1)


def test_the_checked_bytes_are_the_ones_used(files, monkeypatch):
    """The files are swapped right after they were read."""
    read = approved._read_files

    def swap(folder, checksums):
        contents = read(folder, checksums)
        (folder / TREES).write_text('{"margin": 99}')
        files.write_details(risk_cutoffs={"medium": 0.1, "high": 0.2})
        return contents

    monkeypatch.setattr(approved, "_read_files", swap)
    model = approved.load_approved_link_model(files.record_path, files.folder)
    assert model.trees.margin == 0.0 and model.cutoffs == (0.6, 0.8)


def test_owner_can_force_version_2_1(app, client, files, monkeypatch, logs):
    from config.settings import settings

    monkeypatch.setattr(settings, "LINK_MODEL", "2.1")
    monkeypatch.setattr(approved, "load_approved_link_model", lambda *_: pytest.fail("It was opened."))
    assert load(app) is None
    assert health(client) == (True, "2.1", False)
    assert "LINK_MODEL is set to 2.1" in logs.text


@pytest.mark.parametrize("typed, used", [("", "auto"), (" AUTO ", "auto"), ("2.1", "2.1"), ("v2.1", "2.1")])
def test_link_model_setting(monkeypatch, typed, used):
    from config.settings import Settings

    monkeypatch.setenv("LINK_MODEL", typed)
    assert Settings().LINK_MODEL == used
    Settings().validate()


def test_unknown_link_model_setting_stops_the_start(monkeypatch):
    from config.settings import ConfigurationError, Settings

    monkeypatch.setenv("LINK_MODEL", "3")
    with pytest.raises(ConfigurationError, match="LINK_MODEL"):
        Settings().validate()


def test_version_3_works_without_version_2_1(app, user, client, files):
    attach_models(app)
    load(app)
    assert health(client) == (True, "3.0", False)
    assert user.scan(url=URL).status_code == 200


def test_without_any_model_nothing_is_answered_or_saved(app, user, client, files):
    attach_models(app)
    (files.folder / TREES).unlink()
    load(app)
    assert health(client) == (False, None, True)
    assert user.scan(url=URL).status_code == 503
    assert run_sql("SELECT id FROM scan_records") == []


def test_this_repository_never_approves_a_file_it_cannot_name():
    """If there is a record, it must be complete."""
    if approved.APPROVAL_RECORD.exists():
        record = json.loads(approved.APPROVAL_RECORD.read_text(encoding="utf-8"))
        assert type(record["approved"]) is bool
        if record["approved"]:
            assert len(record["files_sha256"]) == 3 and record["details"] in record["files_sha256"]


# --- Code, lists and versions ----------------------------------------------------

@pytest.fixture
def code_copy(tmp_path, monkeypatch):
    """The code files in another folder, where a test may change them."""
    root = tmp_path / "code"
    for name in approved.CODE_FILES:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes((PROJECT_ROOT / name).read_bytes())
    checksums = approved.code_checksums
    monkeypatch.setattr(approved, "code_checksums", lambda: checksums(root))
    return root


@pytest.mark.parametrize("name", approved.CODE_FILES)
def test_an_edit_after_the_approval_falls_back(app, client, files, code_copy, logs, name):
    files.approve()
    assert load(app) is not None
    (code_copy / name).write_bytes((code_copy / name).read_bytes() + b"\n")
    assert load(app) is None
    assert health(client) == (True, "2.1", True)
    assert f"Changed since the approval: {name}" in logs.text and "Falling back to version 2.1" in logs.text


def test_line_endings_do_not_count(app, files, code_copy):
    files.approve()
    for name in approved.CODE_FILES:
        data = (code_copy / name).read_bytes().replace(b"\r\n", b"\n")
        (code_copy / name).write_bytes(data.replace(b"\n", b"\r\n"))
    assert load(app) is not None


def test_every_imported_file_is_on_the_list():
    code = ("import sys, backend.url_extractor.link_model; from pathlib import Path\n"
            "for m in list(sys.modules.values()):\n    print(getattr(m, '__file__', None) or '')")
    done = subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    ours = {path.removeprefix(f"{PROJECT_ROOT}/") for path in done.stdout.splitlines()
            if path.startswith((f"{PROJECT_ROOT}/backend/", f"{PROJECT_ROOT}/config/"))}
    # These have no part in a score
    ours -= {name for name in ours if name.endswith("__init__.py")}
    ours -= {"backend/utils/logger.py", "config/settings.py"}
    assert ours == {name for name in approved.CODE_FILES if name.endswith(".py")}


@pytest.mark.parametrize("versions, expected", [
    ({"xgboost": "0.1"}, "approved with 0.1"), (None, "approved with an unknown version")])
def test_other_package_versions_only_warn(app, client, files, logs, versions, expected):
    files.approve(package_versions=versions and {**approved.package_versions(), **versions})
    assert load(app).version == "3.0"
    assert health(client) == (True, "3.0", False)
    assert "[WARNING]" in logs.text and expected in logs.text


def test_same_versions_do_not_warn(app, files, logs):
    load(app)
    assert "[WARNING]" not in logs.text


# --- Writing the record ----------------------------------------------------------

@pytest.fixture
def approve_script(files):
    from scripts import approve_link_model

    files.record_path.unlink()
    return lambda *options: approve_link_model.main(
        ["--folder", str(files.folder), "--record", str(files.record_path), "--details", DETAILS, *options])


def test_written_record_approves_only_when_told_to(app, files, approve_script):
    approve_script()
    assert json.loads(files.record_path.read_text())["approved"] is False
    assert load(app) is None
    before = files.record_path.read_bytes()
    with pytest.raises(SystemExit, match="--replace"):
        approve_script("--approve")
    assert files.record_path.read_bytes() == before
    approve_script("--approve", "--replace")
    assert load(app).version == "3.0"


@pytest.mark.parametrize("options", [(), ("--approve",)])
def test_no_record_for_files_that_cannot_be_used(files, approve_script, options):
    (files.folder / TREES).write_text('{"margin": 5}')
    with pytest.raises(SystemExit, match="Nothing was written"):
        approve_script(*options)
    assert not files.record_path.exists()


# --- One scan, one model ---------------------------------------------------------

def fail(url):
    raise RuntimeError(f"cannot read {url}")


@pytest.mark.parametrize("answer", [fail, float("nan"), 1.5, -0.2])
def test_if_version_3_fails_for_the_link_version_2_1_scores_the_whole_scan(app, user, logs, answer):
    attach_models(app, FakeUrlModel(0.2), FakeClassifier(0.1))
    app.config["MODEL_VERSIONS"] = {"url": "2.1", "message": None, "attack_stories": None}
    calls = scan_with(app, "3.0", answer)
    body = user.scan(url=URL, message="See https://other.example/x").get_json()
    assert body["model_versions"]["url"] == "2.1"
    assert body["url_result"]["url_score"] == 0.2
    assert [link["score"] for link in body["message_links"]["links"]] == [0.2]
    assert calls == [[URL]]                      # version 3 was not asked about the message
    assert any("older one" in notice for notice in body["notices"])
    assert "news.example/a" not in logs.text


def test_message_links_use_the_same_model_as_the_link(app, user, lookups):
    attach_models(app, FakeUrlModel(0.2), FakeClassifier(0.1))
    scan_with(app, "3.0", 0.3)
    body = user.scan(url=URL, message="See https://other.example/x").get_json()
    assert body["url_result"]["url_score"] == body["message_links"]["links"][0]["score"] == 0.3
    assert body["model_versions"]["url"] == "3.0"
    assert app.config["XGB_MODEL"].calls == 0
    assert not any("other.example" in host for host in lookups.whois_hosts + lookups.dns_hosts)


def test_message_link_that_version_3_cannot_score_is_not_checked(app, user):
    """Version 2.1 does not step in: its scores are not mixed into this scan."""
    attach_models(app, FakeUrlModel(0.2), FakeClassifier(0.1))
    scan_with(app, "3.0", lambda url: fail(url) if "broken" in url else 0.3)
    body = user.scan(url=URL, message="https://broken.example/x https://fine.example/y").get_json()
    scores = {link["site"]: link["score"] for link in body["message_links"]["links"]}
    assert scores == {"broken.example": None, "fine.example": 0.3}
    assert body["partial"] is True and body["verdict"] == "MEDIUM_RISK"
    assert app.config["XGB_MODEL"].calls == 0


def test_if_both_models_fail_nothing_is_answered(app, user):
    attach_models(app, FakeUrlModel(RuntimeError("broken")))
    scan_with(app, "3.0", fail)
    assert user.scan(url=URL).status_code == 503
    assert run_sql("SELECT id FROM scan_records") == []


# --- Signs in the address --------------------------------------------------------

def test_signs_are_facts_and_not_the_reasons(app, user):
    attach_models(app, FakeUrlModel(0.9))
    body = user.scan(url="https://paypa1.example@micros0ft-login.example:8443/x").get_json()
    assert body["link_signs"][0].startswith("The site name looks like Microsoft")
    # The check says only what the model said.  The facts follow it in the list for people
    assert body["checks"]["url"]["reasons"] == body["reasons"][:1] == [
        "The link model found strong warning signs in the address."]
    assert body["reasons"][1:1 + len(body["link_signs"])] == body["link_signs"]


def test_signs_do_not_change_the_score(app, user):
    attach_models(app, FakeUrlModel(0.1))
    body = user.scan(url="https://micros0ft-login.example/").get_json()
    assert body["link_signs"] and body["combined_score"] == 0.1 and body["verdict"] == "LOW_RISK"
    assert "Low risk does not prove that something is safe." in body["notices"]


@pytest.mark.parametrize("url, signs", [
    (URL, []),
    ("https://m\u00fcnchen.example/", ["The site name has letters from outside the basic alphabet. "
                                       "Some look like ordinary letters."]),
])
def test_quiet_and_foreign_links(user, url, signs):
    assert user.scan(url=url).get_json()["link_signs"] == signs


HOSTILE = [
    "https://evil.example/<script>window.hacked=1</script>",
    "https://<script>window.hacked=1@evil.example/",
    "https://evil.example/?q=\"><img src=x onerror=window.hacked=1>",
    "https://evil.example/" + "a%25" * 500,
    "https://" + "a-" * 30 + "b.example/" + "@" * 1500,
    "https://\u0440\u0430\u0443\u0440\u0430l.com/\u202egnp.exe",
    "https://xn--.example/", "https://evil.example/\\..\\%00%zz",
]


@pytest.mark.parametrize("url", HOSTILE, ids=ascii)
def test_hostile_links_get_an_answer_without_their_text_in_the_signs(user, logs, url):
    response = user.scan(url=url)
    assert response.status_code == 200
    signs = response.get_json()["link_signs"]
    assert isinstance(signs, list)
    assert not any("<" in text or "\u202e" in text or len(text) > 250 for text in signs)
    assert "window.hacked" not in logs.text


def test_signs_that_cannot_be_listed_do_not_stop_the_scan(user, monkeypatch):
    monkeypatch.setattr("backend.url_extractor.link_signals.reasons", fail)
    response = user.scan(url=URL)
    assert response.status_code == 200 and response.get_json()["link_signs"] is None


# --- With the real packages ------------------------------------------------------

RUN = """
import hashlib, json, sys
from pathlib import Path
import numpy as np, xgboost as xgb
from flask import Flask
from backend import app as app_module
from backend.api import routes
from backend.url_extractor import approved_link_model as approved
from backend.url_extractor.feature_extractor import FEATURE_NAMES, extract_model_features
from backend.url_extractor.link_model import INPUT_NAMES, input_table
from backend.url_extractor.link_text_model import LetterGroups, save_text_model

folder = Path(sys.argv[1])
links = [f"https://{'login-' * (n % 2)}site{n}.example/a" for n in range(60)]
labels = [n % 2 for n in range(60)]
sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
params = {"objective": "binary:logistic", "max_depth": 2, "nthread": 2}

old = folder / "old.json"
rows = np.array([[extract_model_features(link)[name] for name in FEATURE_NAMES] for link in links])
xgb.train(params, xgb.DMatrix(rows, labels, feature_names=FEATURE_NAMES), 5).save_model(old)
(folder / "old.details.json").write_text(json.dumps({"version": "2.1", "model_sha256": sha(old),
    "features": FEATURE_NAMES, "risk_cutoffs": {"medium": 0.5, "high": 0.6}}))

trees = xgb.train(params, xgb.DMatrix(input_table(links), labels, feature_names=INPUT_NAMES), 5)
(folder / "trees.json").write_bytes(trees.save_raw("json"))
save_text_model(LetterGroups(np.linspace(-1, 1, 2 ** 12), 0.0), folder / "text.safetensors")
(folder / "new.details.json").write_text(json.dumps({"version": "3.0", "features": INPUT_NAMES,
    "mix": {"trees": 0.5, "text": 0.5, "bias": 0.0}, "risk_cutoffs": {"medium": 0.5, "high": 0.6},
    "files": {part: {"name": name, "sha256": sha(folder / name)}
              for part, name in (("trees", "trees.json"), ("text", "text.safetensors"))}}))
names = ["new.details.json", "trees.json", "text.safetensors"]
(folder / "approval.json").write_text(json.dumps({"approved": True, "version": "3.0", "details": names[0],
    "files_sha256": {name: sha(folder / name) for name in names},
    "code_sha256": approved.code_checksums(), "package_versions": approved.package_versions()}))

app_module.settings.XGBOOST_MODEL_PATH, app_module.settings.LINK_MODEL = old, "auto"
approved.APPROVAL_RECORD, approved.MODEL_FOLDER = folder / "approval.json", folder
app = Flask("test")
app.config.update(XGB_MODEL=None, URL_CUTOFFS=None, MODEL_VERSIONS={"url": None})
with app.app_context():
    app_module._load_xgboost(app)
    app_module._load_link_model_v3(app)
    new, before = routes._link_scorers()
    print(json.dumps({"versions": [new.version, before.version], "torch": "torch" in sys.modules,
                      "new": routes._score_message_links(links[:2], new),
                      "old": routes._score_message_links(links[:2], before)}))
"""


def test_both_models_run_in_one_program_without_torch(tmp_path):
    """The real xgboost and scikit-learn, in a program of their own."""
    done = subprocess.run([sys.executable, "-c", RUN, str(tmp_path)], cwd=PROJECT_ROOT,
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    result = json.loads(done.stdout.strip().splitlines()[-1])
    assert result["versions"] == ["3.0", "2.1"] and result["torch"] is False
    for scores in (result["new"], result["old"]):
        assert len(scores) == 2 and all(0 <= score <= 1 for score in scores)
    assert result["old"][0] < result["old"][1] and result["new"][0] < result["new"][1]
