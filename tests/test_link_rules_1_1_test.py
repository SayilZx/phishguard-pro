"""
The script for the test of link rules 1.1: that it decides as the plan says, sees a
difference between two versions, and runs once and only after a committed lock.  All tricks
here are made up.
"""

import copy
import json
import os
import subprocess
import sys

import pandas as pd
import pytest

from scripts import evaluate_link_rules_1_1 as rules_test
from tests.conftest import PROJECT_ROOT

GOOD = {"tricks": {"tricks": 200, "reached": 200, "links": 150, "links with the same reason in the scan and the history": 150},
        "versions": {"groups": {"genuine, drawn": {"links": 20_000, "different": 0}, "genuine, made": {"links": 9, "different": 0},
                                "regression, a": {"links": 9, "different": 0}},
                     "made-up scores": {"judged": 10, "different": 0},
                     "scores changed by each old rule": {"model": {"short_link": 100}, "made up": dict.fromkeys(rules_test.RULES, 100)}}}


@pytest.mark.parametrize("place, value, failed", [
    (None, None, []),
    (("tricks", "reached"), 199, ["1"]),
    (("tricks", "tricks"), 199, ["1"]),
    (("tricks", "links with the same reason in the scan and the history"), 149, ["4"]),
    (("versions", "groups", "genuine, made", "different"), 1, ["2"]),
    (("versions", "groups", "genuine, drawn", "links"), 19_999, ["2"]),
    (("versions", "groups", "regression, a", "different"), 1, ["3"]),
    (("versions", "made-up scores", "different"), 1, ["3"]),
    (("versions", "scores changed by each old rule", "made up", "company_site"), 99, ["3"]),
])
def test_one_failure_is_enough(place, value, failed):
    found = copy.deepcopy(GOOD)
    if place:
        *way, last = place
        part = found
        for name in way:
            part = part[name]
        part[last] = value
    decision = rules_test.decide(found["tricks"], found["versions"])
    assert decision["failed"] == failed and decision["link_rules_1_1_may_go_live"] is (not failed)


def test_the_reading_of_the_script_agrees_with_the_plan():
    for link in ("https://a@b.example/", "a@b.example", "https://a:b@c.example?x"):
        assert rules_test.has_text_before_at(link)
    for link in ("https://@b.example/", "https://b.example/@a", "https://b.example?x=a@b.example", "https://b.example#a@b"):
        assert not rules_test.has_text_before_at(link)
    made = rules_test.made_links()
    assert len(made) == len(set(made)) == 1500 and made == rules_test.made_links()
    assert all(rules_test.has_at_behind_site(link) and not rules_test.has_text_before_at(link) for link in made)


@pytest.mark.parametrize("text", ["link,where,expected\nx,link,high\n", "link,where,expected,kind\nx,mail,high,a\n",
                                  "link,where,expected,kind\nx,link,low,a\n", "link,where,expected,kind\nx,link,high,\n",
                                  "link,where,expected,kind\nx,link,high,a\nx,link,high,b\n"])
def test_a_file_with_other_tricks_is_refused(tmp_path, text):
    path = tmp_path / "tricks.csv"
    path.write_text(text)
    with pytest.raises(SystemExit):
        rules_test.read_tricks(path)


def test_too_few_tricks_cannot_be_locked(tmp_path, monkeypatch):
    for name in ("LOCK", "TRICKS", "STARTED", "RESULTS", "MISTAKES"):
        monkeypatch.setattr(rules_test, name, tmp_path / name)
    path = tmp_path / "tricks.csv"
    pd.DataFrame([["https://a@b.example/", "link", "medium", "a"]], columns=rules_test.COLUMNS).to_csv(path, index=False)
    with pytest.raises(SystemExit, match="at least 200"):
        rules_test.lock(path)
    assert not rules_test.LOCK.exists() and not rules_test.TRICKS.exists()


def test_it_cannot_run_twice_or_without_a_lock(tmp_path, monkeypatch):
    for name in ("LOCK", "TRICKS", "STARTED", "RESULTS", "MISTAKES"):
        monkeypatch.setattr(rules_test, name, tmp_path / name)
    monkeypatch.setattr(rules_test.parts, "require_committed", lambda paths: (_ for _ in ()).throw(SystemExit("not committed")))
    with pytest.raises(SystemExit, match="not committed"):
        rules_test.test()
    assert not rules_test.STARTED.exists()
    (tmp_path / "STARTED").write_text("{}")
    with pytest.raises(SystemExit, match="already been used"):
        rules_test.test()


def test_version_1_0_is_really_the_old_one(tmp_path):
    """Asked about a trick, the two versions must differ, or the comparison would prove nothing."""
    old = tmp_path / "old"
    old.mkdir()
    rules_test.unpack_old_version(old)
    assert not (old / "backend/link_rules/before_at.py").exists() and not list(old.rglob(".env*"))
    links = ["https://paypal.com@evil.example/", "https://news.example/@name"]
    asked = {"details": "", "links": [], "made_up": [[links, [0.1, 0.1], [0.4, 0.7]]]}
    answers = {}
    for version, folder in (("1.0", old), ("1.1", PROJECT_ROOT)):
        questions = tmp_path / "questions.json"
        questions.write_text(json.dumps(asked))
        # The model itself is not needed for made-up scores
        run = subprocess.run(
            [sys.executable, "-c", "import runpy, sys\nsys.path.insert(0, sys.argv[1])\nimport backend.url_extractor.link_model as m\n"
             "m.load_link_model = lambda path: None\nsys.argv = sys.argv[2:]\nrunpy.run_path(sys.argv[0], run_name='__main__')",
             str(folder), str(PROJECT_ROOT / "scripts/link_rules_answers.py"), str(folder), str(questions), str(tmp_path / version)],
            cwd=folder, capture_output=True, text=True, env=dict(os.environ))
        assert run.returncode == 0, run.stderr
        answers[version] = json.loads((tmp_path / version).read_text())
        assert answers[version]["version"] == version
    [before], [after] = answers["1.0"]["made_up"], answers["1.1"]["made_up"]
    assert before[0][0] == 0.1 and after[0][0] == 0.85
    assert before[1] == after[1]
