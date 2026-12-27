"""
The approved link model 3.1: that it loads, that its figures in the texts are the
recorded ones, and the sentence on how to read a level.  The model files are not in
git, so the tests that need them are skipped where they are missing.
"""

import json
import os
import re
import subprocess
import sys

import pytest

from backend.url_extractor import approved_link_model as approved
from backend.url_extractor.link_notes import (
    IMITATION, LOW_LOOKALIKE, LOW_PLACE, NAME_BEFORE_AT, OWN_SITE, SHORT_ADVICE, WARNED, link_note,
)
from tests.conftest import PROJECT_ROOT, FakeUrlModel, attach_models, need_files

RECORD = json.loads(approved.APPROVAL_RECORD.read_text()) if approved.APPROVAL_RECORD.is_file() else {}
RESULT = json.loads((PROJECT_ROOT / "data/processed/url_evaluation_v3.json").read_text())
SHORT, HOSTED = "https://bit.ly/3example", "https://example-bakery.pages.dev/"
LOOKALIKE = "https://micros0ft.com/"

# --- The real model --------------------------------------------------------------

REAL = """
import json, sys, time
from pathlib import Path
from flask import Flask
from backend import app as app_module
from backend.api import routes
from backend.url_extractor import dns_checker, time_limit, whois_lookup

app_module.settings.XGBOOST_MODEL_PATH = Path("models/xgboost_url_classifier.json").resolve()
app_module.settings.LINK_MODEL = sys.argv[1]
app = Flask("test")
app.config.update(XGB_MODEL=None, URL_CUTOFFS=None, MODEL_VERSIONS={"url": None})
routes.ping_db = lambda: True
time_limit.LOOKUP_SECONDS = 0.5

def found_whois(host):
    return {**whois_lookup.no_whois("completed"), "domain_age_days": 9000}

def found_dns(host):
    return {**dns_checker.no_dns("completed"), "has_a_record": 1}

def fail(host):
    raise OSError("refused (test)")

def slow(host):
    time.sleep(1)

links = ["https://www.example.com/", "https://example-store.online/", "https://example-login.shop/verify"]
with app.test_request_context():
    app_module._load_xgboost(app)
    app_module._load_link_model_v3(app)
    scorers = routes._link_scorers()
    scores = {}
    for name, lookups in {"found": (found_whois, found_dns), "failed": (fail, fail), "slow": (slow, slow)}.items():
        whois_lookup.read_whois, dns_checker.read_dns = lookups
        checked = [routes._check_url(link, False, scorers)[0] for link in links]
        scores[name] = [entry["url_score"] for entry in checked]
        assert {entry["whois"]["status"] for entry in checked} == {"completed" if name == "found" else "failed"}
    answer = routes.health()[0].get_json()
print(json.dumps({"scores": scores, "health": answer, "versions": [scorer.version for scorer in scorers]}))
"""


def run_real(choice):
    names = [*RECORD.get("files_sha256", {"no record": 0}), "xgboost_url_classifier.json",
             "xgboost_url_classifier.details.json"]
    need_files(*(approved.MODEL_FOLDER / name for name in names))
    done = subprocess.run([sys.executable, "-c", REAL, choice], cwd=PROJECT_ROOT, env=dict(os.environ),
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.fixture(scope="module")
def real():
    return run_real("auto")


def test_the_approved_model_loads(real):
    assert RECORD["approved"] is True and RECORD["version"] == "3.1"
    assert real["versions"] == ["3.1", "2.1"]
    assert real["health"]["link_model_version"] == "3.1" and real["health"]["link_model_fallback"] is False


def test_a_failed_lookup_never_lowers_the_risk(real):
    scores = real["scores"]
    assert scores["failed"] == scores["slow"] == scores["found"]
    assert scores["found"][0] < 0.40 < scores["found"][2]


def test_version_2_1_can_be_chosen():
    answer = run_real("2.1")
    assert answer["versions"] == ["2.1"]
    assert answer["health"]["link_model_version"] == "2.1" and answer["health"]["link_model_fallback"] is False


def test_record_matches_the_tested_model():
    lock = json.loads((PROJECT_ROOT / "data/processed" / RESULT["lock"]["file"]).read_text())
    assert RESULT["decision"]["v3_replaces_v2.1"] is True
    for checksum in RECORD["files_sha256"].values():
        assert checksum in json.dumps(lock)
    assert RECORD["code_sha256"] == approved.code_checksums()


# --- Figures in the texts --------------------------------------------------------

def percent(found):
    """From the counts or the unrounded rate, so that nothing is rounded twice."""
    value = found["warned"] / found["links"] if "warned" in found else found["exact_rate"]
    return f"{100 * value:.1f}%"


def headline(kind, level, model):
    return RESULT["headline"][kind][level][model]


def apart(group, level, model):
    return RESULT["reported_separately"][group][level][model]


ENDINGS = "genuine from endings phishing prefers, false alarms"
KINDS = {"Short links": "short links, false alarms",
         "Customer sites on shared hosting": "shared hosting, homepages, false alarms",
         "Shared files": "shared files, false alarms"}


def numbers_in(text, start):
    """The percentages of the one table row that starts like this."""
    [row] = [line for line in text.splitlines() if line.strip().startswith(f"| {start}")]
    return re.findall(r"(\d+\.\d%)", re.sub(r"\([^)]*\)", "", row))


@pytest.fixture(scope="module")
def readme():
    text = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    return text[text.index("## Test results and what they mean"):]


@pytest.fixture(scope="module")
def summary():
    text = (PROJECT_ROOT / "docs/technical_summary.md").read_text(encoding="utf-8")
    return text[text.index("### Link model, version 3.1"):text.index("### Earlier: XGBoost")]


def test_headline_figures(readme, summary):
    for level, row in (("medium", "MEDIUM_RISK or higher"), ("high", "HIGH_RISK")):
        assert numbers_in(readme, row) == [percent(headline(kind, level, model))
                                           for kind in ("phishing caught", "false alarms") for model in ("v3", "v2.1")]
    for level, words in (("medium", "MEDIUM or HIGH"), ("high", "HIGH")):
        for kind in ("phishing caught", "false alarms"):
            assert numbers_in(summary, f"{words}: {kind}") == [
                percent(headline(kind, level, model)) for model in ("v3", "v2.1")]
    for part, row in (("homepages", "Homepages"), ("with_path", "With a path")):
        assert numbers_in(summary, row) == [
            percent(headline(kind, "medium", model)[part])
            for kind in ("phishing caught", "false alarms") for model in ("v3", "v2.1")]


@pytest.mark.parametrize("words, group", KINDS.items())
def test_figures_of_the_weak_kinds(readme, summary, words, group):
    expected = [percent(apart(group, level, model)) for level in ("medium", "high") for model in ("v3", "v2.1")]
    assert numbers_in(readme, words) == expected
    assert numbers_in(summary, words) == expected


def test_figures_of_the_endings(readme, summary):
    rates = {(level, model): RESULT["reported_separately"][ENDINGS][level][model]
             for level in ("medium", "high") for model in ("v3", "v2.1")}
    assert numbers_in(summary, "Sites on endings") == [percent(rate) for rate in rates.values()]
    assert numbers_in(summary, "Of these, homepages") == [percent(rate["homepages"]) for rate in rates.values()]
    for pair in ("medium", "high"):
        assert f"{percent(rates[pair, 'v3'])} against {percent(rates[pair, 'v2.1'])}" in readme


def test_the_missed_target_and_the_counts_are_stated(readme, summary):
    assert RESULT["decision"]["target_met"]["medium, caught"] is False
    assert "did not reach the target of 75% caught" in readme
    assert "The target for phishing caught was missed" in summary
    for text in (readme, summary):
        assert f"{RESULT['rows']['phishing']:,} phishing" in text
        assert f"{RESULT['rows']['genuine, random']:,} genuine" in text
    counts = RESULT["reported_separately"]["lookalikes and company names, caught (rough)"]["medium"]
    assert (f"caught {counts['v3']['warned']} of {counts['v3']['links']}, "
            f"version 2.1 caught {counts['v2.1']['warned']}") in summary


# --- How to read a level ---------------------------------------------------------

@pytest.mark.parametrize("url, verdict, note", [
    (SHORT, "HIGH_RISK", WARNED["short"]),
    (SHORT, "MEDIUM_RISK", WARNED["short"]),
    (SHORT, "LOW_RISK", SHORT_ADVICE),
    ("https://bit.ly/", "HIGH_RISK", None),                         # the service's own page
    (HOSTED, "HIGH_RISK", WARNED["hosting"]),
    ("https://my-example-shop.weebly.com", "MEDIUM_RISK", WARNED["hosting"]),
    ("https://example-bakery.pages.dev/menu", "HIGH_RISK", WARNED["place"]),   # not measured
    ("https://example-bakery.pages.dev/menu", "LOW_RISK", LOW_PLACE),
    ("https://www.microsoft.com/", "HIGH_RISK", OWN_SITE.format(company="Microsoft")),
    ("https://docs.google.com/document/d/example/edit", "HIGH_RISK", WARNED["file"]),
    ("https://www.example.com/menu", "HIGH_RISK", None),
    ("https://www.example.com/menu", "LOW_RISK", None),
    (LOOKALIKE, "LOW_RISK", LOW_LOOKALIKE),
    (LOOKALIKE, "HIGH_RISK", IMITATION.format(company="Microsoft")),
    ("https://paypal-login.weebly.com", "HIGH_RISK", IMITATION.format(company="PayPal")),
    ("https://paypal.com@example.weebly.com", "HIGH_RISK", NAME_BEFORE_AT.format(site="example.weebly.com")),
    ("https://paypal-login.page.link/x", "HIGH_RISK", IMITATION.format(company="PayPal") + " " + SHORT_ADVICE),
    ("https://www.microsoft.com/", "LOW_RISK", None),
])
def test_link_note(url, verdict, note):
    assert link_note(url, verdict) == note


def test_with_the_link_rules_the_test_of_the_model_alone_is_not_quoted():
    assert link_note(SHORT, "MEDIUM_RISK", has_rules=True) == SHORT_ADVICE
    assert link_note(HOSTED, "HIGH_RISK", has_rules=True) == WARNED["place"]


def test_notes_agree_with_the_test():
    """"Almost all", "most" and "many" must stay true of version 3.1 and of its fallback."""
    for model in ("v3", "v2.1"):
        assert apart(KINDS["Short links"], "medium", model)["share"] > 0.95
        assert apart(KINDS["Customer sites on shared hosting"], "medium", model)["share"] > 0.75
        assert apart(KINDS["Shared files"], "medium", model)["share"] > 0.33


def test_note_changes_no_score_and_is_in_the_history(app, user):
    attach_models(app, FakeUrlModel(0.9))
    body = user.scan(url=SHORT).get_json()
    assert (body["combined_score"], body["verdict"], body["link_note"]) == (0.9, "HIGH_RISK", WARNED["short"])
    assert user.scan(url="https://www.example.com/a").get_json()["link_note"] is None
    assert [row["link_note"] for row in user.history().get_json()["scans"]] == [None, WARNED["short"]]


def test_a_note_that_fails_does_not_stop_the_scan(app, user, monkeypatch):
    def fail(*args):
        raise RuntimeError("broken (test)")

    monkeypatch.setattr("backend.url_extractor.link_notes.link_note", fail)
    response = user.scan(url=SHORT)
    assert response.status_code == 200 and response.get_json()["link_note"] is None
