"""
How the checks are combined into one result, what /scan answers, and what is
saved and shared.  All messages are invented.
"""

import itertools

import numpy as np
import pytest

from backend.api.combine import FLOORS, combine_scores
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM, verdict_of
from tests.conftest import (
    LOGS, FakeClassifier, FakeEncoder, FakeUrlModel, attach_models, count_rows, run_sql,
)
from tests.test_api import store_known_threat

URL = "https://news.example/today"
STORED_URL = "news.example/today"
TEXT = "Please read this notice about your parcel."
EVIL_LINK = "https://evil.example/pay"
EVIL_TEXT = f"Please pay here: {EVIL_LINK}"


class ModelByLength:
    """Scores addresses that hold a word.  The model sees only features, so lengths tell them apart."""

    def __init__(self, scores, other=0.05):
        from backend.url_extractor.feature_extractor import extract_model_features

        self.scores = {extract_model_features(url)["url_length"]: score for url, score in scores.items()}
        self.other, self.calls = other, 0

    def predict(self, rows):
        self.calls += 1
        return [self.scores.get(int(length), self.other) for length in rows["url_length"]]


def only_evil(score=0.95):
    return ModelByLength({EVIL_LINK: score})


# --- Combining -------------------------------------------------------------------

def test_a_dangerous_result_is_not_averaged_away():
    assert combine_scores([0.90, 0.10]) == combine_scores([0.10, 0.90]) == 0.90


@pytest.mark.parametrize("scores, raised_by, expected", [
    ([0.0], [], 0.0), ([1.0, 1.0], [], 1.0), ([None, 0.3], [], 0.3),
    ([0.3999, 0.1], [], 0.3999), ([0.4, 0.1], [], 0.4), ([0.7, 0.7], [], 0.7), ([0.7001, 0.0], [], 0.7001),
    ([0.1], ["run_request"], 0.4), ([0.55], ["run_request"], 0.55), ([0.9], ["link_text"], 0.9),
    ([0.0], list(FLOORS), 0.4),
])
def test_combined_score(scores, raised_by, expected):
    assert combine_scores(scores, raised_by) == expected


def test_order_does_not_matter_and_nothing_lowers_the_score():
    steps = [None, 0.0, 0.2, 0.39, 0.4, 0.55, 0.7, 0.71, 1.0]
    for scores in itertools.product(steps, repeat=3):
        if scores[0] is None:
            continue
        result = combine_scores(scores)
        assert result == max(score for score in scores if score is not None)
        assert all(combine_scores(order) == result for order in itertools.permutations(scores))
        for name in FLOORS:
            assert combine_scores(scores, [name]) >= result
        assert combine_scores([*scores, 0.0]) == result


def test_rules_alone_are_no_analysis_and_never_high():
    with pytest.raises(ValueError):
        combine_scores([None, None], ["run_request"])
    assert all(MEDIUM_FROM <= floor <= HIGH_ABOVE for floor in FLOORS.values())


# --- Answers ---------------------------------------------------------------------

NOTICED = "The message rushes you: “urgent”."        # what FakeClassifier finds in every message


@pytest.mark.parametrize("link, message", [(0.90, 0.10), (0.10, 0.90)])
def test_one_dangerous_check_decides(app, user, link, message):
    attach_models(app, FakeUrlModel(link), FakeClassifier(message))
    body = user.scan(url=URL, message=TEXT).get_json()
    assert body["combined_score"] == 0.90 and body["verdict"] == "HIGH_RISK"
    [verdict, noticed] = body["reasons"]
    assert "found strong warning signs" in verdict and noticed == NOTICED


def test_dangerous_link_inside_a_message(app, user, lookups):
    attach_models(app, only_evil(), FakeClassifier(0.1))
    body = user.scan(message=EVIL_TEXT).get_json()
    assert body["combined_score"] == 0.95 and body["verdict"] == "HIGH_RISK"
    assert body["nlp_result"]["nlp_score"] == 0.1
    assert body["url_result"] is None
    assert body["checks_requested"] == body["checks_completed"] == ["message"]
    assert body["checks"]["message"]["verdict"] == "LOW_RISK"
    assert body["checks"]["message_links"]["verdict"] == "HIGH_RISK"
    assert "url" not in body["checks"]
    [link] = body["message_links"]["links"]
    assert (link["url"], link["site"], link["score"]) == (EVIL_LINK, "evil.example", 0.95)
    assert body["reasons"] == ["A link in the message to evil.example is high risk.", NOTICED]
    # Nothing was asked about it outside this machine
    assert lookups.whois_hosts == lookups.dns_hosts == []


@pytest.mark.parametrize("text, name, code", [
    ("Coding test: git clone the repo and run it", "run_request", "RUN_REQUEST"),
    ("PayPal: your account is limited, see https://a.example/x", "claimed_company", "COMPANY_MISMATCH"),
    ('<a href="https://a.example/x">www.paypal.com</a>', "link_text", "LINK_TEXT_MISMATCH"),
])
def test_warnings_lift_the_result_to_medium(app, user, text, name, code):
    attach_models(app, FakeUrlModel(0.05), FakeClassifier(0.05))
    body = user.scan(message=text).get_json()
    assert (body["combined_score"], body["verdict"]) == (MEDIUM_FROM, "MEDIUM_RISK")
    assert body["checks"][name] == {"status": "completed", "score": None, "verdict": "MEDIUM_RISK",
                                    "reasons": [body["warnings"][0]["text"]]}
    assert [warning["code"] for warning in body["warnings"]] == [code]
    assert body["warnings"][0]["text"] in body["reasons"]
    attach_models(app, FakeUrlModel(0.05), FakeClassifier(0.8))
    assert user.scan(message=text).get_json()["combined_score"] == 0.8


def test_known_report_lifts_to_medium_only(app, user):
    store_known_threat(user)
    attach_models(app, message=FakeClassifier(0.1), encoder=FakeEncoder(0.99))
    body = user.scan(message=TEXT).get_json()
    assert body["combined_score"] == MEDIUM_FROM
    assert body["checks"]["community_reports"]["verdict"] == "MEDIUM_RISK"
    attach_models(app, message=FakeClassifier(0.1), encoder=FakeEncoder(0.7))
    body = user.scan(message=TEXT).get_json()
    assert body["combined_score"] == 0.1
    assert body["similarity_result"]["similarity_score"] == 0.7
    assert body["checks"]["community_reports"]["verdict"] is None


@pytest.mark.parametrize("answer, status, score", [
    ("match", "completed", 0.4), ("no match", "completed", 0.1), (None, "failed", 0.1),
    (RuntimeError(TEXT), "failed", 0.1),
])
def test_attack_stories_can_only_raise(app, user, logs, answer, status, score):
    from backend.nlp_engine.attack_stories import StoryMatch

    class Stories:
        def compare(self, message):
            if isinstance(answer, Exception):
                raise answer
            return answer and StoryMatch(answer == "match", "invoice", 0.9)

    attach_models(app, message=FakeClassifier(0.1))
    app.config["ATTACK_STORIES"] = Stories()
    body = user.scan(message=TEXT).get_json()
    assert body["combined_score"] == score
    assert body["checks"]["attack_stories"]["status"] == status
    if answer == "match":
        assert body["reasons"] == ["The message reads like a fake invoice.", NOTICED]
    assert TEXT not in logs.text


# --- Parts that were not checked -----------------------------------------------------

def test_message_checks_that_run_while_the_message_model_is_off(app, user):
    attach_models(app, only_evil(), None)
    body = user.scan(url=URL, message=EVIL_TEXT).get_json()
    assert body["partial"] is True and body["checks_failed"] == ["message"]
    assert body["combined_score"] == 0.95
    assert body["url_result"]["url_score"] == 0.05
    assert body["nlp_result"] is None
    assert body["checks"]["message"] == {
        "status": "not_run", "score": None, "verdict": None,
        "reasons": ["The message model is not turned on, so the wording of the message was not checked."]}
    assert body["checks"]["community_reports"]["status"] == "not_run"
    assert any("wording of the message was not checked" in notice for notice in body["notices"])


def test_message_model_that_fails_is_called_failed(app, user):
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(RuntimeError("boom")))
    assert user.scan(url=URL, message=TEXT).get_json()["checks"]["message"]["status"] == "failed"


def test_message_alone_still_needs_the_message_model(app, user):
    attach_models(app, only_evil(), None)
    response = user.scan(message=EVIL_TEXT + " Coding test: git clone it")
    assert response.status_code == 503
    assert response.get_json()["details"] == {
        "checks_requested": ["message"], "checks_failed": ["message"]}
    assert count_rows("scan_records") == 0


def test_model_without_cutoffs_is_off(app, user, client):
    app.config["MESSAGE_CUTOFFS"] = None
    assert user.scan(message=TEXT).status_code == 503


def test_links_are_not_called_checked_without_the_link_model(app, user):
    attach_models(app, None, FakeClassifier(0.1))
    body = user.scan(message=EVIL_TEXT).get_json()
    assert body["message_links"]["checked"] == 0 and body["message_links"]["not_checked"] == 1
    assert body["checks"]["message_links"]["status"] == "not_run"
    assert "The link in the message was not checked." in body["notices"]


def test_every_part_without_a_result_says_why(app, user):
    attach_models(app, FakeUrlModel(0.1), None)
    body = user.scan(url=URL, message="Hello").get_json()
    assert set(body["checks"]) == {
        "url", "message", "message_links", "link_text", "claimed_company", "run_request",
        "community_reports", "attack_stories"}
    for name, check in body["checks"].items():
        assert check["reasons"], name
        if check["status"] != "completed":
            assert check["verdict"] is None and check["score"] is None, name


def test_low_risk_always_carries_a_caution(app, user):
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(0.1))
    for request, noticed in (({"url": URL}, []), ({"message": TEXT}, [NOTICED])):
        body = user.scan(**request).get_json()
        assert body["reasons"] == noticed
        assert "Low risk does not prove that something is safe." in body["notices"]


def test_long_message_says_that_its_end_was_not_read(app, user):
    class Shortening(FakeClassifier):
        def predict_with_cues(self, text):
            return {**super().predict_with_cues(text), "shortened": True}

    attach_models(app, message=Shortening(0.1))
    assert any("only the first part" in notice for notice in user.scan(message=TEXT).get_json()["notices"])


@pytest.mark.parametrize("harmless", [20, 299])
def test_a_dangerous_link_after_many_harmless_ones_counts(app, user, harmless):
    text = " ".join(f"https://a{n}.example/" for n in range(harmless)) + f" {EVIL_LINK}"
    model = only_evil(0.99)
    attach_models(app, model, FakeClassifier(0.1))
    body = user.scan(message=text).get_json()
    assert (body["verdict"], body["combined_score"], body["partial"]) == ("HIGH_RISK", 0.99, False)
    assert model.calls == 1


def test_links_above_the_limit_are_never_low_risk(app, user):
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(0.1))
    body = user.scan(message=" ".join(f"https://a{n}.example/" for n in range(301))).get_json()
    assert (body["verdict"], body["combined_score"], body["partial"]) == ("MEDIUM_RISK", 0.4, True)
    assert body["checks_failed"] == [] and body["message_links"]["not_checked"] == 1
    assert body["reasons"] == ["Not every link in the message was checked, so we do not call it low risk.",
                               NOTICED]


@pytest.mark.parametrize("model", [FakeUrlModel(RuntimeError("broken")), FakeUrlModel(7), None])
def test_links_that_could_not_be_scored_are_never_low_risk(app, user, model):
    attach_models(app, model, FakeClassifier(0.1))
    body = user.scan(message=EVIL_TEXT).get_json()
    assert (body["verdict"], body["partial"]) == ("MEDIUM_RISK", True)
    assert body["message_links"]["checked"] == 0


@pytest.mark.parametrize("text, code", [
    ("PayPal: your account is limited. Verify https://evil.example/login or see https://www.paypal.com/help",
     "COMPANY_MISMATCH"),
    ("Google: verify your account at https://sites.google.com/view/x", "COMPANY_MISMATCH"),
    ("Your invoice: https://paypal.com@evil.example/login", "LINK_TEXT_MISMATCH"),
    ("Interview: press Windows + R, paste the line and press Enter.", "RUN_REQUEST"),
])
def test_faults_that_came_back_as_low_risk(app, user, text, code):
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(0.1))
    body = user.scan(message=text).get_json()
    assert body["verdict"] == "MEDIUM_RISK"
    assert code in [warning["code"] for warning in body["warnings"]]
    assert "The links fit" not in str(body)


# --- Older clients ---------------------------------------------------------------------

OLD_FIELDS = {
    "scan_id": int, "verdict": str, "combined_score": float, "url_result": dict, "nlp_result": dict,
    "similarity_result": dict, "cues_detected": list, "scan_type": str, "timestamp": str,
    "checks_requested": list, "checks_completed": list, "checks_failed": list, "partial": bool,
}
OLD_PARTS = {
    "url_result": {"url_score": float, "features": dict, "whois": dict, "dns": dict},
    "nlp_result": {"nlp_score": float, "nlp_label": str, "mode": str, "cues": dict,
                   "cue_keywords_found": dict, "embedded_urls": list},
    "similarity_result": {"similarity_score": float, "is_known_threat": bool, "best_match_text": type(None)},
}
NEW_FIELDS = {"checks", "reasons", "warnings", "message_links", "notices", "model_versions", "link_signs",
              "link_note", "destination_hidden", "link_service", "link_company", "link_site_of", "link_model_score", "link_rules",
              "own_verdict", "correction", "shares", "guidance"}


def test_older_clients_find_every_field_they_know(app, user):
    store_known_threat(user)
    attach_models(app, FakeUrlModel(0.61), FakeClassifier(0.62), FakeEncoder(0.95))
    body = user.scan(url=URL, message=EVIL_TEXT, include_features=True).get_json()
    assert set(body) == set(OLD_FIELDS) | NEW_FIELDS
    for name, kind in OLD_FIELDS.items():
        assert type(body[name]) is kind, name
    for part, fields in OLD_PARTS.items():
        assert set(body[part]) == set(fields)
        for name, kind in fields.items():
            assert type(body[part][name]) is kind, f"{part}.{name}"
    assert body["nlp_result"]["embedded_urls"] == [EVIL_LINK]


def test_history_keeps_its_fields(app, user):
    attach_models(app, only_evil(), FakeClassifier(0.1))
    user.scan(url=URL, message=EVIL_TEXT)
    [row] = user.history().get_json()["scans"]
    assert set(row) == {
        "id", "url_scanned", "message_scanned", "url_score", "nlp_score", "similarity_score",
        "combined_score", "verdict", "cues_detected", "scan_type", "scanned_at", "checks_failed", "partial",
        "link_note", "reasons", "destination_hidden", "link_service", "link_company", "link_site_of",
        "shares", "feedback", "may_improve", "correction", "risk_level", "guidance"}
    # The danger was in the message, so it is not written down for the submitted link
    assert (row["url_score"], row["nlp_score"], row["combined_score"]) == (0.05, 0.1, 0.95)
    assert row["verdict"] == "phishing" and row["risk_level"] == "HIGH_RISK"


def test_model_versions(app, user):
    app.config["MODEL_VERSIONS"] = {"url": "2.1", "message": None, "attack_stories": None}
    assert user.scan(url=URL).get_json()["model_versions"] == {
        "url": "2.1", "message": None, "attack_stories": None, "link_rules": None}


def test_no_record_means_that_the_message_models_are_off(make_app, monkeypatch, client):
    """The app as it starts from this repository, without the fake models."""
    from backend import app as app_module
    from backend.app import create_app
    from backend.nlp_engine.distilbert_classifier import DistilBertClassifier

    application = make_app()
    app_module._load_distilbert(application)
    app_module._load_sentence_encoder(application)
    application.config["ATTACK_STORIES"] = None
    app_module._load_attack_stories(application)
    assert not application.config["NLP_CLASSIFIER"].is_loaded
    assert application.config["MESSAGE_CUTOFFS"] is None
    assert not application.config["SENTENCE_ENCODER"].is_loaded
    assert application.config["ATTACK_STORIES"] is None


# --- Reports ---------------------------------------------------------------------------

def report_of(user, body):
    assert user.report(body["scan_id"]).status_code == 201
    [row] = run_sql("SELECT url, url_score, nlp_score, combined_score, confidence FROM phishing_reports")
    return row


def assert_nothing_is_added(user, body):
    answer = user.report(body["scan_id"])
    assert answer.status_code == 200
    told = answer.get_json()
    assert told["success"] is True and told["report_id"] is None
    assert "Nothing was added to the community list" in told["message"]
    assert run_sql("SELECT count(*) AS n FROM phishing_reports")[0]["n"] == 0
    assert user.stats().get_json()["total_confirmed_threats"] == 0
    assert run_sql("SELECT reported_at FROM scan_records")[0]["reported_at"] is not None
    assert user.report(body["scan_id"]).status_code == 409      # the answer still counts once


def test_harmless_link_is_not_shared_for_a_dangerous_message(app, user):
    attach_models(app, only_evil(), FakeClassifier(0.9))
    assert_nothing_is_added(user, user.scan(url=URL, message=EVIL_TEXT).get_json())


def test_unchecked_link_is_not_shared(app, user):
    attach_models(app, None, FakeClassifier(0.9))
    assert_nothing_is_added(user, user.scan(url=URL, message=TEXT).get_json())


def test_message_without_anything_to_share_adds_no_empty_report(app, user):
    attach_models(app, None, FakeClassifier(0.9))
    assert_nothing_is_added(user, user.scan(message=TEXT).get_json())


def test_no_fingerprint_of_a_message_is_shared(app, user):
    attach_models(app, only_evil(), FakeClassifier(0.9), FakeEncoder())
    assert_nothing_is_added(user, user.scan(url=URL, message=EVIL_TEXT).get_json())


def test_risky_link_is_shared_with_its_own_score(app, user):
    attach_models(app, FakeUrlModel(0.5), FakeClassifier(0.95))
    row = report_of(user, user.scan(url=URL, message=TEXT).get_json())
    assert (row["url"], row["url_score"], row["confidence"]) == (STORED_URL, 0.5, 0.5)


def test_link_scanned_alone_is_shared_as_before(app, user):
    attach_models(app, FakeUrlModel(0.1))
    row = report_of(user, user.scan(url=URL).get_json())
    assert (row["url"], row["confidence"]) == (STORED_URL, 0.1)


# --- Privacy ---------------------------------------------------------------------------

@pytest.mark.parametrize("score", [0.1, 0.95, RuntimeError(EVIL_LINK)])
def test_logs_hold_no_link_or_text_of_a_message(app, user, logs, capfd, score):
    """Also not the host: the name of a private site can be personal."""
    text = ("Dear Quillfeather, <a href='https://secret-host.example/token123'>www.paypal.com</a> "
            "secondhost.co.uk/x coding test git clone")
    attach_models(app, FakeUrlModel(score), FakeClassifier(0.1))
    assert user.scan(message=text).status_code == 200
    output = LOGS.text + "".join(capfd.readouterr())
    for word in ("Quillfeather", "secret-host", "token123", "secondhost", "paypal"):
        assert word.lower() not in output.lower(), word
