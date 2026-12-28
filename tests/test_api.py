"""R7: /scan and /report fail safely.  Also verdicts."""

import json

import pytest
from flask import request

from tests.conftest import (
    FakeClassifier, FakeEncoder, FakeUrlModel, attach_models, count_rows, run_sql,
)

URL = "http://example.com/"
TEXT = "Please read this notice about your parcel."
MARKER = "Marker5e81"


def store_known_threat(user):
    """Put one report with an embedding in the community store."""
    run_sql("INSERT INTO phishing_reports (message_embedding, attack_types, confidence,"
            " report_count, source) VALUES (:vector, '[]', 0.9, 1, 'community')",
            vector=json.dumps([1.0] * 384))


def assert_not_analysed(response):
    assert response.status_code == 503
    assert response.get_json()["error"]
    assert "LOW_RISK" not in response.get_data(as_text=True)
    assert "verdict" not in response.get_json()
    assert count_rows("scan_records") == 0


# --- Complete scans ----------------------------------------------------------

@pytest.mark.parametrize("body, checks, scan_type", [
    ({"url": URL}, ["url"], "url"),
    ({"message": TEXT}, ["message"], "text"),
    ({"url": URL, "message": TEXT}, ["url", "message"], "combined"),
])
def test_r7_complete_scan_names_its_checks(user, body, checks, scan_type):
    response = user.scan(**body)
    assert response.status_code == 200
    result = response.get_json()
    assert sorted(result["checks_requested"]) == sorted(checks)
    assert sorted(result["checks_completed"]) == sorted(checks)
    assert result["checks_failed"] == []
    assert result["partial"] is False
    assert result["scan_type"] == scan_type
    assert (result["url_result"] is not None) == ("url" in checks)
    assert (result["nlp_result"] is not None) == ("message" in checks)


def test_scan_is_saved_as_returned(user):
    result = user.scan(url=URL, message=TEXT).get_json()
    [row] = run_sql("SELECT * FROM scan_records")
    assert row["id"] == result["scan_id"]
    assert (row["url_scanned"], row["message_scanned"]) == (URL, TEXT)
    assert row["combined_score"] == pytest.approx(result["combined_score"])
    assert row["cues_detected"] == result["cues_detected"] == ["URGENCY"]


def test_scan_returns_features_only_on_request(user):
    assert user.scan(url=URL).get_json()["url_result"]["features"] is None
    features = user.scan(url=URL, include_features=True).get_json()["url_result"]["features"]
    assert features["url_length"] > 0


# --- No analysis: 503 and nothing saved --------------------------------------

@pytest.mark.parametrize("body", [{"url": URL}, {"message": TEXT}, {"url": URL, "message": TEXT}])
def test_r7_no_models_at_all(app, user, body):
    attach_models(app)
    assert_not_analysed(user.scan(**body))


@pytest.mark.parametrize("mode", ["keyword_baseline", "base", "no_text", "unloaded", None])
def test_r7_only_the_trained_text_model_counts(app, user, mode):
    attach_models(app, message=FakeClassifier(0.02, mode=mode))
    assert_not_analysed(user.scan(message=TEXT))


@pytest.mark.parametrize("body", [{"url": URL}, {"message": TEXT}, {"url": URL, "message": TEXT}])
def test_r7_models_that_raise(app, user, body):
    attach_models(app, FakeUrlModel(RuntimeError("boom")), FakeClassifier(RuntimeError("boom")))
    assert_not_analysed(user.scan(**body))


@pytest.mark.parametrize("score", [float("nan"), float("inf"), None, "high"])
def test_r7_unusable_model_output_is_not_a_result(app, user, score):
    attach_models(app, FakeUrlModel(score))
    assert_not_analysed(user.scan(url=URL))


def test_r7_similarity_alone_is_not_an_analysis(app, user):
    store_known_threat(user)
    attach_models(app, encoder=FakeEncoder(0.99))
    assert_not_analysed(user.scan(message=TEXT))


@pytest.mark.parametrize("message", ["<b></b>", "<!-- hidden -->", "\u200b\u200b", "&nbsp;"])
def test_r7_text_that_is_empty_after_cleaning_is_not_analysed(app, user, message):
    assert_not_analysed(user.scan(message=message))


def test_r7_classifier_without_a_trained_model(app, user):
    """The real classifier class; without a checkpoint it only counts keywords."""
    from backend.nlp_engine.distilbert_classifier import DistilBertClassifier

    attach_models(app, message=DistilBertClassifier())
    assert_not_analysed(user.scan(message="Hello, see you at lunch."))


@pytest.mark.parametrize("score", [1.5, -0.2, 1.00001, -0.00001, 97.0])
def test_r7_score_that_is_no_probability_fails_the_check(app, user, score):
    attach_models(app, FakeUrlModel(score), FakeClassifier(score))
    assert_not_analysed(user.scan(url=URL))
    assert_not_analysed(user.scan(message=TEXT))


@pytest.mark.parametrize("score, expected", [(1 + 5e-7, 1.0), (-5e-7, 0.0), (1.0, 1.0), (0.0, 0.0)])
def test_r7_rounding_error_in_a_score_is_tolerated(app, user, score, expected):
    attach_models(app, FakeUrlModel(score), FakeClassifier(score))
    for body in ({"url": URL}, {"message": TEXT}):
        response = user.scan(**body)
        assert response.status_code == 200
        assert response.get_json()["combined_score"] == expected


# --- Partial results ---------------------------------------------------------

@pytest.mark.parametrize("classifier", [
    None, FakeClassifier(0.1, mode="keyword_baseline"), FakeClassifier(RuntimeError("boom")),
], ids=["missing", "keywords_only", "raises"])
def test_r7_partial_result_without_the_message_check(app, user, classifier):
    attach_models(app, FakeUrlModel(0.9), classifier)
    result = user.scan(url=URL, message=TEXT)
    assert result.status_code == 200
    body = result.get_json()
    assert sorted(body["checks_requested"]) == ["message", "url"]
    assert body["checks_completed"] == ["url"]
    assert body["checks_failed"] == ["message"]
    assert body["partial"] is True
    assert body["nlp_result"] is None
    assert body["combined_score"] == pytest.approx(0.9)


@pytest.mark.parametrize("model", [None, FakeUrlModel(RuntimeError("boom"))],
                         ids=["missing", "raises"])
def test_r7_partial_result_without_the_url_check(app, user, model):
    attach_models(app, model, FakeClassifier(0.2))
    body = user.scan(url=URL, message=TEXT).get_json()
    assert body["checks_completed"] == ["message"]
    assert body["checks_failed"] == ["url"]
    assert body["partial"] is True
    assert body["url_result"] is None
    assert body["combined_score"] == pytest.approx(0.2)


def test_r7_check_that_was_not_requested_is_not_a_failure(app, user):
    attach_models(app, FakeUrlModel(0.9))
    body = user.scan(url=URL).get_json()
    assert body["checks_requested"] == ["url"]
    assert body["checks_failed"] == [] and body["partial"] is False


def test_r7_whois_and_dns_failures_do_not_fail_the_url_check(user, lookups):
    lookups.whois_error = OSError("whois is down")
    lookups.dns_error = OSError("dns is down")
    response = user.scan(url=URL)
    assert response.status_code == 200
    assert response.get_json()["checks_completed"] == ["url"]
    assert lookups.whois_hosts and lookups.dns_hosts


@pytest.mark.parametrize("classifier", [None, FakeClassifier(0.1, mode="keyword_baseline")],
                         ids=["missing", "keywords_only"])
def test_r7_similarity_is_not_used_when_the_message_check_failed(app, user, classifier):
    """It is a supporting signal, not a check of its own."""
    store_known_threat(user)
    attach_models(app, FakeUrlModel(0.45), classifier, FakeEncoder(0.05))
    body = user.scan(url=URL, message=TEXT).get_json()
    assert body["combined_score"] == pytest.approx(0.45)
    assert body["verdict"] == "MEDIUM_RISK"
    assert body["similarity_result"] is None
    assert run_sql("SELECT similarity_score FROM scan_records") == [{"similarity_score": None}]


def test_r7_similarity_of_zero_is_not_counted(app, user):
    """The encoder answers 0.0 when it failed; that is no sign of safety."""
    store_known_threat(user)
    attach_models(app, message=FakeClassifier(0.72), encoder=FakeEncoder(0.0))
    body = user.scan(message=TEXT).get_json()
    assert body["combined_score"] == pytest.approx(0.72)
    assert body["verdict"] == "HIGH_RISK"
    assert body["similarity_result"] is None


@pytest.mark.parametrize("url_model, classifier, failed", [
    (FakeUrlModel(0.9), None, ["message"]),
    (None, FakeClassifier(0.9), ["url"]),
    (FakeUrlModel(0.0), FakeClassifier(0.0), []),       # a score of 0 is a result
], ids=["no_message_check", "no_url_check", "complete"])
def test_r7_history_shows_which_checks_failed(app, user, url_model, classifier, failed):
    attach_models(app, url_model, classifier)
    assert user.scan(url=URL, message=TEXT).status_code == 200
    [item] = user.history().get_json()["scans"]
    assert item["checks_failed"] == failed
    assert item["partial"] is bool(failed)


def test_r7_history_does_not_call_a_check_failed_that_was_not_requested(user):
    user.scan(url=URL)
    user.scan(message=TEXT)
    for item in user.history().get_json()["scans"]:
        assert item["checks_failed"] == [] and item["partial"] is False


def test_r7_similarity_failure_does_not_fail_the_scan(app, user):
    store_known_threat(user)
    app.config["SENTENCE_ENCODER"] = FakeEncoder(RuntimeError("boom"))
    body = user.scan(message=TEXT)
    assert body.status_code == 200
    assert body.get_json()["similarity_result"] is None


def test_r7_database_failure_while_saving_gives_503(user):
    run_sql("ALTER TABLE scan_records RENAME TO scan_records_moved")
    try:
        response = user.scan(url=URL)
    finally:
        run_sql("ALTER TABLE scan_records_moved RENAME TO scan_records")
    assert response.status_code == 503
    assert "verdict" not in response.get_json()


# --- Invalid bodies ----------------------------------------------------------

INVALID_SCANS = {
    "no_body": b"",
    "null": b"null",
    "list": b"[]",
    "string": b'"http://example.com"',
    "number": b"123",
    "true": b"true",
    "empty_object": b"{}",
    "cut_off": b'{"url": "http://exam',
    "not_json": b"url=http://example.com",
    "not_utf8": b'{"message": "\xff\xfe"}',
    "deeply_nested": b"[" * 100_000,
    "both_null": b'{"url": null, "message": null}',
    "both_empty": b'{"url": "", "message": ""}',
    "url_is_blank": b'{"url": "   "}',
    "url_is_number": b'{"url": 123}',
    "url_is_object": b'{"url": {"a": 1}}',
    "message_is_list": b'{"message": ["a"]}',
    "url_without_host": b'{"url": "http://"}',
    "url_only_credentials": b'{"url": "http://user@/"}',
    "url_bad_ipv6": b'{"url": "http://[::1"}',
    "url_nothing_behind_encoded_at": b'{"url": "http://google.com%40/"}',
    "url_nul": b'{"url": "http://example.com/\\u0000"}',
    "message_nul": b'{"message": "a\\u0000b"}',
    "message_lone_surrogate": b'{"message": "a\\ud800b"}',
    "url_too_long_for_column": json.dumps({"url": "http://example.com/" + "a" * 2100}).encode(),
    "bad_url_good_message": b'{"url": 5, "message": "hello"}',
}


@pytest.mark.parametrize("body", INVALID_SCANS.values(), ids=INVALID_SCANS.keys())
def test_r7_invalid_scan_body_is_422(app, client, user, body):
    response = client.post("/api/v1/scan", data=body, headers=user.headers,
                           content_type="application/json")
    assert response.status_code == 422
    assert response.get_json()["error"]
    assert count_rows("scan_records") == 0
    assert app.config["XGB_MODEL"].calls == 0


@pytest.mark.parametrize("content_type", [None, "text/plain", "application/x-www-form-urlencoded"])
def test_r7_wrong_content_type_is_422(client, user, content_type):
    response = client.post("/api/v1/scan", data=b"url=http://example.com", headers=user.headers,
                           content_type=content_type)
    assert response.status_code == 422


INVALID_REPORTS = {
    "no_body": b"",
    "null": b"null",
    "list": b"[1]",
    "empty_object": b"{}",
    "not_json": b"{scan_id: 1}",
    "no_scan_id": b'{"confirmed": true}',
    "no_answer": b'{"scan_id": 1}',
    "id_is_text": b'{"scan_id": "abc", "confirmed": true}',
    "id_is_null": b'{"scan_id": null, "confirmed": true}',
    "id_is_fraction": b'{"scan_id": 1.5, "confirmed": true}',
    "id_is_zero": b'{"scan_id": 0, "confirmed": true}',
    "id_is_negative": b'{"scan_id": -1, "confirmed": true}',
    "answer_is_text": b'{"scan_id": 1, "confirmed": "perhaps"}',
    "answer_is_null": b'{"scan_id": 1, "confirmed": null}',
}


@pytest.mark.parametrize("body", INVALID_REPORTS.values(), ids=INVALID_REPORTS.keys())
def test_r7_invalid_report_body_is_422(client, user, body):
    response = client.post("/api/v1/report", data=body, headers=user.headers,
                           content_type="application/json")
    assert response.status_code == 422
    assert response.get_json()["error"]


@pytest.mark.parametrize("scan_id", [2**31, 2**40, 2**63, 10**40])
def test_r7_huge_scan_id_is_not_a_server_error(user, scan_id):
    """Such an id cannot exist, so it is either invalid or not found."""
    assert user.report(scan_id).status_code in (404, 422)


@pytest.mark.parametrize("body", [
    {"message": MARKER, "url": 5},
    {"message": [MARKER]},
    {"url": f"http://{MARKER}:pass@/"},
    {"message": "x\x00" + MARKER},
    {MARKER: "field name"},
])
def test_r7_error_response_does_not_repeat_the_input(client, user, body):
    response = client.post("/api/v1/scan", json=body, headers=user.headers)
    assert response.status_code == 422
    assert MARKER.lower() not in response.get_data(as_text=True).lower()


# --- Verdicts and similarity (more in tests/test_combined_scan.py) -------------

@pytest.mark.parametrize("score, verdict", [
    (0.0, "LOW_RISK"), (0.39, "LOW_RISK"), (0.40, "MEDIUM_RISK"),
    (0.55, "MEDIUM_RISK"), (0.70, "MEDIUM_RISK"), (0.71, "HIGH_RISK"), (1.0, "HIGH_RISK"),
])
def test_verdict_of_a_scan(app, user, score, verdict):
    attach_models(app, FakeUrlModel(score))
    body = user.scan(url=URL).get_json()
    assert body["combined_score"] == pytest.approx(score)
    assert body["verdict"] == verdict


def test_highest_score_counts(app, user):
    store_known_threat(user)
    attach_models(app, FakeUrlModel(0.8), FakeClassifier(0.6), FakeEncoder(0.9))
    body = user.scan(url=URL, message=TEXT).get_json()
    assert body["combined_score"] == pytest.approx(0.8)
    assert body["verdict"] == "HIGH_RISK"


def test_low_similarity_does_not_lower_the_score(app, user):
    store_known_threat(user)
    attach_models(app, message=FakeClassifier(0.42), encoder=FakeEncoder(0.10))
    body = user.scan(message=TEXT).get_json()
    assert body["combined_score"] == pytest.approx(0.42)
    assert body["verdict"] == "MEDIUM_RISK"
    assert body["similarity_result"]["similarity_score"] == pytest.approx(0.10)
    [item] = user.history().get_json()["scans"]
    assert item["combined_score"] == pytest.approx(0.42)


def test_strong_similarity_raises_the_score(app, user):
    store_known_threat(user)
    attach_models(app, message=FakeClassifier(0.38), encoder=FakeEncoder(0.95))
    body = user.scan(message=TEXT).get_json()
    assert body["combined_score"] == pytest.approx(0.40)    # lifted to the floor, not to 0.95
    assert body["verdict"] == "MEDIUM_RISK"                 # 0.38 alone is LOW_RISK


def test_report_responses(user):
    first = user.scan(url=URL).get_json()["scan_id"]
    second = user.scan(url=URL).get_json()["scan_id"]
    confirmed, denied = user.report(first, True), user.report(second, False)
    assert (confirmed.status_code, denied.status_code) == (201, 200)
    assert confirmed.get_json()["success"] is True
    [row] = run_sql("SELECT id, url FROM phishing_reports")
    assert row == {"id": confirmed.get_json()["report_id"], "url": "example.com/"}


def test_unknown_routes_and_methods_answer_json(client):
    for response, status in ((client.get("/api/v1/nothing"), 404),
                             (client.get("/api/v1/scan"), 405)):
        assert response.status_code == status
        assert response.get_json()["error"]


def test_too_large_body_is_refused(client, user):
    response = client.post("/api/v1/scan", data=b"x" * (2 * 1024 * 1024), headers=user.headers,
                           content_type="application/json")
    assert response.status_code in (413, 422)


# --- Headers and unexpected errors -------------------------------------------

@pytest.mark.parametrize("path", ["/", "/check", "/history", "/result", "/privacy", "/dashboard",
                                  "/api/v1/health", "/api/v1/stats"])
def test_pages_cannot_be_framed(client, path):
    headers = client.get(path).headers
    assert headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.parametrize("endpoint, path", [("index", "/"), ("api.stats", "/api/v1/stats")])
def test_unexpected_error_is_not_described_to_the_client(
        app, client, user, monkeypatch, endpoint, path):
    def fail(**kwargs):
        raise RuntimeError(f"unexpected {MARKER}")

    monkeypatch.setitem(app.view_functions, endpoint, fail)
    response = client.get(path, headers=user.headers)
    assert response.status_code == 500
    assert response.get_json()["error"]
    assert MARKER not in response.get_data(as_text=True)


def test_r8_unexpected_error_logs_no_message(app, user, logs, monkeypatch):
    """
    An exception that leaves the route, quoting the message it was handling.
    Any logger counts, including Flask's own, which writes to stderr.
    """
    def fail(**kwargs):
        raise RuntimeError(f"cannot process {request.get_json()['message']!r}")

    monkeypatch.setitem(app.view_functions, "api.scan", fail)
    assert user.scan(message=f"{MARKER} private text").status_code == 500
    assert logs.lines
    assert MARKER not in logs.text


@pytest.mark.parametrize("function, send", [
    ("save_scan_record", lambda user, scan: user.scan(url=URL)),
    ("claim_scan_report", lambda user, scan: user.report(scan)),
    ("get_recent_scans", lambda user, scan: user.history()),
    ("get_stats", lambda user, scan: user.stats()),
], ids=["scan", "report", "history", "stats"])
def test_r8_error_inside_a_route_reveals_nothing(user, logs, monkeypatch, function, send):
    from backend.api import routes

    scan = user.scan(url=URL).get_json()["scan_id"]

    def fail(*args, **kwargs):
        raise RuntimeError(f"unexpected {MARKER}")

    monkeypatch.setattr(routes, function, fail)
    response = send(user, scan)
    assert response.status_code == 500
    assert MARKER not in response.get_data(as_text=True)
    assert MARKER not in logs.text


# --- /health answers for what the app offers: checking links -------------------

def health(client):
    response = client.get("/api/v1/health")
    return response.status_code, response.get_json()["status"]


def test_health_is_ok_while_only_the_message_check_is_off(app, client):
    attach_models(app, FakeUrlModel())
    assert health(client) == (200, "ok")
    body = client.get("/api/v1/health").get_json()
    assert body["distilbert_loaded"] is False and body["sentence_encoder_loaded"] is False


@pytest.mark.parametrize("name", ["LINK_MODEL_V3_FAILED", "LINK_RULES_FAILED"])
def test_health_tells_when_the_approved_version_was_left_out(app, client, name):
    attach_models(app, FakeUrlModel())
    app.config[name] = True
    assert health(client) == (200, "degraded")


def test_health_fails_without_a_link_model(app, client):
    attach_models(app, None, FakeClassifier(), FakeEncoder())
    assert health(client) == (503, "error")


def test_health_fails_without_the_database(app, client, broken_database):
    broken_database()
    assert health(client) == (503, "error")


def test_health_fails_when_the_rate_limit_store_is_away(make_app):
    application = make_app(RATE_LIMIT_STORAGE_URI="redis://127.0.0.1:1/0")
    assert application.test_client().get("/api/v1/health").status_code == 503
