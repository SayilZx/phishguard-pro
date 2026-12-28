"""R1: every route except /health needs a valid bearer token."""

import pytest

from config.product import PRODUCT_NAME
from tests.conftest import FakeUrlModel, count_rows, insert_ownerless_scan, run_sql

ROUTES = ["scan", "report", "history", "stats"]


def send(client, route, headers=None, **options):
    """Send a request that is valid in every way except possibly its token."""
    if route in ("history", "stats"):
        return client.get(f"/api/v1/{route}", headers=headers, **options)
    if not options:
        options["json"] = (
            {"url": "http://example.com/", "message": "Please read this notice."}
            if route == "scan"
            else {"scan_id": insert_ownerless_scan(), "confirmed": True}
        )
    return client.post(f"/api/v1/{route}", headers=headers, **options)


def assert_unauthorised(response):
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == f'Bearer realm="{PRODUCT_NAME}"'
    assert response.get_json()["error"]


# --- Bad credentials: these tests use only the client fixture ---------------

BAD_HEADERS = {
    "missing": None,
    "empty": {"Authorization": ""},
    "scheme_only": {"Authorization": "Bearer"},
    "scheme_and_space": {"Authorization": "Bearer "},
    "token_without_scheme": {"Authorization": "abcdefghijklmnopqrstuvwxyz012345"},
    "two_tokens": {"Authorization": "Bearer abc def"},
    "comma_instead_of_space": {"Authorization": "Bearer,abcdef"},
    "basic_scheme": {"Authorization": "Basic dXNlcjpwYXNz"},
    "similar_scheme": {"Authorization": "BearerX abcdefghijklmnop"},
    "wrong_token": {"Authorization": "Bearer " + "x" * 43},
    "very_long_token": {"Authorization": "Bearer " + "x" * 20_000},
    "non_ascii_token": {"Authorization": "Bearer t\u00f6ken\u00ff"},
    "sql_in_token": {"Authorization": "Bearer '/**/OR/**/1=1--"},
}


@pytest.mark.parametrize("header", BAD_HEADERS.values(), ids=BAD_HEADERS.keys())
@pytest.mark.parametrize("route", ROUTES)
def test_r1_bad_credentials_get_401(client, route, header):
    assert_unauthorised(send(client, route, header))


@pytest.mark.parametrize("route", ["scan", "report"])
def test_r1_refused_request_changes_nothing(app, client, route):
    scan_id = insert_ownerless_scan()
    body = ({"url": "http://example.com/"} if route == "scan"
            else {"scan_id": scan_id, "confirmed": True})
    assert_unauthorised(send(client, route, json=body))
    assert count_rows("scan_records") == 1
    assert count_rows("phishing_reports") == 0
    assert app.config["XGB_MODEL"].calls == 0


@pytest.mark.parametrize("header", [None, {"Authorization": "Bearer wrong-token"}],
                         ids=["missing", "wrong"])
@pytest.mark.parametrize("body", [b"{not json", b"", b"[]", b"\xff\xfe"])
@pytest.mark.parametrize("route", ["scan", "report"])
def test_r1_token_is_checked_before_the_body(client, route, body, header):
    response = send(client, route, header, data=body, content_type="application/json")
    assert_unauthorised(response)


def test_r1_token_in_query_string_is_not_accepted(client, user):
    assert_unauthorised(client.get(f"/api/v1/history?token={user.token}&access_token={user.token}"))


def test_r1_every_api_route_except_health_is_protected(app, client):
    checked = 0
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/") or rule.rule == "/api/v1/health":
            continue
        for method in rule.methods - {"OPTIONS"}:
            response = client.open(rule.rule, method=method)
            assert response.status_code == 401, f"{method} {rule.rule}"
            checked += 1
    assert checked >= 4


def test_r1_health_needs_no_token(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.get_json()["database"] is True


def test_r1_pages_need_no_token(client):
    for page in ("/", "/check", "/history", "/result", "/privacy"):
        assert client.get(page).status_code == 200


# --- Tokens issued by the application ---------------------------------------

@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER", "BeArEr"])
@pytest.mark.parametrize("route", ["scan", "history", "stats"])
def test_r1_scheme_is_accepted_in_any_letter_case(client, user, route, scheme):
    response = send(client, route, {"Authorization": f"{scheme} {user.token}"})
    assert response.status_code == 200


def test_r1_scheme_letter_case_on_report(client, user):
    scan_id = user.scan(url="http://example.com/").get_json()["scan_id"]
    response = client.post("/api/v1/report", json={"scan_id": scan_id, "confirmed": True},
                           headers={"Authorization": f"bEARER {user.token}"})
    assert response.status_code == 201


@pytest.mark.parametrize("change", [str.upper, str.swapcase, lambda t: t[:-1],
                                    lambda t: t + "x", lambda t: t[::-1]],
                         ids=["upper", "swapcase", "shorter", "longer", "reversed"])
def test_r1_nearly_right_token_is_refused(client, user, change):
    assert_unauthorised(send(client, "stats", {"Authorization": f"Bearer {change(user.token)}"}))


def test_r1_stored_hash_cannot_be_used_as_a_token(client, user):
    stored = run_sql("SELECT token_hash FROM api_consumers")[0]["token_hash"]
    assert_unauthorised(send(client, "stats", {"Authorization": f"Bearer {stored}"}))


@pytest.mark.parametrize("route", ROUTES)
def test_r1_inactive_token_looks_exactly_like_a_wrong_one(client, user, route):
    run_sql("UPDATE api_consumers SET is_active = FALSE")
    inactive = send(client, route, user.headers)
    wrong = send(client, route, {"Authorization": "Bearer " + "x" * 43})
    assert_unauthorised(inactive)
    assert inactive.data == wrong.data
    assert inactive.headers["WWW-Authenticate"] == wrong.headers["WWW-Authenticate"]


# --- Database failure --------------------------------------------------------

@pytest.mark.parametrize("token_is_valid", [True, False])
@pytest.mark.parametrize("route", ROUTES)
def test_r1_database_failure_gives_503_and_processes_nothing(
        app, client, user, broken_database, monkeypatch, route, token_is_valid):
    scan_id = insert_ownerless_scan()
    body = {"json": {"url": "http://example.com/"} if route == "scan"
            else {"scan_id": scan_id, "confirmed": True}}
    headers = user.headers if token_is_valid else {"Authorization": "Bearer " + "x" * 43}

    broken_database()
    response = send(client, route, headers, **body)
    assert response.status_code == 503
    assert response.get_json()["error"]
    assert app.config["XGB_MODEL"].calls == 0

    monkeypatch.undo()      # the database is back
    assert count_rows("scan_records") == 1
    assert count_rows("phishing_reports") == 0
    assert send(client, "stats", user.headers).status_code == 200


def test_r1_database_error_while_checking_the_token_gives_503(client, user):
    """The server is reachable, but the token query itself fails."""
    run_sql("ALTER TABLE api_consumers RENAME TO api_consumers_moved")
    try:
        response = client.get("/api/v1/stats", headers=user.headers)
    finally:
        run_sql("ALTER TABLE api_consumers_moved RENAME TO api_consumers")
    assert response.status_code == 503


def test_r1_app_started_without_a_database_answers_503_then_recovers(
        make_app, user, broken_database, monkeypatch):
    broken_database()
    application = make_app()
    client = application.test_client()
    assert client.get("/api/v1/stats", headers=user.headers).status_code == 503
    monkeypatch.undo()
    assert client.get("/api/v1/stats", headers=user.headers).status_code == 200


def test_r1_valid_token_with_invalid_json_is_422(client, user):
    """Shows that the 401 tests above fail because of the token, not the body."""
    response = send(client, "scan", user.headers, data=b"{not json",
                    content_type="application/json")
    assert response.status_code == 422


def test_r1_valid_token_reaches_the_model(app, user):
    model = app.config["XGB_MODEL"] = FakeUrlModel(0.1)
    assert user.scan(url="http://example.com/").status_code == 200
    assert model.calls == 1
