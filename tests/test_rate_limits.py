"""R6: limits per token owner, failed logins per IP, and trusted proxies."""

import time

import pytest

from tests.conftest import PROJECT_ROOT, count_rows, run_sql

BAD = {"Authorization": "Bearer " + "x" * 43}


def codes(call, times):
    return [call().status_code for _ in range(times)]


def failed_login(client, address="192.0.2.10", forwarded=None):
    headers = dict(BAD)
    if forwarded:
        headers["X-Forwarded-For"] = forwarded
    return client.get("/api/v1/stats", headers=headers,
                      environ_base={"REMOTE_ADDR": address}).status_code


# --- Per token owner ---------------------------------------------------------

def test_r6_rpm_of_the_token_is_the_limit(new_user):
    user = new_user(rpm=3)
    assert codes(user.stats, 5) == [200, 200, 200, 429, 429]


def test_r6_429_is_json(new_user):
    user = new_user(rpm=1)
    user.stats()
    response = user.stats()
    assert response.status_code == 429
    assert response.is_json and response.get_json()["error"]
    assert 1 <= int(response.headers["Retry-After"]) <= 61


def test_r6_retry_after_of_a_long_limit(make_app, new_user):
    user = new_user(rpm=1000).with_client(make_app(RATE_LIMIT_PER_DAY="1").test_client())
    user.stats()
    assert 23 * 3600 < int(user.stats().headers["Retry-After"]) <= 24 * 3600 + 1


def test_r6_owners_have_separate_counters_on_one_ip(new_user):
    first, second = new_user(rpm=2), new_user(rpm=2)
    assert codes(first.stats, 3) == [200, 200, 429]
    assert codes(second.stats, 3) == [200, 200, 429]


def test_r6_changing_ip_does_not_reset_the_owners_limit(client, new_user):
    user = new_user(rpm=2)
    seen = [client.get("/api/v1/stats", headers=user.headers,
                       environ_base={"REMOTE_ADDR": f"192.0.2.{n}"}).status_code
            for n in range(1, 4)]
    assert seen == [200, 200, 429]


def test_r6_rpm_is_shared_by_all_protected_routes(new_user):
    user = new_user(rpm=4)
    scan = user.scan(url="http://example.com/")
    assert scan.status_code == 200
    assert user.report(scan.get_json()["scan_id"]).status_code == 201
    assert user.history().status_code == 200
    assert user.stats().status_code == 200
    assert user.scan(url="http://example.com/").status_code == 429
    assert user.report(1).status_code == 429
    assert user.history().status_code == 429
    assert user.stats().status_code == 429
    assert count_rows("scan_records") == 1


def test_r6_allowance_returns_after_a_minute(new_user, monkeypatch):
    user = new_user(rpm=1)
    assert codes(user.stats, 2) == [200, 429]
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 61)
    assert user.stats().status_code == 200


def test_r6_default_scan_limit_is_10_per_minute(user):
    assert codes(lambda: user.scan(url="http://example.com/"), 11) == [200] * 10 + [429]
    assert user.stats().status_code == 200      # only /scan is used up


def test_r6_explicit_rpm_replaces_the_scan_limit(new_user):
    user = new_user(rpm=12)
    assert codes(lambda: user.scan(url="http://example.com/"), 13) == [200] * 12 + [429]


def test_r6_default_limit_is_30_per_minute_over_all_routes(user):
    assert codes(user.stats, 15) + codes(user.history, 15) == [200] * 30
    assert user.stats().status_code == 429
    assert user.scan(url="http://example.com/").status_code == 429


def test_r6_default_limit_comes_from_the_environment(make_app, user):
    user = user.with_client(make_app(RATE_LIMIT_PER_MINUTE="2").test_client())
    assert codes(user.stats, 3) == [200, 200, 429]


def test_r6_day_limit_comes_from_the_environment(make_app, new_user, monkeypatch):
    user = new_user(rpm=1000).with_client(make_app(RATE_LIMIT_PER_DAY="3").test_client())
    assert codes(user.stats, 2) + codes(user.history, 2) == [200, 200, 200, 429]
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 3600)
    assert user.stats().status_code == 429


def test_r6_scan_limit_is_100_per_day(new_user, monkeypatch):
    user = new_user(rpm=1000)
    assert codes(lambda: user.scan(url="http://example.com/"), 101) == [200] * 100 + [429]
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 23 * 3600)
    assert user.scan(url="http://example.com/").status_code == 429


# --- Another number of checks a day --------------------------------------------------------------

def scans(person, times):
    return codes(lambda: person.scan(url="http://example.com/"), times)


def set_limits(table, owner_id, **limits):
    for name, value in limits.items():
        run_sql(f"UPDATE {table} SET {name} = :value WHERE id = :id", value=value, id=owner_id)


def test_day_limit_of_a_key(new_user):
    key, other = new_user(rpm=1000), new_user(rpm=1000)
    set_limits("api_consumers", key.id, checks_per_day=3)
    assert scans(key, 5) == [200] * 3 + [429] * 2 and scans(other, 5) == [200] * 5
    assert key.stats().status_code == 200           # only checks are used up


def test_day_limit_may_be_higher_than_usual(new_user):
    key = new_user(rpm=1000)
    set_limits("api_consumers", key.id, checks_per_day=102)
    assert scans(key, 103) == [200] * 102 + [429]


def test_day_limit_of_an_account_is_one_for_the_site_and_its_tokens(account):
    set_limits("users", account.id, checks_per_day=3)
    token = account.new_token()
    # What stands at a token of a person counts for nothing
    set_limits("api_consumers", token.id, checks_per_day=50)
    assert scans(account, 2) + scans(token, 2) + scans(account, 1) == [200, 200, 200, 429, 429]


def test_minute_and_day_limits_do_not_depend_on_each_other(account, monkeypatch):
    set_limits("users", account.id, checks_per_day=5, checks_per_minute=2)
    assert scans(account, 3) == [200, 200, 429]
    real_time = time.time
    for minutes, expected in ((1.1, [200, 200, 429]), (2.2, [200, 429, 429])):
        monkeypatch.setattr(time, "time", lambda: real_time() + minutes * 60)
        # A check that the limit of the minute refuses is not one of the day
        assert scans(account, 3) == expected


def test_a_changed_day_limit_counts_anew(new_user):
    key = new_user(rpm=1000)
    for limit in (2, 3):
        set_limits("api_consumers", key.id, checks_per_day=limit)
        assert scans(key, limit + 1) == [200] * limit + [429]


@pytest.mark.parametrize("checks, requests", [(None, 2), (50, 2), (100, 2), (103, 5)])
def test_more_checks_a_day_are_requests_on_top(make_app, new_user, checks, requests):
    """Otherwise the allowance for all requests would end first."""
    key = new_user(rpm=1000).with_client(make_app(RATE_LIMIT_PER_DAY="2").test_client())
    set_limits("api_consumers", key.id, checks_per_day=checks)
    assert codes(key.stats, requests + 1) == [200] * requests + [429]


def test_answers_are_limited_to_50_per_day(new_user, monkeypatch):
    user, real_time = new_user(rpm=1000), time.time
    for hours, expected in ((0, [404] * 20 + [429]), (1.1, [404] * 20 + [429]), (2.2, [404] * 10 + [429])):
        monkeypatch.setattr(time, "time", lambda: real_time() + hours * 3600)
        assert codes(lambda: user.answer(1), len(expected)) == expected


def test_r6_report_limit_is_20_per_hour(new_user, monkeypatch):
    user = new_user(rpm=1000)
    assert codes(lambda: user.report(1), 21) == [404] * 20 + [429]
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 59 * 60)
    assert user.report(1).status_code == 429
    monkeypatch.setattr(time, "time", lambda: real_time() + 61 * 60)
    assert user.report(1).status_code == 404


def test_r6_limit_is_checked_before_the_body(app, client, new_user):
    user = new_user(rpm=1)
    user.stats()
    response = client.post("/api/v1/scan", data=b"{not json", headers=user.headers,
                           content_type="application/json")
    assert response.status_code == 429


# --- Failed logins per IP ----------------------------------------------------

def test_r6_failed_logins_are_limited_per_ip(client, user):
    seen = [failed_login(client) for _ in range(21)]
    assert seen == [401] * 20 + [429]
    assert failed_login(client, address="192.0.2.11") == 401


def test_r6_valid_token_still_works_on_a_limited_ip(client, user):
    while failed_login(client) != 429:
        pass
    response = client.get("/api/v1/stats", headers=user.headers,
                          environ_base={"REMOTE_ADDR": "192.0.2.10"})
    assert response.status_code == 200


def test_r6_failed_login_limit_is_shared_by_the_routes_and_ends(client, user, monkeypatch):
    address = {"REMOTE_ADDR": "192.0.2.10"}
    for _ in range(5):
        for path in ("history", "stats"):
            assert client.get(f"/api/v1/{path}", headers=BAD, environ_base=address).status_code == 401
        for path in ("scan", "report"):
            assert client.post(f"/api/v1/{path}", headers=BAD, environ_base=address).status_code == 401
    assert failed_login(client) == 429
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 61)
    assert failed_login(client) == 401


def test_r6_failed_login_limit_comes_from_the_environment(make_app, user):
    client = make_app(AUTH_FAILURE_LIMIT="2 per minute").test_client()
    assert [failed_login(client) for _ in range(3)] == [401, 401, 429]


def test_r6_failed_login_limit_response_is_json(make_app, user):
    client = make_app(AUTH_FAILURE_LIMIT="1 per minute").test_client()
    client.get("/api/v1/stats", headers=BAD)
    response = client.get("/api/v1/stats", headers=BAD)
    assert response.status_code == 429
    assert response.get_json()["error"]
    assert 1 <= int(response.headers["Retry-After"]) <= 61


# --- X-Forwarded-For ---------------------------------------------------------

def test_r6_forwarded_header_is_ignored_without_a_proxy(client, user):
    seen = [failed_login(client, forwarded=f"203.0.113.{n}") for n in range(21)]
    assert seen == [401] * 20 + [429]


def test_r6_forwarded_header_is_used_behind_one_proxy(make_app, user):
    client = make_app(TRUSTED_PROXY_COUNT="1", AUTH_FAILURE_LIMIT="2 per minute").test_client()
    proxy = "10.0.0.1"
    assert [failed_login(client, proxy, "203.0.113.1") for _ in range(3)] == [401, 401, 429]
    assert failed_login(client, proxy, "203.0.113.2") == 401


def test_r6_spoofed_forwarded_entries_are_ignored(make_app, user):
    """The proxy appends the real address, so only the last entry counts."""
    client = make_app(TRUSTED_PROXY_COUNT="1", AUTH_FAILURE_LIMIT="2 per minute").test_client()
    seen = [failed_login(client, "10.0.0.1", f"198.51.100.{n}, 203.0.113.1") for n in range(3)]
    assert seen == [401, 401, 429]


@pytest.mark.parametrize("proxies, expected", [("0", "10.0.0.1"), ("1", "203.0.113.1"),
                                               ("2", "198.51.100.7")])
def test_r6_stored_address_follows_the_proxy_setting(make_app, user, proxies, expected):
    user = user.with_client(make_app(TRUSTED_PROXY_COUNT=proxies).test_client())
    response = user.scan(url="http://example.com/", environ_overrides={
        "REMOTE_ADDR": "10.0.0.1", "HTTP_X_FORWARDED_FOR": "192.0.2.99, 198.51.100.7, 203.0.113.1"})
    assert response.status_code == 200
    assert run_sql("SELECT ip_address FROM scan_records") == [{"ip_address": expected}]


def test_r6_code_never_reads_the_forwarded_header_itself():
    """Static check: only Werkzeug's ProxyFix may interpret this header."""
    for path in (PROJECT_ROOT / "backend").rglob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            reads = "headers" in line or "environ" in line or "access_route" in line
            assert not (reads and ("forwarded-for" in line.lower() or "FORWARDED_FOR" in line
                                   or "access_route" in line)), f"{path}: {line}"


# --- Counter storage ---------------------------------------------------------

@pytest.mark.parametrize("token", ["valid", "wrong"])
def test_r6_unreachable_counter_storage_gives_503(make_app, user, token):
    """Port 1 on this machine refuses connections."""
    application = make_app(RATE_LIMIT_STORAGE_URI="redis://127.0.0.1:1/0")
    user = user.with_client(application.test_client())
    if token == "wrong":
        user.headers = BAD
    assert user.scan(url="http://example.com/").status_code == 503
    assert application.config["XGB_MODEL"].calls == 0
    assert count_rows("scan_records") == 0
