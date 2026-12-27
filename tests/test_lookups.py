"""
WHOIS and DNS: the time limit, and what an answer looks like when a lookup fails.
All lookups are fakes or go to a server on this machine.
"""

import socket
import threading
import time

import dns.resolver
import pytest

from backend.url_extractor import dns_checker, time_limit, whois_lookup
from tests.conftest import FakeAnswer, FakeUrlModel, attach_models

URL = "https://news.example/a"
SHORT = 0.3         # seconds, instead of the real limit


@pytest.fixture
def short_limit(monkeypatch):
    for module in (time_limit, dns_checker, whois_lookup):
        monkeypatch.setattr(module, "LOOKUP_SECONDS", SHORT)
    monkeypatch.setattr(dns_checker, "_DNS_SECONDS", SHORT * 0.8)


@pytest.fixture
def never(short_limit):
    """A lookup that hangs until the test is over."""
    over = threading.Event()
    before = set(threading.enumerate())

    def hang(*args, **kwargs):
        over.wait(20)
        raise OSError("the test is over")

    yield hang
    over.set()
    for thread in set(threading.enumerate()) - before:
        if thread.daemon:
            thread.join(5)


def timed(work):
    started = time.monotonic()
    return work(), time.monotonic() - started


# --- The time limit --------------------------------------------------------------

def test_the_limit_is_short():
    assert time_limit.LOOKUP_SECONDS <= 5 and dns_checker._DNS_SECONDS < time_limit.LOOKUP_SECONDS


def test_works_share_one_limit(never):
    answers, seconds = timed(lambda: time_limit.run_in_time(SHORT, never, lambda: "answer", never))
    assert seconds < SHORT * 2
    assert answers[1] == "answer"
    assert isinstance(answers[0], time_limit.LookupFailed) and isinstance(answers[2], time_limit.LookupFailed)


def test_errors_are_handed_over():
    error = TimeoutError("its own")

    def work():
        raise error

    assert time_limit.run_in_time(1, work) == [error]


def test_forgotten_lookups_cannot_pile_up(never, monkeypatch):
    monkeypatch.setattr(time_limit, "_free", threading.BoundedSemaphore(2))
    time_limit.run_in_time(0.05, never, never)
    [answer], seconds = timed(lambda: time_limit.run_in_time(SHORT, lambda: "answer"))
    assert isinstance(answer, time_limit.LookupFailed) and seconds < SHORT / 2


@pytest.mark.parametrize("slow", ["whois", "dns", "both"])
def test_a_scan_does_not_wait_for_a_slow_lookup(app, user, monkeypatch, lookups, never, slow):
    attach_models(app, FakeUrlModel(0.1))
    if slow in ("whois", "both"):
        monkeypatch.setattr("whois.whois", never)
    if slow in ("dns", "both"):
        monkeypatch.setattr(lookups, "resolve", never)
    response, seconds = timed(lambda: user.scan(url=URL))
    assert response.status_code == 200 and seconds < SHORT + 1
    result = response.get_json()["url_result"]
    assert result["url_score"] == 0.1
    assert result["whois"]["status"] == ("completed" if slow == "dns" else "failed")
    assert result["dns"]["status"] == ("completed" if slow == "whois" else "failed")


def test_a_server_that_drips_cannot_hold_a_scan(app, user, monkeypatch, lookups, short_limit):
    """The real python-whois reads from a server that sends a byte now and then."""
    from whois.whois import NICClient

    server, over = socket.create_server(("127.0.0.1", 0)), threading.Event()

    def drip():
        connection, _ = server.accept()
        with connection:
            while not over.wait(0.05):
                connection.sendall(b".")

    dripping = threading.Thread(target=drip, daemon=True)
    dripping.start()
    connect = socket.socket.connect
    monkeypatch.setattr(NICClient, "whois_lookup",
                        lambda self, options, query, flags, **more: self.whois(query, "127.0.0.1", 0))
    monkeypatch.setattr(socket.socket, "connect", lambda self, address: connect(
        self, server.getsockname() if address[1] == 43 else address))
    monkeypatch.setattr("whois.whois", lookups.real_whois)
    before = set(threading.enumerate())
    try:
        response, seconds = timed(lambda: user.scan(url="https://example.com/"))
    finally:
        over.set()
        for thread in {*threading.enumerate(), dripping} - before | {dripping}:
            thread.join(5)
        server.close()
    assert seconds < SHORT + 1
    assert response.get_json()["url_result"]["whois"]["status"] == "failed"


# --- Failed is not the same as nothing found -------------------------------------

UNKNOWN_DNS = {"has_a_record": None, "has_mx_record": None, "has_ns_record": None, "is_fast_flux": None,
               "ns_count": -1, "a_record_ttl": -1, "ip_address": "", "ip_country_code": ""}
UNKNOWN_WHOIS = {"domain_age_days": -1, "days_until_expiry": -1, "registrar": "", "is_recently_registered": -1}


@pytest.mark.parametrize("error", [dns.resolver.NoNameservers(), dns.resolver.LifetimeTimeout(),
                                   dns.resolver.NoResolverConfiguration(), OSError("refused")],
                         ids=lambda error: type(error).__name__)
def test_failed_dns_is_unknown(lookups, error):
    lookups.dns_error = error
    assert dns_checker.check_dns("news.example") == {"status": "failed", **UNKNOWN_DNS}


@pytest.mark.parametrize("error", [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()],
                         ids=lambda error: type(error).__name__)
def test_no_such_record_is_an_answer(lookups, error):
    lookups.dns_error = error
    result = dns_checker.check_dns("news.example")
    assert (result["status"], result["has_a_record"], result["has_mx_record"]) == ("completed", 0, 0)


def test_dns_that_answers_only_in_part(lookups, monkeypatch):
    def resolve(name, record_type="A", *args, **kwargs):
        if record_type == "MX":
            raise dns.resolver.LifetimeTimeout()
        return FakeAnswer(["203.0.113.7"])

    monkeypatch.setattr(lookups, "resolve", resolve)
    result = dns_checker.check_dns("news.example")
    assert (result["status"], result["has_a_record"], result["has_mx_record"]) == ("partial", 1, None)
    assert result["ip_address"] == "203.0.113.7"


class EmptyRecord:
    creation_date = expiration_date = registrar = None


@pytest.mark.parametrize("answer", [OSError("refused"), EmptyRecord, None], ids=["refused", "empty", "none"])
def test_failed_whois_is_unknown(monkeypatch, answer):
    def whois(*args, **kwargs):
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr("whois.whois", whois)
    assert whois_lookup.lookup_whois("news.example") == {"status": "failed", **UNKNOWN_WHOIS}


def test_private_names_are_not_looked_up(user, lookups):
    result = user.scan(url="http://router.lan/").get_json()["url_result"]
    assert result["whois"] == {"status": "not_run", **UNKNOWN_WHOIS}
    assert result["dns"] == {"status": "not_run", **UNKNOWN_DNS}
    assert lookups.whois_hosts == lookups.dns_hosts == []


def test_only_answers_are_remembered(lookups):
    lookups.whois_error = lookups.dns_error = OSError("refused")
    assert whois_lookup.lookup_whois("news.example")["status"] == "failed"
    assert dns_checker.check_dns("news.example")["status"] == "failed"
    lookups.whois_error = lookups.dns_error = None
    for _ in range(2):
        assert whois_lookup.lookup_whois("news.example")["status"] == "completed"
        assert dns_checker.check_dns("news.example")["status"] == "completed"
    assert len(lookups.whois_hosts) == 2 and len(lookups.dns_hosts) == 6


@pytest.mark.parametrize("score", [0.1, 0.5, 0.9])
def test_lookups_never_change_the_result(app, user, lookups, score):
    attach_models(app, FakeUrlModel(score))
    lookups.records.update(A=["203.0.113.7"], MX=["mail.example"], NS=["ns1", "ns2"])
    fine = user.scan(url=URL).get_json()
    whois_lookup.clear_whois_cache()
    dns_checker.clear_dns_cache()
    lookups.whois_error = lookups.dns_error = OSError("refused")
    failed = user.scan(url=URL).get_json()
    assert failed["url_result"]["whois"]["status"] == failed["url_result"]["dns"]["status"] == "failed"
    for field in ("combined_score", "verdict", "link_signs", "checks"):
        assert fine[field] == failed[field], field
    # The only difference is that the missing answer is mentioned
    assert failed["reasons"] == [*fine["reasons"], "We couldn't find out when the site was registered."]


def test_a_failed_lookup_does_not_quote_the_answer(user, lookups, logs):
    lookups.whois_error = ValueError("text sent by the server")
    user.scan(url=URL)
    assert "WHOIS lookup failed for news.example" in logs.text and "text sent" not in logs.text
