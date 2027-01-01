"""The CERT Polska Warning List in the app: which links match, what is said, the history, the switch and the numbers."""

import json
import time
from datetime import timedelta
from pathlib import Path

import pytest

from backend.known_lists import upkeep
from backend.known_lists.cert import check as cert_check
from backend.known_lists.cert import held_back, links, list_file, reader, switch, wording
from backend.known_lists.cert.switch import Switch, read_switch
from tests.cert_help import ENTRIES, TABLE, ago, as_bytes, cert_app, cert_folder, cert_of, many, write_list  # noqa: F401
from tests.conftest import FakeClassifier, FakeUrlModel, attach_models, count_rows, run_sql
from tests.google_help import check_of, counts, fake_google, google_app, match_body, person  # noqa: F401

LISTED, FREE = "https://shop-pay.example/login", "https://news.example/today"
LABEL = "Test result, not from CERT Polska"


def reader_of(application):
    return cert_check.of(application).reader


def scan(account, url=None, message=None):
    body = {name: value for name, value in (("url", url), ("message", message)) if value}
    return account.api_post("scan", body)


# --- Which links match --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def names():
    found = {name if name.isascii() else name.encode("idna").decode() for name in ENTRIES}
    assert reader._keep_usable(found) == 2                      # netlify.app and home.pl
    return found


@pytest.mark.parametrize("row", TABLE["links"], ids=lambda row: row["link"])
def test_the_table(names, row):
    sites = links.sites_of(row["link"])
    found = [(site.host, entry, site.instead_of) for site in sites if (entry := reader.entry_for(names, site.host))]
    assert found == ([(row["site"], row["entry"], row["instead_of"])] if row["entry"] else [])
    assert bool(sites) == (row.get("state") != "not_checked")


def test_the_table_through_the_api(cert_app, person):  # noqa: F811
    from backend.extensions import limiter

    application = cert_app()
    ada = person(application)
    for row in TABLE["links"]:
        limiter.reset()
        answer = scan(ada, url=row["link"]).get_json()
        if "known_lists" not in answer:
            continue                                            # our own check refuses an email address
        cert = answer["known_lists"]["cert"]
        assert cert["state"] == ("match" if row["entry"] else row.get("state", "no_match")), row["link"]
        assert (cert["site"], cert["entry"]) == (row["site"], row["entry"])
        assert answer["verdict"] == "HIGH_RISK" if row["entry"] else answer["verdict"] == answer["own_verdict"]


@pytest.mark.parametrize("message, entry", [
    ("Pay at https://shop-pay.example/x today", "shop-pay.example"), ("Pay at hxxps://shop-pay[.]example/x", "shop-pay.example"),
    ('<a href="https://shop-pay.example/x">www.news.example</a>', "shop-pay.example"),
    (r"See https://paypal.com\@shop-pay.example", "shop-pay.example"), ("See https://www.shop-pay.example.", "shop-pay.example"),
    ("See https://news.example/ now", None), ("Hello, no link here", None), ("Write to ada@shop-pay.example", None)])
def test_links_in_a_message(names, message, entry):
    found = [reader.entry_for(names, site.host) for site in links.sites_in(message)]
    assert next(filter(None, found), None) == entry


@pytest.mark.parametrize("name, why", [
    ("com.pl", "ending"), ("github.io", "ending"), ("homesklep.pl", "ending"), ("netlify.app", "ending"),
    ("www.netlify.app", "shared"), ("home.pl", "shared"), ("www.home.pl", "shared"), ("bit.ly", "shared"),
    ("docs.google.com", "shared"), ("tiiny.site", "shared"), ("gt.tc", "shared"), ("paypal.com", "company"),
    ("www.allegro.pl", "company"), ("login.mbank.pl", "company"),
    ("serwer123456.home.pl", None), ("ada-shop.netlify.app", None), ("login.weebly.com", None), ("ada.gt.tc", None),
    ("shop-pay.example", None), ("mbank-login.example", None)])
def test_what_is_held_back(name, why):
    assert (held_back.why_held_back(name) is None) == (why is None), held_back.why_held_back(name)


@pytest.mark.parametrize("name, why", [
    ("my.canva.site", "shared"), ("canva.site", "shared"), ("www.my.canva.site", "shared"), ("ada-invented.my.canva.site", None),
    ("shop.ada-invented.my.canva.site", None),
    # Endings of the same kind that nobody looked at: here the name in front can be a region or a server
    ("ada-invented.my.canvasite.cn", "ending"), ("eu-west-1.compute.amazonaws.com", "ending")])
def test_a_name_at_canva_is_one_customer(name, why):
    assert held_back.why_held_back(name) == why


def test_a_listed_site_at_canva_through_the_api(cert_app, person):  # noqa: F811
    """One customer's entry counts for that customer alone.  The name of the service counts for nobody."""
    ada = person(cert_app(names=["ada-invented.my.canva.site", "my.canva.site"]))
    for host, entry in (("ada-invented.my.canva.site", "ada-invented.my.canva.site"), ("ben-invented.my.canva.site", None), ("my.canva.site", None)):
        cert = cert_of(scan(ada, url=f"https://{host}/menu"))
        assert (cert["state"], cert.get("entry")) == (("match", entry) if entry else ("no_match", None)), host


def test_every_reviewed_service():
    """Each one has an official page, gives its customers names of their own, and was missing."""
    found = json.loads(Path(held_back.__file__).with_name("shared_services.json").read_text(encoding="utf-8"))["services"]
    domains = [domain for service in found for domain in service["domains"]]
    assert len(domains) == len(set(domains)) and all(service["page"].startswith("https://") for service in found)
    # Here the customers have their names one step further down
    domains.remove("hosting.ovh.net")
    assert held_back.why_held_back("hosting.ovh.net") == "shared" and held_back.why_held_back("cluster021.hosting.ovh.net") == "ending"
    assert held_back.why_held_back("ada-invented.cluster021.hosting.ovh.net") is None
    for domain in domains:
        assert held_back.why_held_back(domain) == held_back.why_held_back(f"www.{domain}") == "shared"
        assert held_back.why_held_back(f"ada-invented.{domain}") is None
        assert held_back._SUFFIXES.extract_str(domain, include_psl_private_domains=True).domain, domain
        assert held_back._place(domain) == (None, False), domain


# --- What is said -----------------------------------------------------------------------------------

REAL = {"text": "About the list", "url": "https://cert.pl/en/warning-list/"}
WHEN = ago().replace(year=2027, month=1, day=1, hour=14, minute=5)


def test_the_words():
    match = wording.match("shop-pay.example", "shop-pay.example", WHEN, False)
    assert match["title"] == "CERT Polska Warning List" and match["link"] == REAL
    assert match["text"] == ("CERT Polska, a national cyber security team in Poland, lists this site. "
                             "shop-pay.example is in our copy from 1 January 2027, 14:05 UTC. The list can be wrong or out of date.")
    assert match["small_print"] == "Tabbas isn't connected with or endorsed by CERT Polska." and match["label"] is None
    above = wording.match("ben.host.example", "host.example", WHEN, False)
    assert above["text"] == (
        "CERT Polska, a national cyber security team in Poland, lists host.example, and ben.host.example is part of it. "
        "This is from our copy of 1 January 2027, 14:05 UTC. The list can be wrong or out of date.")
    inside = wording.match("ben.host.example", "host.example", WHEN, False, in_message=True, others=2)
    assert inside["text"] == (
        "CERT Polska, a national cyber security team in Poland, lists a site that this message links to. ben.host.example is part of "
        "host.example, which is in our copy from 1 January 2027, 14:05 UTC. The list can be wrong or out of date. "
        "2 more sites in this message are on it too.")
    other = wording.match("shop-pay.example", "shop-pay.example", WHEN, False, instead_of="paypal.com")
    assert other["text"] == (
        "CERT Polska, a national cyber security team in Poland, lists a site that this link can open. Some programs open "
        "shop-pay.example instead of paypal.com. shop-pay.example is in our copy from 1 January 2027, 14:05 UTC. "
        "The list can be wrong or out of date.")
    first = wording.match("shop-pay.example", "shop-pay.example", WHEN, False, has_other=True)
    assert "lists the site that a browser opens with this link. shop-pay.example is in our copy" in first["text"]
    says = lambda result: result["text"]  # noqa: E731
    assert says(wording.no_match(WHEN, False)) == (
        "Not found in our copy of the CERT Polska Warning List. That doesn't show that the link is safe.")
    assert says(wording.no_match(WHEN, False, True)) == (
        "Not in our copy of the CERT Polska Warning List now. We don't save whether it was before, and this doesn't show that the link is safe.")
    assert says(wording.unavailable("too-old", False)) == (
        "Our copy of the CERT Polska Warning List is too old, so we didn't use it. That says nothing about the link.")
    assert says(wording.unavailable("missing", False)) == (
        "We have no usable copy of the CERT Polska Warning List right now. That says nothing about the link.")


def every_result(is_test):
    yield from (wording.match("a.example", "a.example", WHEN, is_test), wording.match("b.a.example", "a.example", WHEN, is_test),
                wording.match("a.example", "a.example", WHEN, is_test, instead_of="b.example", in_message=True, others=1),
                wording.no_match(WHEN, is_test), wording.no_match(WHEN, is_test, True), wording.no_link(is_test),
                *(wording.unavailable(reason, is_test) for reason in ("too-old", "missing", "failed")))


def test_invented_entries_never_look_real():
    fields = {frozenset(result) for is_test in (True, False) for result in every_result(is_test)}
    assert len(fields) == 1
    for result in every_result(True):
        assert result["label"] == LABEL and result["link"] is None and result["small_print"] is None and result["is_test"]
        assert "CERT" not in json.dumps({**result, "label": None})
        assert result["title"] is None or result["title"].startswith("Test: ")
    for result in every_result(False):
        assert result["label"] is None and not result["is_test"]
        assert result["state"] == "match" or result["title"] is None and result["link"] is None


# --- The API ------------------------------------------------------------------------------------------

def test_a_match_changes_only_what_is_shown(cert_app, person):  # noqa: F811
    application = cert_app()
    ada = person(application)
    for score, own in ((0.1, "LOW_RISK"), (0.5, "MEDIUM_RISK"), (0.9, "HIGH_RISK")):
        application.config["XGB_MODEL"].score = score
        answer = scan(ada, url=LISTED).get_json()
        assert answer["verdict"] == "HIGH_RISK" and answer["own_verdict"] == own and answer["guidance"]["code"] == "ON_A_LIST"
        assert answer["combined_score"] == pytest.approx(score)
        assert "Low risk does not prove that something is safe." not in answer["notices"]
        assert answer["known_lists"].keys() == {"cert"} and answer["known_lists"]["cert"]["label"] == LABEL
    saved = run_sql("SELECT combined_score, verdict FROM scan_records ORDER BY id")
    assert [(round(row["combined_score"], 1), row["verdict"]) for row in saved] == [
        (0.1, "legitimate"), (0.5, "legitimate"), (0.9, "phishing")]


def test_the_admin_counts_our_own_levels(cert_app, person, admin):  # noqa: F811
    application = cert_app()
    ada = person(application)
    for score in (0.1, 0.1, 0.5, 0.9):
        application.config["XGB_MODEL"].score = score
        assert scan(ada, url=LISTED).get_json()["verdict"] == "HIGH_RISK"
    from backend.community_db.db_connector import get_db
    from admin.lookups import overview

    with get_db() as session:
        assert overview(session, 7)["totals"] == {"total": 4, "low": 2, "medium": 1, "high": 1}


def test_everybody_gets_it(cert_app, user):  # noqa: F811
    """Also with a token."""
    application = cert_app()
    answer = application.test_client().post("/api/v1/scan", json={"url": LISTED}, headers=user.headers)
    assert answer.get_json()["verdict"] == "HIGH_RISK" and cert_of(answer)["entry"] == "shop-pay.example"


def test_a_message_and_both(cert_app, person):  # noqa: F811
    application = cert_app()
    attach_models(application, FakeUrlModel(0.1), FakeClassifier(0.1))
    ada = person(application)
    answer = scan(ada, message=f"Pay at {LISTED} or https://a.host.example or {FREE}").get_json()
    cert = answer["known_lists"]["cert"]
    assert answer["verdict"] == "HIGH_RISK" and answer["guidance"]["title"] == "Test: don't open any link in this message"
    assert cert["entry"] == "shop-pay.example" and "1 more site in this message is on it too." in cert["text"]
    assert scan(ada, url=FREE, message=f"Pay at {LISTED}").get_json()["guidance"]["title"] == "Test: don't open any link in this message"
    assert scan(ada, url=LISTED, message="Pay there").get_json()["guidance"]["title"] == "Test: don't open this link"
    assert cert_of(scan(ada, message="Pay me tomorrow")) | {"reaches": None} == wording.no_link(True)


@pytest.mark.parametrize("names, age, reason", [(ENTRIES, {"hours": 25}, "too-old"), (ENTRIES, {"hours": -1}, "too-old"), (None, None, "missing")])
def test_no_usable_list(cert_app, person, names, age, reason):  # noqa: F811
    ada = person(cert_app(names=names, age=age))
    answer = scan(ada, url=LISTED).get_json()
    cert = answer["known_lists"]["cert"]
    assert (cert["state"], cert["reason"]) == ("unavailable", reason) and "That says nothing about the link." in cert["text"]
    assert answer["verdict"] == answer["own_verdict"] and counts() == {reason: 1}


NOT_DONE = "The scan could not be completed: no trained model was able to analyse this input. This is not a sign that it is safe."


def without_our_check(application):
    attach_models(application, FakeUrlModel(RuntimeError("no model")), None)


@pytest.mark.parametrize("sent, asked, title, start", [
    ({"url": LISTED}, ["url"], "Don't open this link", "It's on a warning list, so treat it as dangerous."),
    ({"message": f"Pay at {LISTED}"}, ["message"], "Don't open any link in this message",
     "A link in this message is on a warning list, so treat the message as dangerous."),
    ({"url": LISTED, "message": "Hello"}, ["url", "message"], "Don't open this link", "It's on a warning list, so treat it as dangerous.")])
def test_our_own_check_cannot_run_but_the_list_has_it(cert_app, person, sent, asked, title, start):  # noqa: F811
    """Still 503 with all that was there before.  The warning is added, without a verdict or a score, and nothing is saved."""
    application = cert_app("on")
    ada = person(application)
    without_our_check(application)
    answer = scan(ada, **sent)
    body = answer.get_json()
    assert answer.status_code == 503 and set(body) == {"error", "details", "guidance", "known_lists"}
    assert body["error"] == NOT_DONE and body["details"] == {"checks_requested": asked, "checks_failed": asked}
    assert body["guidance"] == {"code": "ON_A_LIST", "title": title, "steps": [],
                                "text": f"{start} Our own check didn't run, so there is no score."}
    assert set(body["known_lists"]) == {"cert"} and body["known_lists"]["cert"]["state"] == "match"
    assert "reaches" not in body["known_lists"]["cert"]
    assert count_rows("scan_records") == 0


def test_our_own_check_cannot_run_with_invented_entries(cert_app, person):  # noqa: F811
    application = cert_app()
    ada = person(application)
    without_our_check(application)
    assert scan(ada, url=LISTED).get_json()["guidance"]["text"] == (
        "This is a test result. It's on an invented test list. Our own check didn't run, so there is no score.")


@pytest.mark.parametrize("names, age", [(ENTRIES, {"hours": 1}), (ENTRIES, {"hours": 25}), (None, None)])
def test_our_own_check_cannot_run_and_no_list_has_it(cert_app, person, names, age):  # noqa: F811
    """Byte for byte the answer of before: no match, a list that is too old, and no list."""
    application = cert_app(names=names, age=age)
    ada = person(application)
    without_our_check(application)
    link = FREE if age == {"hours": 1} else LISTED
    with_list = scan(ada, url=link)
    application.extensions["cert_list"] = (Switch(), None)
    without = scan(ada, url=link)
    assert (with_list.status_code, with_list.data) == (without.status_code, without.data)
    assert without.status_code == 503 and without.get_json() == {
        "error": NOT_DONE, "details": {"checks_requested": ["url"], "checks_failed": ["url"]}}


def test_somebody_who_was_paused_meanwhile_gets_no_warning(cert_app, person, monkeypatch):  # noqa: F811
    from backend.api import routes

    application = cert_app()
    ada = person(application)
    without_our_check(application)
    monkeypatch.setattr(routes, "is_paused_now", lambda session, user_id: True)
    answer = scan(ada, url=LISTED)
    assert answer.status_code == 403 and "known_lists" not in answer.get_json()


@pytest.mark.parametrize("broken", ["sites_of", "entry_for", "usable", "count"])
def test_a_mistake_in_it_never_stops_a_check(cert_app, person, monkeypatch, broken):  # noqa: F811
    application = cert_app()
    ada = person(application)

    def fail(*arguments, **named):
        raise RuntimeError("broken")

    target = {"sites_of": (links, "sites_of"), "entry_for": (cert_check, "entry_for"),
              "usable": (reader.Reader, "usable"), "count": (cert_check.tables, "count")}[broken]
    monkeypatch.setattr(*target, fail)
    answer = scan(ada, url=LISTED)
    assert answer.status_code == 200
    assert cert_of(answer)["state"] == ("match" if broken == "count" else "unavailable")
    if broken != "usable":
        assert ada.history().status_code == 200


# --- Corrections and Google ---------------------------------------------------------------------------

def test_a_review_does_not_hide_it(cert_app, person):  # noqa: F811
    application = cert_app()
    ada = person(application)
    run_sql("INSERT INTO site_corrections (kind, host, expires_at) VALUES ('reviewed', 'shop-pay.example', now() + interval '9 days'),"
            " ('phishing', 'a.host.example', NULL)")
    answer = scan(ada, url="https://shop-pay.example/").get_json()
    assert answer["correction"]["kind"] == "reviewed" and answer["verdict"] == "HIGH_RISK"
    assert scan(ada, url="https://a.host.example/").get_json()["correction"]["kind"] == "phishing"
    assert [row["risk_level"] for row in ada.history().get_json()["scans"]] == ["HIGH_RISK", "HIGH_RISK"]


def test_high_risk_stays_when_googles_match_ends(cert_folder, google_app, person, fake_google):  # noqa: F811
    write_list(cert_folder)
    application = google_app(CERT_WARNING_LIST="stand-in", CERT_WARNING_LIST_FOLDER=str(cert_folder))
    application.config["XGB_MODEL"].score = 0.1
    fake_google.body = match_body()
    ada = person(application)
    for link, verdict in ((LISTED, "HIGH_RISK"), (FREE, "LOW_RISK")):
        answer = scan(ada, url=link).get_json()
        assert answer["known_lists"]["google"]["state"] == "match" and answer["verdict"] == "HIGH_RISK"
        after = answer["known_lists"]["google"]["after_expiry"]
        assert after["verdict"] == verdict
        assert (after["guidance"] or {}).get("title") == ("Test: don't open this link" if link == LISTED else None)
    rows = {row["url_scanned"]: row for row in ada.history().get_json()["scans"]}
    assert rows[LISTED]["known_lists"]["google"]["after_expiry"]["verdict"] == "HIGH_RISK"
    assert rows[FREE]["known_lists"]["google"]["after_expiry"]["verdict"] == "LOW_RISK"
    run_sql("UPDATE known_list_matches SET expires_at = now()")
    rows = {row["url_scanned"]: row for row in ada.history().get_json()["scans"]}
    assert rows[LISTED]["risk_level"] == "HIGH_RISK" and rows[FREE]["risk_level"] == "LOW_RISK"
    assert rows[LISTED]["known_lists"]["google"]["state"] == "not_saved"


@pytest.mark.parametrize("cert, google, cert_works, google_works", [
    ("nonsense", "stand-in", False, True), ("stand-in", "nonsense", True, False), ("stand-in", "stand-in", True, True)])
def test_a_mistake_in_one_list_leaves_the_other(google_app, cert_folder, cert, google, cert_works, google_works):  # noqa: F811
    write_list(cert_folder)
    application = google_app(google, CERT_WARNING_LIST=cert, CERT_WARNING_LIST_FOLDER=str(cert_folder))
    assert bool(cert_check.of(application)) == cert_works and bool(check_of(application)) == google_works


@pytest.mark.parametrize("broken", ["cert", "google"])
def test_one_list_that_crashes_leaves_the_other(google_app, cert_folder, monkeypatch, broken):  # noqa: F811
    from backend.known_lists import check

    write_list(cert_folder)

    def fail(*arguments):
        raise RuntimeError("broken")

    monkeypatch.setattr(cert_check if broken == "cert" else check, "Check", fail)
    application = google_app("stand-in", CERT_WARNING_LIST="stand-in", CERT_WARNING_LIST_FOLDER=str(cert_folder))
    assert bool(cert_check.of(application)) == (broken == "google") and bool(check_of(application)) == (broken == "cert")


# --- The history -----------------------------------------------------------------------------------------

def test_the_history_looks_again(cert_app, cert_folder, person):  # noqa: F811
    application = cert_app()
    application.config["XGB_MODEL"].score = 0.1
    ada = person(application)
    scan(ada, url=LISTED)
    scan(ada, url=FREE)
    write_list(cert_folder, ["news.example", "other.example"])
    reader_of(application).refresh()
    new, old = ada.history().get_json()["scans"]
    assert new["risk_level"] == "HIGH_RISK" and new["guidance"]["code"] == "ON_A_LIST"
    assert new["known_lists"]["cert"]["note"] == f"{wording.AGAIN} On the list now. We don't know whether it was when you checked."
    assert old["risk_level"] == "LOW_RISK" and old["known_lists"]["cert"]["state"] == "no_match"
    assert "We don't save whether it was before, and this doesn't show that the link is safe." in old["known_lists"]["cert"]["text"]
    assert old["known_lists"]["cert"]["note"] == wording.AGAIN
    assert counts() == {"match": 1}                     # opening the history counts nothing


def test_a_saved_message_is_cut(cert_app, person):  # noqa: F811
    application = cert_app()
    attach_models(application, FakeUrlModel(0.1), FakeClassifier(0.1))
    ada = person(application)
    start = f"Pay at {LISTED} now. "
    late = "x " * 495 + "https://shop-pay.example.safe.example/"         # cut right behind shop-pay.example
    late = late[:1000 - len("https://shop-pay.example")][:976] + "https://shop-pay.example.safe.example/"
    assert late[:1000].endswith("https://shop-pay.example")
    for message, state in ((start, "match"), (start + "y " * 600, "match"), (late, "not_checked")):
        scan(ada, message=message)
        row = ada.history().get_json()["scans"][0]
        assert row["known_lists"]["cert"]["state"] == state, message[-60:]
        assert (wording.SHORTENED in row["known_lists"]["cert"]["note"]) == (len(message) >= 1000)
    assert cert_of(scan(ada, message=late))["state"] == "no_match"      # the whole message, when it is checked


# --- The copy in memory ------------------------------------------------------------------------------------

def test_a_new_list_without_a_restart(cert_app, cert_folder, person):  # noqa: F811
    application = cert_app()
    ada, found = person(application), reader_of(application)
    first = found.loaded
    found.refresh()
    assert found.loaded is first                        # the same file is not read again
    write_list(cert_folder, ["news.example"])
    assert cert_of(scan(ada, url=LISTED))["state"] == "match"
    found.refresh()
    assert cert_of(scan(ada, url=LISTED))["state"] == "no_match" and cert_of(scan(ada, url=FREE))["state"] == "match"


@pytest.mark.parametrize("what", ["nonsense", "cut", "gone", "shortcut", "real", "old", "future"])
def test_a_bad_new_file_leaves_the_good_copy(cert_app, cert_folder, what):  # noqa: F811
    application = cert_app()
    found, path = reader_of(application), cert_folder / "list.txt"
    good = path.read_bytes()
    if what == "nonsense":
        path.write_bytes(b"nonsense")
    elif what == "cut":
        path.write_bytes(good[:-5])
    elif what == "gone":
        path.unlink()
    elif what == "shortcut":
        path.rename(cert_folder / "other.txt")
        path.symlink_to(cert_folder / "other.txt")
    else:
        write_list(cert_folder, ["other.example"], "cert" if what == "real" else "invented",
                   **({} if what == "real" else {"hours": 30 if what == "old" else -30}))
    for _ in range(2):
        found.refresh()
        assert "shop-pay.example" in found.usable().names
        assert found.problem() == {"gone": "missing", "real": "wrong-list", "old": "too-old", "future": "too-old"}.get(what, "bad-file")
    path.unlink(missing_ok=True)
    write_list(cert_folder, ["good.example"])
    found.refresh()
    assert found.usable().names == {"good.example"} and found.problem() is None


def test_a_copy_ends_after_a_day(cert_app, monkeypatch):  # noqa: F811
    found = reader_of(cert_app(age={"hours": 23, "minutes": 59}))
    real, clock = time.time, time.monotonic
    assert found.usable()
    monkeypatch.setattr(reader.time, "time", lambda: real() + 120)
    assert found.usable() is None and found.problem() == "too-old"
    monkeypatch.setattr(reader.time, "time", lambda: real() - 3600)         # a clock that is turned back
    assert found.usable()
    monkeypatch.setattr(reader.time, "monotonic", lambda: clock() + 120)
    assert found.usable() is None


# --- The switch -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mode, folder, live, problem", [
    ("", "", False, None), ("off", "/x", True, None), ("maybe", "/x", False, "bad-mode"), ("stand-in", "/x", True, "stand-in-live"),
    ("on", "/x", False, "needs-job"), ("on", "/x", True, "needs-job"), ("on", "x/y", True, "bad-folder"), ("stand-in", "", False, "bad-folder"), ("stand-in", "x/y", False, "bad-folder")])
def test_what_turns_it_off(mode, folder, live, problem):
    assert read_switch({"CERT_WARNING_LIST": mode, "CERT_WARNING_LIST_FOLDER": folder}, live) == Switch(problem=problem)


def test_on_needs_a_folder_of_the_job_that_the_site_cannot_write(cert_folder, monkeypatch):  # noqa: F811
    """On a real server it belongs to the user tabbas-cert.  Here that user is invented."""
    env = {"CERT_WARNING_LIST": "on", "CERT_WARNING_LIST_FOLDER": str(cert_folder)}
    assert read_switch(env, True).problem == "needs-job"                    # there is no such user
    monkeypatch.setattr(switch.fetch, "_user_id", lambda: cert_folder.stat().st_uid)
    assert read_switch(env, True).problem == "needs-job"                    # we could write there
    cert_folder.chmod(0o555)
    try:
        assert read_switch(env, True) == Switch("on", None, str(cert_folder))
        monkeypatch.setattr(switch.fetch, "_user_id", lambda: cert_folder.stat().st_uid + 1)
        assert read_switch(env, True).problem == "needs-job"
    finally:
        cert_folder.chmod(0o755)


def test_a_folder_in_use():
    assert read_switch({"CERT_WARNING_LIST": " Stand-In ", "CERT_WARNING_LIST_FOLDER": "/x"}, False) == Switch("stand-in", None, "/x")


def test_on_never_uses_invented_entries(make_app, cert_folder, monkeypatch, person):  # noqa: F811
    monkeypatch.setattr(switch.fetch, "is_installed", lambda folder: True)
    write_list(cert_folder)
    application = make_app(CERT_WARNING_LIST="on", CERT_WARNING_LIST_FOLDER=str(cert_folder))
    assert reader_of(application).loaded is None and reader_of(application).problem() == "wrong-list"
    assert cert_of(scan(person(application), url=LISTED))["state"] == "unavailable"


def test_nothing_while_it_is_off(app, account):
    assert cert_check.of(app) is None
    assert "known_lists" not in account.scan(url=LISTED).get_json()
    assert "known_lists" not in account.history().get_json()["scans"][0]
    for page in ("/privacy", "/check", "/"):
        assert "CERT" not in account.client.get(page).get_data(as_text=True)
    assert count_rows("known_list_counts") == 0


def test_the_privacy_page(cert_app):  # noqa: F811
    text = cert_app().test_client().get("/privacy").get_data(as_text=True)
    assert "The CERT Polska Warning List" in text and "test version" in text and "isn't connected with or endorsed by CERT Polska" in text


def test_the_logs_have_no_entry(cert_app, person, logs):  # noqa: F811
    ada = person(cert_app())
    scan(ada, message=f"Pay at {LISTED}")
    assert "shop-pay" not in logs.text


# --- For the admin site ---------------------------------------------------------------------------------------------

def overview(admin):
    from tests.test_known_lists_admin import overview as text_of

    return text_of(admin)


def test_one_line_while_it_is_off(admin, app):
    text = overview(admin)
    assert text.count("CERT") == 1 and "CERT list: off" in text
    cert_check.write_state(Switch(), None)
    upkeep.run_once(upkeep.Switch(), None)
    assert overview(admin) == text


@pytest.mark.parametrize("problem", ["needs-job", "stand-in-live", "bad-mode", "bad-folder", "broken"])
def test_it_says_what_is_wrong_with_the_settings(admin, problem):
    cert_check.write_state(Switch(problem=problem), None)
    text = overview(admin)
    assert "CERT list: off. " in text and "Something is wrong" not in text
    assert problem != "needs-job" or "The CERT list needs its download job, which runs only on a server." in text


def test_every_problem_has_words():
    page = (Path(__file__).parent.parent / "admin/templates/overview.html").read_text()
    assert all(f'"{problem}": "' in page.split("CERT_PROBLEMS = {")[1].split("}")[0] for problem in switch.PROBLEMS)


def test_the_numbers(cert_app, cert_folder, person, admin):  # noqa: F811
    application = cert_app()
    check = cert_check.of(application)
    ada = person(application)
    scan(ada, url=LISTED)
    cert_check.write_state(check.switch, check)
    text = overview(admin)
    assert "CERT list: test version with invented entries" in text and "Names in use 7" in text and "Names held back 2" in text
    assert "Checks with a match 1" in text and "shop-pay" not in text
    status = {"refused": {"before": 9, "now": 4, "gone": 6, "added": 1, "day_gone": 7, "day_added": "many"}}
    (cert_folder / "status.json").write_text(json.dumps(status))
    cert_check.write_state(check.switch, check)
    text = overview(admin)
    assert "A new list was refused because too much changed." in text
    assert "had 9 names before and 4 in the refused one: 6 gone and 1 new. Since about a day ago: 7 gone and 0 new." in text
    for nonsense in ("[]", "{", '{"refused": 5}', "[" * 9000):
        (cert_folder / "status.json").write_text(nonsense)
        cert_check.write_state(check.switch, check)
    assert "was refused" not in overview(admin)


def test_the_thread_looks_and_writes(cert_app, cert_folder, monkeypatch):  # noqa: F811
    application = cert_app()
    monkeypatch.setattr(cert_check, "EVERY_SECONDS", 0.05)
    thread = cert_check.start_upkeep(application)
    try:
        write_list(cert_folder, ["new.example"])
        end = time.monotonic() + 10
        while time.monotonic() < end and "new.example" not in reader_of(application).loaded.names:
            time.sleep(0.05)
        assert reader_of(application).loaded.names == {"new.example"}
        while time.monotonic() < end and not run_sql("SELECT * FROM known_list_state WHERE list = 'cert'"):
            time.sleep(0.05)
    finally:
        cert_check.stop()
        thread.join(5)
    [row] = run_sql("SELECT state, problem, monthly_limit FROM known_list_state WHERE list = 'cert'")
    assert row == {"state": "stand-in", "problem": None, "monthly_limit": 0}


def test_a_download_reaches_the_answer(cert_app, cert_folder, person, fake_google):  # noqa: F811
    """From the file that the downloader writes to what a person sees, with invented names only."""
    now = ago(hours=1)
    list_file.install(str(cert_folder), as_bytes([*many(10_000), "shop-pay.example"]), list_file.CERT, now)
    application = cert_app("on", names=None)
    cert = cert_of(scan(person(application), url=LISTED))
    assert cert["state"] == "match" and cert["label"] is None and cert["link"] == REAL
    assert cert["list_from"] == now.replace(microsecond=0).isoformat() and now - ago(hours=1) < timedelta(seconds=1)
