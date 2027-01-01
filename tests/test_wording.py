"""
The approved words of a result while a list has the link: the title, the main sentence, each list's part, and what
comes when Google's answer ends.  All sites are invented, and nothing leaves this computer.
"""

import json
import re
from pathlib import Path

import pytest

from backend.known_lists import on_a_list
from backend.known_lists import wording as of_google
from backend.known_lists.cert import fetch, list_file
from backend.known_lists.cert import wording as of_cert
from tests.cert_help import ago, cert_folder, write_list  # noqa: F401
from tests.conftest import FakeClassifier, FakeUrlModel, attach_models, run_sql
from tests.google_help import fake_google, google_app, match_body, person  # noqa: F401
from tests.test_known_lists_pages import check_looks, done, site  # noqa: F401
from tests.test_pages import scan_link

DOCS = (Path(__file__).parent.parent / "docs" / "wording.md").read_text(encoding="utf-8")
CERT, GOOGLE = "shop-pay.example", "news.example"       # the first is on the invented CERT list
TITLE, IN_MESSAGE = "Don't open this link", "Don't open any link in this message"
CERT_LOW = "Our own check didn't catch this, but it's on a warning list, so treat it as dangerous."
GOOGLE_LOW = "Our own check didn't flag this, but it's on a warning list, so it may be dangerous."
WHO = "CERT Polska, a national cyber security team in Poland,"
WRONG = "The list can be wrong or out of date."


def cert(reaches=on_a_list.BROWSER, is_test=False):
    return {"state": "match", "is_test": is_test, "reaches": reaches}


google = cert


def words(google_says, cert_says, own=on_a_list.NOTHING, **more):
    found = on_a_list.guidance_on_lists(google_says, cert_says, own, **more)
    assert found["code"] == "ON_A_LIST" and found["steps"] == []
    return found["title"], found["text"]


# --- The sentences ---------------------------------------------------------------------------------

@pytest.mark.parametrize("own, of_cert_, of_google_", [
    ("nothing", CERT_LOW, GOOGLE_LOW),
    ("found", "Our own check also found warning signs, and it's on a warning list, so treat it as dangerous.",
     "Our own check also found warning signs, and it's on a warning list, so it may be dangerous."),
    ("incomplete", "It's on a warning list, so treat it as dangerous. Our own check wasn't complete.",
     "It's on a warning list, so it may be dangerous. Our own check wasn't complete."),
    ("unknown", "It's on a warning list, so treat it as dangerous.", "It's on a warning list, so it may be dangerous.")])
def test_each_result_of_our_own(own, of_cert_, of_google_):
    assert words(None, cert(), own) == words(google(), cert(), own) == (TITLE, of_cert_)
    assert words(google(), None, own) == (TITLE, of_google_)
    assert of_cert_ in DOCS and of_google_ in DOCS


def test_what_our_own_result_was():
    for verdict, because, is_partial, expected in (
            ("LOW_RISK", None, False, "nothing"), ("LOW_RISK", None, True, "incomplete"), ("HIGH_RISK", None, True, "found"),
            ("MEDIUM_RISK", "signs", False, "found"), ("MEDIUM_RISK", "score", True, "found"),
            ("MEDIUM_RISK", "unchecked_links", True, "incomplete"), ("MEDIUM_RISK", None, False, "unknown")):
        assert on_a_list.own_result(verdict, because, is_partial) == expected


def test_a_message_and_another_place():
    assert words(None, cert("message")) == (
        IN_MESSAGE, "Our own check didn't catch this, but a link in it is on a warning list, so treat the message as dangerous.")
    assert words(None, cert("other")) == (
        TITLE, "Our own check didn't catch this, but a site it can open is on a warning list, so treat it as dangerous.")
    assert words(google("other"), None) == (
        TITLE, "Our own check didn't flag this, but a site it can open is on a warning list, so it may be dangerous.")


def test_known_phishing_comes_first():
    assert words(google(), None, is_known_phishing=True) == (
        TITLE, "It's known phishing, and it's also on a warning list. Don't type in any details either.")
    assert words(None, cert("message"), is_known_phishing=True, has_message=True) == (
        IN_MESSAGE, "The link you entered is known phishing, and a link in the message is on a warning list. "
                    "Don't reply or share any details either.")
    # It is real, so an invented list must not turn it into a test
    assert words(None, cert(is_test=True), is_known_phishing=True) == (
        TITLE, "It's known phishing. Don't type in any details either.")


def test_a_real_list_decides_before_an_invented_one():
    assert words(google(), cert(is_test=True)) == (TITLE, GOOGLE_LOW)
    assert words(google(is_test=True), cert("other"))[1].endswith("so treat it as dangerous.")
    for both in ((google(is_test=True), cert(is_test=True)), (None, cert(is_test=True)), (google(is_test=True), None)):
        assert words(*both) == ("Test: don't open this link",
                                "This is a test result. Our own check didn't catch this, but it's on an invented test list.")


@pytest.mark.parametrize("own", ["nothing", "found", "incomplete", "unknown"])
def test_strong_words_only_for_a_place_that_cert_has(own):
    """If Google has the place that a browser opens, CERT's sentence is never used for it."""
    for place in (None, "browser", "other", "message"):
        text = words(google("browser"), cert(place) if place else None, own)[1]
        assert ("treat it as dangerous" in text) == (place == "browser"), place


def every_text():
    for own in ("nothing", "found", "incomplete", "unknown"):
        for is_test in (False, True):
            for place in ("browser", "other", "message"):
                for known in (False, True):
                    for pair in ((None, cert(place, is_test)), (google(place, is_test), None)):
                        yield from words(*pair, own, is_known_phishing=known)
    for is_test in (False, True):
        for more in ({}, {"instead_of": "b.example"}, {"has_other": True}, {"in_message": True, "others": 2}):
            for entry in ("a.b.example", "b.example"):
                found = of_cert.match("a.b.example", entry, ago(), is_test, **more)
                yield from (found["text"], found["title"])
                assert WRONG in found["text"]
        for sites in ((None, None), ("a.example", None), (None, "b.example"), ("a.example", "b.example")):
            found = of_google.warning(["SOCIAL_ENGINEERING"], is_test, "", 1, *sites)
            yield found["text"]
            assert is_test or WRONG in found["text"] and "possibly unsafe" in found["text"]


def test_words_that_never_stand_in_a_list_result():
    for text in every_text():
        assert not re.search(r"\b(confirm\w*|verified|safe|reported|certain\w*|definitely|guarantee\w*)\b", text, re.I), text


# --- Two addresses in one link -----------------------------------------------------------------------

@pytest.fixture
def running(google_app, cert_folder, monkeypatch, request):  # noqa: F811
    """The real wording of both lists, with invented entries only."""
    monkeypatch.setattr(fetch, "is_installed", lambda folder: True)
    write_list(cert_folder, source=list_file.CERT)
    application = google_app("on", CERT_WARNING_LIST="on", CERT_WARNING_LIST_FOLDER=str(cert_folder))
    attach_models(application, FakeUrlModel(0.12), FakeClassifier(0.1))
    return application


def both_ways(ada, link):
    """The answer of /scan, which has to say the same as the history."""
    answer = ada.scan(link).get_json()
    [row] = ada.history("?limit=1").get_json()["scans"]
    assert row["guidance"] == answer["guidance"]
    assert row["known_lists"]["google"]["after_expiry"] == answer["known_lists"]["google"]["after_expiry"]
    assert "reaches" not in json.dumps([answer, row])
    return answer


def end_googles_answer(ada):
    run_sql("UPDATE known_list_matches SET expires_at = now() - interval '1 second'")
    return ada.history("?limit=1").get_json()["scans"][0]


def test_google_has_what_a_browser_opens(running, person, fake_google):  # noqa: F811
    fake_google.by_address[f"https://{GOOGLE}/"] = match_body()
    ada = person(running)
    answer = both_ways(ada, f"https://{GOOGLE}\\@{CERT}/login")
    lists = answer["known_lists"]
    assert (answer["guidance"]["title"], answer["guidance"]["text"]) == (TITLE, GOOGLE_LOW)
    assert lists["google"]["text"].endswith(f"{WRONG} This is about {GOOGLE}, which is what a browser opens.")
    assert lists["cert"]["text"].startswith(
        f"{WHO} lists a site that this link can open. Some programs open {CERT} instead of {GOOGLE}. {CERT} is in our copy from ")
    # From then on only CERT's place is left
    after = lists["google"]["after_expiry"]
    assert after["verdict"] == "HIGH_RISK" and after["guidance"]["text"] == (
        "Our own check didn't catch this, but a site it can open is on a warning list, so treat it as dangerous.")
    row = end_googles_answer(ada)
    assert row["risk_level"] == "HIGH_RISK" and row["guidance"] == after["guidance"]


def test_cert_has_what_a_browser_opens(running, person, fake_google):  # noqa: F811
    fake_google.by_address[f"https://{GOOGLE}/login"] = match_body()
    ada = person(running)
    answer = both_ways(ada, f"https://{CERT}\\@{GOOGLE}/login")
    lists = answer["known_lists"]
    assert (answer["guidance"]["title"], answer["guidance"]["text"]) == (TITLE, CERT_LOW)
    assert lists["cert"]["text"].startswith(f"{WHO} lists the site that a browser opens with this link. {CERT} is in our copy from ")
    assert lists["google"]["text"].endswith(
        f"{WRONG} This is about {GOOGLE}, which some programs open instead of what a browser opens.")
    assert lists["google"]["after_expiry"]["guidance"] == answer["guidance"] == end_googles_answer(ada)["guidance"]


# --- When Google's answer ends ------------------------------------------------------------------------

@pytest.mark.parametrize("score, level, title", [
    (0.12, "LOW_RISK", None), (0.5, "MEDIUM_RISK", "Be careful with this link"), (0.9, "HIGH_RISK", None)])
def test_our_own_words_return_in_the_api(running, person, fake_google, score, level, title):  # noqa: F811
    running.config["XGB_MODEL"].score = score
    ada = person(running)
    plain = ada.scan("https://other.example/today").get_json()
    fake_google.body = match_body()
    answer = both_ways(ada, "https://news.example/today")
    after = answer["known_lists"]["google"]["after_expiry"]
    assert answer["verdict"] == "HIGH_RISK" and answer["guidance"]["code"] == "ON_A_LIST"
    assert (after["verdict"], after["guidance"]) == (level, plain["guidance"]) and after["text"] == of_google.ENDED
    assert (after["guidance"] or {}).get("title") == title
    row = end_googles_answer(ada)
    assert (row["risk_level"], row["guidance"]) == (level, after["guidance"])


def shown(page):
    return {"title": page.inner_text("h1"), "level": page.inner_text("#verdict-lead .badge"),
            "text": page.inner_text("#verdict-lead .advice"), "steps": page.locator(".steps li").count()}


@pytest.mark.parametrize("link, score, before, after", [
    (f"https://{GOOGLE}/today", 0.5, GOOGLE_LOW.replace("didn't flag this, but", "also found warning signs, and"),
     {"title": "Be careful with this link", "level": "Medium risk", "steps": 2,
      "text": "It has some warning signs, but we can't tell if it's genuine. Don't sign in or pay through it."}),
    (f"https://{CERT}/login", 0.12, CERT_LOW, {"title": TITLE, "level": "High risk", "steps": 0, "text": CERT_LOW}),
    (f"https://{GOOGLE}\\@{CERT}/login", 0.12, GOOGLE_LOW,
     {"title": TITLE, "level": "High risk", "steps": 0,
      "text": "Our own check didn't catch this, but a site it can open is on a warning list, so treat it as dangerous."})],
    ids=["Google only", "both", "two addresses"])
def test_every_open_page_changes_at_that_moment(running, person, open_page, fake_google, link, score, before, after):  # noqa: F811
    running.config["XGB_MODEL"].score = score
    fake_google.by_address = {f"https://{GOOGLE}/today": match_body(seconds=10), f"https://{CERT}/login": match_body(seconds=10),
                              f"https://{GOOGLE}/": match_body(seconds=10)}
    ada = person(running)
    page = open_page("/check", account=ada, width=390)
    scan_link(page, link)
    page.wait_for_selector(".google-warning")
    details = open_page("/privacy", account=ada, width=390)
    details.evaluate("([name, scan]) => sessionStorage.setItem(name, scan)", page.evaluate(
        "Object.entries(sessionStorage).find(([name]) => name.includes('last_result'))"))
    details.goto(details.url.replace("/privacy", "/result"))
    scans = open_page("/history", account=ada, width=390)
    scans.wait_for_selector(".row")
    for each in (page, details):
        assert shown(each) == {"title": TITLE, "level": "High risk", "text": before, "steps": 0}
        assert each.locator(".google-warning").count() == 1
    for each in (page, details):
        each.wait_for_selector(".google-warning", state="detached", timeout=12_000)
        assert shown(each) == after
        assert "Advisory" not in each.inner_text("main") and of_google.ENDED in each.inner_text("main")
        check_looks(each)
    scans.wait_for_timeout(300)
    assert scans.inner_text(".row .row__badges") == after["level"].split()[0] and "Advisory" not in scans.inner_text("main")
    scans.click(".row")
    done(scans)
    assert shown(scans) == after


# --- What people see first -----------------------------------------------------------------------------

LONG = f"https://accounts.security-check.customer-service.very-long-name-of-a-shop.signin.{CERT}/login"


@pytest.mark.parametrize("width, height", [(320, 568), (390, 844), (1280, 900)])
@pytest.mark.parametrize("link", [f"https://{CERT}/login", LONG, f"https://{GOOGLE}/today"], ids=["CERT", "long name", "careful"])
def test_the_order_on_every_screen(running, person, open_page, width, height, link):  # noqa: F811
    running.config["XGB_MODEL"].score = 0.5
    page = open_page("/check", account=person(running), width=width, height=height)
    scan_link(page, link)
    done(page)
    page.evaluate("scrollTo(0, 0)")
    top = {name: page.locator(selector).first.bounding_box() for name, selector in {
        "title": "h1", "label": "#verdict-lead .badge", "sentence": "#verdict-lead .advice", "site": "#verdict-link strong",
        "rest": "#summary"}.items()}
    order = [top[name]["y"] for name in ("title", "label", "sentence", "site", "rest")]
    assert order == sorted(order)
    # The same order for screen readers, which hear the title, the label, the sentence and the address as one
    assert page.eval_on_selector_all("#verdict > *", "nodes => nodes.map(node => node.id)") == [
        "verdict-title", "verdict-lead", "verdict-link", "verdict-text"]
    assert page.get_attribute("#verdict", "aria-live") == "polite" and page.get_attribute("#verdict", "aria-atomic") == "true"
    if height > 600:
        assert top["sentence"]["y"] < height
    if CERT in link:
        text = page.inner_text("#summary")
        assert text.startswith("Why") and WRONG in text and text.index(WRONG) < text.index("See every check")
    check_looks(page)


def test_the_choice_about_google_with_the_keyboard(running, person, open_page, fake_google):  # noqa: F811
    page = open_page("/check", account=person(running, choice=None), width=390)
    page.fill("#url-input", f"https://{GOOGLE}/today")
    page.keyboard.press("Enter")
    page.wait_for_selector("#google-question:not([hidden])")
    names = []
    for _ in range(3):
        page.keyboard.press("Tab")
        names.append(page.evaluate("document.activeElement.textContent"))
    assert names == ["What Google gets", "Add Google's list", "Tabbas only"]
    page.keyboard.press("Enter")
    done(page)
    assert not fake_google.asked and page.get_by_role("checkbox", name="Add Google's list to my checks").count() == 1


# --- Invented results, and the docs --------------------------------------------------------------------

def test_the_docs_have_the_same_words():
    from backend.api import guidance
    from backend.url_extractor import link_notes

    main = (Path(__file__).parent.parent / "frontend/static/js/main.js").read_text(encoding="utf-8")
    for text in (guidance.NOT_SURE, guidance.NOT_SURE_MESSAGE, guidance.NOT_CHECKED, guidance.LOW_HIDDEN, link_notes.LOW_LOOKALIKE,
                 link_notes.LOW_PLACE, WHO, of_cert.NOT_TOGETHER, WRONG, TITLE, IN_MESSAGE, of_google.ENDED):
        assert text in DOCS.replace("\n  ", " "), text
    for text in ("We found no strong warning signs", "Don't rely on this result", "Look closely at the name of this site",
                 "Reviewed, no phishing found", "Don't reply to this message", "The warning list counts more here than our review."):
        assert text in DOCS and text in main, text
