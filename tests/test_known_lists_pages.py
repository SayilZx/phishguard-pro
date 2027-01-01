"""
The check against Google's list in a real browser: the question, results, what happens when an
answer ends, and that we read links as the browser does.

Nothing leaves this computer: "on" talks to FakeGoogle, and open_page stops everything else.
"""

import itertools
import json
import re
import threading
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import unquote

import pytest

from backend.known_lists import wording
from backend.known_lists.address import readings
from tests.conftest import run_sql
from tests.google_help import check_of, choose, fake_google, google_app, match_body, person  # noqa: F401
from tests.test_pages import CONTRAST, LAYOUT, scan_link

LINK = "https://shop.example/login"
SIZES = pytest.mark.parametrize("width", [320, 390, 1280])
LABEL = "Test result, not from Google"


@pytest.fixture
def running(google_app, request):  # noqa: F811
    application = google_app(getattr(request, "param", "on"))
    application.config["XGB_MODEL"].score = 0.12
    return application


@pytest.fixture
def site(running):
    """In place of the one in conftest.py, so that open_page opens this app."""
    from werkzeug.serving import make_server

    server = make_server("127.0.0.1", 0, running, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    thread.join()
    server.server_close()


STAND_IN = pytest.mark.parametrize("running", ["stand-in"], indirect=True)


def choice_of(account):
    return run_sql("SELECT google_check FROM users WHERE id = :id", id=account.id)[0]["google_check"]


def done(page):
    page.wait_for_selector("#summary:not([hidden])")


def check_looks(page, where=""):
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == [], where


# --- The question -----------------------------------------------------------------------------

@SIZES
def test_the_question_comes_once_before_the_first_check(running, person, open_page, fake_google, width):  # noqa: F811
    ada = person(running, choice=None)
    page = open_page("/check", account=ada, width=width)
    assert not page.is_visible("#google-question") and not page.is_visible("#google-change")
    page.fill("#url-input", LINK)
    page.click("#scan-submit")
    page.wait_for_selector("#google-question:not([hidden])")
    assert not [url for url in page.requested if url.endswith("/scan")] and not fake_google.asked
    assert page.evaluate("document.activeElement.id") == "google-title"
    text = page.inner_text("#google-question")
    assert "we send Google the site name and ordinary words from the link" in text
    assert "Its list can miss bad sites or list safe ones." in text and "test version" not in text
    check_looks(page, "question")
    yes, no = page.locator("#google-question button").all()
    look = "node => { const s = getComputedStyle(node); return [s.color, s.backgroundColor, s.border, s.fontSize, s.fontWeight] }"
    assert yes.evaluate(look) == no.evaluate(look) and yes.bounding_box()["width"] == no.bounding_box()["width"]
    yes.click()
    done(page)
    assert choice_of(ada) is True and fake_google.addresses == [LINK]
    assert page.is_hidden("#google-question") and page.is_checked("#google-box")
    assert wording.NOTHING in page.inner_text("#summary")
    check_looks(page, "result")
    page.reload()
    scan_link(page, LINK)
    done(page)
    assert page.is_hidden("#google-question") and len(fake_google.asked) == 2


def test_only_tabbas_and_changing_it_later(running, person, open_page, fake_google):  # noqa: F811
    ada = person(running, choice=None)
    page = open_page("/check", account=ada)
    page.fill("#url-input", LINK)
    page.keyboard.press("Enter")
    page.click("#google-question button[value=no]")
    done(page)
    assert choice_of(ada) is False and wording.NOT_CHECKED["not-this-time"] in page.inner_text("#summary")
    assert not page.is_checked("#google-box")
    page.click("text=Add Google's list to my checks")
    page.wait_for_selector("text=Saved.")
    assert choice_of(ada) is True and not fake_google.asked
    scan_link(page, LINK)
    page.wait_for_selector(f"text={wording.NOTHING}")
    assert len(fake_google.asked) == 1


def test_the_field_can_change_while_the_question_waits(running, person, open_page, fake_google):  # noqa: F811
    page = open_page("/check", account=person(running, choice=None))
    page.fill("#url-input", LINK)
    page.click("#scan-submit")
    page.click("#scan-submit")                      # impatient: still one question and one check
    page.fill("#url-input", "https://other.example/verify")
    page.click("#google-question button[value=yes]")
    done(page)
    assert fake_google.addresses == ["https://other.example/verify"]
    assert len([url for url in page.requested if url.endswith("/scan")]) == 1


@pytest.mark.parametrize("button", ["yes", "no"])
def test_a_choice_that_is_not_saved_does_not_stop_the_check(running, person, open_page, fake_google, button):  # noqa: F811
    ada = person(running, choice=None)
    page = open_page("/check", account=ada)
    page.route("**/google-check", lambda route: route.fulfill(status=503, json={"error": "no"}))
    page.fill("#url-input", LINK)
    page.click("#scan-submit")
    page.click(f"#google-question button[value={button}]")
    done(page)
    assert "Your choice wasn't saved, so this link was checked without Google." in page.inner_text("#summary")
    assert choice_of(ada) is None and not fake_google.asked
    check_looks(page)


def test_a_no_that_is_not_saved_counts_on_this_page(running, person, open_page, fake_google):  # noqa: F811
    ada = person(running)
    page = open_page("/check", account=ada)
    page.route("**/google-check", lambda route: route.abort())
    page.click("text=Add Google's list to my checks")
    page.wait_for_selector("text=Your choice wasn't saved. Until it is")
    scan_link(page, LINK)
    done(page)
    assert choice_of(ada) is True and not fake_google.asked and not page.is_checked("#google-box")


def test_without_an_answer_about_the_choice_nobody_is_asked(running, person, open_page, fake_google, monkeypatch):  # noqa: F811
    from backend.known_lists import check

    ada = person(running)
    monkeypatch.setattr(check, "read_choice", lambda user_id: 1 / 0)
    page = open_page("/check", account=ada)
    scan_link(page, LINK)
    done(page)
    assert page.is_hidden("#google-question") and page.is_hidden("#google-change") and not fake_google.asked


# --- Results --------------------------------------------------------------------------------------

@pytest.mark.parametrize("width, kind, title", [
    *((width, "SOCIAL_ENGINEERING", "Suspected deceptive site") for width in (320, 390, 1280)),
    (390, "MALWARE", "Suspected harmful site"), (390, "UNWANTED_SOFTWARE", "This site may contain harmful programs")])
def test_a_match_with_the_real_wording(running, person, open_page, fake_google, width, kind, title):  # noqa: F811
    fake_google.body = match_body(kind)
    page = open_page("/check", account=person(running), width=width)
    scan_link(page, LINK)
    done(page)
    assert page.inner_text("h1") == "Don't open this link" and page.inner_text("#verdict .badge") == "High risk"
    summary = page.inner_text("#summary")
    assert title in summary and "possibly unsafe" in summary and "The list can be wrong or out of date." in summary
    assert page.inner_text("#verdict-lead .advice") == (
        "Our own check didn't flag this, but it's on a warning list, so it may be dangerous.")
    assert "dangerous." in page.inner_text("#verdict") and "0.12" not in page.inner_text("main") and LABEL not in summary
    links = page.evaluate("[...document.querySelectorAll('.google-links a')].map(a => [a.textContent, a.href, a.target, a.rel])")
    assert links[0] == ["Advisory provided by Google", "https://docs.cloud.google.com/web-risk/docs/advisory", "_blank",
                        "noopener noreferrer"] and len(links) == (3 if kind == "SOCIAL_ENGINEERING" else 2)
    check_looks(page, "result")
    page.wait_for_selector(".recent__row")
    assert "Advisory provided by Google" in page.inner_text("#recent")
    page.click("text=See every check")
    page.wait_for_selector(".checks")
    assert page.inner_text("h1") == "Don't open this link" and title in page.inner_text("main") and "Advisory provided by Google" in page.inner_text("main")
    check_looks(page, "details")
    page.click("text=Your scans")
    page.wait_for_selector(".row")
    assert "High" in page.inner_text(".row")
    check_looks(page, "history")


@STAND_IN
@SIZES
def test_the_stand_in_says_so_everywhere(running, person, open_page, width):  # noqa: F811
    ada = person(running, choice=None)
    page = open_page("/check", account=ada, width=width)
    page.fill("#url-input", "https://deceptive.example/login")
    page.click("#scan-submit")
    page.wait_for_selector("#google-question:not([hidden])")
    assert "Nothing is sent to Google" in page.inner_text("#google-question")
    check_looks(page, "question")
    page.click("#google-question button[value=yes]")
    done(page)
    page.wait_for_selector(".recent__row")
    assert page.inner_text("h1") == "Test: don't open this link" and LABEL in page.inner_text("#summary") and LABEL in page.inner_text("#recent")
    check_looks(page, "result")
    places = [page.inner_text("main")]
    page.click("text=See every check")
    page.wait_for_selector(".checks")
    places.append(page.inner_text("main"))
    check_looks(page, "details")
    page.click("text=Your scans")
    page.wait_for_selector(".row")
    places.append(page.inner_text("main"))
    check_looks(page, "history")
    for place in places:
        assert LABEL in place and "Advisory" not in place and "Google lists" not in place
    page = open_page("/privacy#google", width=width)
    assert "This is a test version. Nothing is sent to Google." in page.inner_text("#google")
    check_looks(page, "privacy")
    page = open_page("/check", account=ada, width=width)
    scan_link(page, "https://slow.example/login")
    done(page)
    assert LABEL in page.inner_text("#summary") and wording.TEST["slow"] in page.inner_text("#summary")


@pytest.mark.parametrize("how, text", [("slow", wording.SLOW), ("failed", wording.FAILED)])
def test_no_answer_is_told_and_is_no_finding(running, person, open_page, fake_google, how, text):  # noqa: F811
    fake_google.wait, fake_google.status = (3, 200) if how == "slow" else (0, 500)
    page = open_page("/check", account=person(running))
    page.set_default_timeout(9000)
    scan_link(page, LINK)
    done(page)
    assert text in page.inner_text("#summary") and page.inner_text("h1") == "We found no strong warning signs"
    assert "Partial" not in page.inner_text("#summary")


# --- When an answer ends ---------------------------------------------------------------------------

def test_a_warning_goes_when_its_answer_ends(running, person, open_page, fake_google):  # noqa: F811
    """On an open page, on every page, and out of the browser's own memory."""
    fake_google.body = match_body(seconds=6)
    ada = person(running)
    page = open_page("/check", account=ada)
    scan_link(page, LINK)
    page.wait_for_selector(".google-warning")
    history = open_page("/history", account=ada)
    history.wait_for_selector("text=Advisory provided by Google")
    page.wait_for_selector(".google-warning", state="detached", timeout=8000)
    history.wait_for_selector(".row__source", state="detached", timeout=8000)
    assert page.inner_text("h1") == "We found no strong warning signs" and page.inner_text("#verdict .badge") == "Low risk"
    assert wording.ENDED in page.inner_text("#summary") and "Advisory" not in page.inner_text("main")
    assert page.inner_text("#recent .badge") == "Low" and history.inner_text(".row .badge") == "Low"
    assert "SOCIAL" not in page.evaluate("JSON.stringify({...sessionStorage})")
    page.click("text=See every check")
    page.wait_for_selector(".checks")
    assert "Advisory" not in page.inner_text("main") and wording.ENDED in page.inner_text("main")


def test_a_kept_result_after_the_check_was_switched_off(running, person, open_page, fake_google):  # noqa: F811
    fake_google.body = match_body()
    page = open_page("/check", account=person(running))
    scan_link(page, LINK)
    page.wait_for_selector(".google-warning")
    running.jinja_env.globals["google_check"] = None            # the pages of a site where it is off
    page.click("text=See every check")
    page.wait_for_selector(".checks")
    text = page.inner_text("main")
    assert "oogle" not in text and page.inner_text("h1") == "We found no strong warning signs" and "Low risk" in text


def test_a_clock_that_was_turned_back_shows_nothing_old(running, person, open_page, fake_google):  # noqa: F811
    fake_google.body = match_body()
    page = open_page("/check", account=person(running))
    scan_link(page, LINK)
    page.wait_for_selector(".google-warning")
    assert page.evaluate("""() => { const scan = {...PhishSession.readResult(), google_began: Date.now() + 9e6};
        return PhishGoogle.current(scan).known_lists.google.state }""") == "ended"


# --- We read links as the browser does ----------------------------------------------------------------

def battery():
    hosts = ["evil.example", "shop.example:8443", "192.168.1.20", "[2606:4700:4700::1111]", "münchen.example"]
    between = ["\\@", "\\\\@", "/\\@", "\\/@", "/@", "@", "%40", "%5C@", "\\%40", "?@", "#@", "\\login@", "\\@ada@", ":80\\@", "\\?@", "\\#@"]
    ends = ["", "/login", "\\login", "/login/a@b/verify", "?x=@c", "/a/../login"]
    for first, middle, second, end in itertools.product(hosts, between, hosts[:3], ends):
        yield f"https://{first}{middle}{second.replace('evil', 'paypal')}{end}"
    for start in ("https:\\\\", "https:/", "https:", "HTTPS://", "https:///", " https://", "https://ada@", "https://ada:pw@", "ht\ttps://"):
        for middle in between[:8]:
            yield f"{start}evil.example{middle}paypal.com/login"


def test_the_first_reading_is_what_a_browser_opens(open_page):
    """Chrome's own new URL() against ours.  It only reads the text: nothing is opened or looked up."""
    cases = json.loads((Path(__file__).parent / "google_links.json").read_text(encoding="utf-8"))["links"]
    links = [case["link"] for case in cases if re.match(r"https?:", case["link"])] + list(battery())
    page = open_page("/privacy")
    parsed = page.evaluate("""links => links.map(link => { try { const url = new URL(link);
        return [url.hostname.replace(/^\\[|\\]$/g, ''), url.pathname] } catch { return null } })""", links)
    compared, sent, both, different = 0, 0, 0, []
    for link, browser in zip(links, parsed):
        if browser is None:
            continue                # the browser opens nothing for it
        found = readings(link)
        compared += 1
        both += len(found) == 2
        host, path = browser
        # One IPv6 address can be written in several ways
        if found[0].site != host and not (":" in host and ip_address(found[0].site) == ip_address(host)):
            different.append((link, host, found[0].site))
        if found[0].address:
            sent += 1
            kept = [part for part in found[0].address.split("/")[3:] if part]
            opened = [part for part in unquote(unquote(path)).split("/") if part]
            if opened[:len(kept)] != kept:
                different.append((link, path, kept))
    print(f"{len(links)} links, {compared} that a browser can open, {sent} sent, {both} with two readings")
    assert compared > 1000 and sent > 300 and both > 300
    assert not different, different[:12]
