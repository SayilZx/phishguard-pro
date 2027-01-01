"""The CERT Polska Warning List in a real browser, on small and large screens.  Nothing leaves this computer."""

import pytest

from backend.known_lists.cert import wording
from tests.cert_help import cert_app, cert_folder, write_list  # noqa: F401
from tests.conftest import FakeClassifier, FakeUrlModel, attach_models, run_sql
from tests.google_help import fake_google, google_app, match_body, person  # noqa: F401
from tests.test_known_lists_pages import check_looks, done, site  # noqa: F401
from tests.test_pages import scan_link

LISTED, FREE = "https://shop-pay.example/login", "https://news.example/today"
LABEL = "Test result, not from CERT Polska"
SIZES = pytest.mark.parametrize("width", [320, 390, 1280])


@pytest.fixture
def running(cert_app, request):  # noqa: F811
    arguments = getattr(request, "param", {})
    application = cert_app(**arguments)
    attach_models(application, FakeUrlModel(0.12), FakeClassifier(0.1))
    return application


def running_with(**arguments):
    return pytest.mark.parametrize("running", [arguments], indirect=True)


def title_of(page):
    return page.inner_text("#verdict-title")


def details(page):
    page.click("text=See every check")
    page.wait_for_selector(".checks")


@SIZES
def test_a_match(running, person, open_page, width):  # noqa: F811
    page = open_page("/check", account=person(running), width=width)
    scan_link(page, LISTED)
    done(page)
    assert title_of(page) == "Test: don't open this link"
    box = page.inner_text(".cert-warning--test")
    assert LABEL in box and "Our invented test list has this site. shop-pay.example is in that list, dated" in box and "The list can be wrong" in box
    assert page.inner_text("#verdict-lead") == (
        "High risk\n\nThis is a test result. Our own check didn't catch this, but it's on an invented test list.")
    assert "0.12" not in page.inner_text("main") and "no strong warning signs" not in page.inner_text("#verdict")
    page.wait_for_selector(".recent__row")
    assert LABEL in page.inner_text(".recent__row")
    check_looks(page, "result")
    details(page)
    assert title_of(page) == "Test: don't open this link" and page.locator(".cert-warning--test").count() == 1
    assert "The warning list decides the risk label at the top." in page.inner_text("main")
    check_looks(page, "details")
    page.click("text=Your scans")
    page.wait_for_selector(".row")
    assert LABEL in page.inner_text(".row") and page.inner_text(".row .row__badges") == "High"
    assert page.inner_text("#history-title") == "Your only scan wasn't high risk"       # a test result doesn't count
    check_looks(page, "scans")
    page.click(".row")
    done(page)
    assert wording.AGAIN in page.inner_text(".cert-warning--test")


@running_with(mode="on")
@SIZES
def test_the_real_wording(running, person, open_page, width):  # noqa: F811
    page = open_page("/check", account=person(running), width=width)
    scan_link(page, "https://ben.host.example/login")
    done(page)
    assert title_of(page) == "Don't open this link"
    box = page.inner_text(".cert-warning")
    assert "lists host.example, and ben.host.example is part of it. This is from our copy of" in box
    assert "Tabbas isn't connected with or endorsed by CERT Polska." in box and "Test" not in box
    link = page.locator(".cert-link a")
    assert link.get_attribute("href") == "https://cert.pl/en/warning-list/" and link.get_attribute("rel") == "noopener noreferrer"
    page.wait_for_selector(".recent__row")
    assert "CERT Polska Warning List" in page.inner_text(".recent__row")
    check_looks(page)


def test_no_match_only_in_the_details(running, person, open_page):  # noqa: F811
    page = open_page("/check", account=person(running))
    scan_link(page, FREE)
    done(page)
    page.wait_for_selector(".recent__row")
    assert "test list" not in page.inner_text("main") and page.locator(".cert-line").count() == 0
    details(page)
    assert "Not found in our invented test list. That doesn't show that the link is safe." in page.inner_text("main")
    check_looks(page)


@pytest.mark.parametrize("running, text", [
    ({"age": {"hours": 25}}, "Our invented test list is too old, so we didn't use it. That says nothing about the link."),
    ({"names": None}, "We have no usable test list right now. That says nothing about the link.")], indirect=["running"])
def test_no_usable_list(running, person, open_page, text):  # noqa: F811
    page = open_page("/check", account=person(running), width=390)
    scan_link(page, LISTED)
    done(page)
    assert text in page.inner_text("#summary") and "High risk" not in page.inner_text("#verdict")
    check_looks(page)
    details(page)
    assert text in page.inner_text("main")


def test_a_message(running, person, open_page):  # noqa: F811
    page = open_page("/check", account=person(running), width=390)
    page.wait_for_selector('.kinds__option[data-kind="message"]:not([disabled])')
    page.click('.kinds__option[data-kind="message"]')
    page.fill("#message-input", f"Hello Ada, please pay at {LISTED} today.")
    page.click("#scan-submit")
    done(page)
    assert title_of(page) == "Test: don't open any link in this message"
    assert "a link in it is on an invented test list" in page.inner_text("#verdict-lead")
    check_looks(page)


def test_corrections_and_the_list(running, person, open_page):  # noqa: F811
    run_sql("INSERT INTO site_corrections (kind, host, expires_at) VALUES ('reviewed', 'shop-pay.example', now() + interval '9 days'),"
            " ('phishing', 'a.host.example', NULL)")
    page = open_page("/check", account=person(running), width=390)
    scan_link(page, "https://shop-pay.example/")
    done(page)
    assert title_of(page) == "Test: don't open this link" and "High risk" in page.inner_text("#verdict")
    order = page.eval_on_selector_all("#summary > *", "nodes => nodes.map(node => node.className)")
    assert order.index("cert-warning cert-warning--test") < order.index("correction correction--reviewed")
    check_looks(page, "reviewed")
    scan_link(page, "https://a.host.example/")
    page.wait_for_selector("#verdict-title:text-is(\"Don't open this link\")")
    assert page.locator("#summary .cert-warning").count() == 1


@running_with(mode="on")
@SIZES
def test_our_own_check_cannot_run(running, person, open_page, width):  # noqa: F811
    """A listed link gets the warning without a score.  Any other link gets the answer of before."""
    attach_models(running, FakeUrlModel(RuntimeError("no model")), None)
    page = open_page("/check", account=person(running), width=width)
    scan_link(page, LISTED)
    page.wait_for_selector("#verdict-title:text-is(\"Don't open this link\")")
    assert page.inner_text("#verdict-lead") == (
        "High risk\n\nIt's on a warning list, so treat it as dangerous. Our own check didn't run, so there is no score.")
    assert "shop-pay.example" in page.inner_text("#verdict-link")
    text = page.inner_text("#summary")
    assert "CERT Polska, a national cyber security team in Poland, lists this site." in text
    assert "This result wasn't saved. Try again later for our own check." in text
    assert "See every check" not in text and not page.is_visible("#noticed") and not page.is_visible("#limits")
    check_looks(page)
    page.fill("#url-input", FREE)
    page.click("#scan-submit")
    page.wait_for_selector('#verdict-title:has-text("This couldn\'t be finished")')
    text = page.inner_text("#verdict")
    assert "no trained model was able to analyse this input. This is not a sign that it is safe." in text
    assert "warning list" not in text and not page.is_visible("#summary")


# --- Together with Google ------------------------------------------------------------------------------

@pytest.fixture
def both(google_app, cert_folder, fake_google):  # noqa: F811
    write_list(cert_folder)
    application = google_app("on", CERT_WARNING_LIST="stand-in", CERT_WARNING_LIST_FOLDER=str(cert_folder))
    application.config["XGB_MODEL"].score = 0.12
    fake_google.body = match_body(seconds=12)
    return application


class TestBoth:
    @pytest.fixture
    def running(self, both):
        return both

    @pytest.mark.parametrize("width", [390, 1280])
    def test_high_risk_stays_when_googles_part_ends(self, running, person, open_page, width):  # noqa: F811
        page = open_page("/check", account=person(running), width=width)
        scan_link(page, LISTED)
        done(page)
        assert title_of(page) == "Don't open this link"             # the real list decides
        assert page.locator("#summary .cert-warning").count() == page.locator("#summary .google-warning").count() == 1
        assert "Advisory provided by Google" in page.inner_text(".google-warning")
        assert "Google" not in page.inner_text(".cert-warning")
        page.wait_for_selector(".recent__row")
        assert "Google" not in page.inner_text(".recent__row") and LABEL in page.inner_text(".recent__row")
        check_looks(page)
        page.wait_for_selector(".google-warning", state="detached", timeout=20_000)
        text = page.inner_text("main")
        assert "High risk" in text and page.locator("#summary .cert-warning").count() == 1 and "Advisory" not in text
        assert title_of(page) == "Test: don't open this link" and "on an invented test list" in text
        details(page)
        text = page.inner_text("main")
        assert "High risk" in text and page.locator(".cert-warning").count() == 1 and "Advisory" not in text
        page.click("text=Your scans")
        page.wait_for_selector(".row")
        assert page.inner_text(".row .row__badges") == "High" and "Advisory" not in page.inner_text("main")

    def test_details_and_history_left_open(self, running, person, open_page, fake_google):  # noqa: F811
        """The same while those two pages are open when Google's part ends."""
        ada = person(running)
        page = open_page("/check", account=ada)
        scan_link(page, LISTED)
        done(page)
        details(page)
        assert page.locator(".google-warning").count() == 1
        scans = open_page("/history", account=ada)
        scans.wait_for_selector(".row")
        page.wait_for_selector(".google-warning", state="detached", timeout=20_000)
        assert "High risk" in page.inner_text("main") and page.locator(".cert-warning").count() == 1
        scans.wait_for_timeout(500)
        assert scans.inner_text(".row .row__badges") == "High" and "Advisory" not in scans.inner_text("main")


def test_a_page_without_googles_script_keeps_the_list(running, person, open_page):  # noqa: F811
    page = open_page("/check", account=person(running))
    page.wait_for_load_state("networkidle")
    shown = page.evaluate("""() => {
      const google = { state: 'match', after_expiry: { verdict: 'HIGH_RISK', guidance: null } };
      const now = currentOf({ verdict: 'HIGH_RISK', known_lists: { google, cert: { state: 'match' } } });
      return [now.verdict, Object.keys(now.known_lists)];
    }""")
    assert shown == ["HIGH_RISK", ["cert"]]
