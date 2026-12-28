"""
The link that waits on the check page while somebody signs in, in a real browser.  It must
stay in its tab, start nothing by itself and be gone when it should be.
"""

import json
import re

import pytest

from tests.accounts_help import BEN
from tests.conftest import GOOD_PASSWORD, FakeUrlModel, attach_models, code_in, count_rows, mails_to, run_sql
from tests.test_account_pages import browse, press, sign_up  # noqa: F401
from tests.test_pages import CONTRAST, LAYOUT, scan_link

LINK = "https://kept.example/a?b=1#c"
MARK = "kept.example"
NOTE = "We kept the link you typed. Press Check link when you're ready."
STORED = "sessionStorage.getItem('tabbas_kept_link')"
HOUR = 60 * 60 * 1000


@pytest.fixture(autouse=True)
def model(app):
    attach_models(app, FakeUrlModel(0.1))


def kept(page):
    saved = json.loads(page.evaluate(STORED) or "null")
    return saved and saved["link"]


def go(page, selector):
    with page.expect_navigation():
        page.click(selector)


def nav(name):
    return f".site-nav a:text-is('{name}')"


def sign_in(page, account, password=None):
    page.fill("#email", account.email)
    page.fill("#password", password or account.password)
    press(page, "Sign in")


def plant(page, link=LINK, age=0):
    page.evaluate("([link, age]) => sessionStorage.setItem('tabbas_kept_link', JSON.stringify({link, time: Date.now() - age}))",
                  [link, age])


def open_check(page):
    page.goto(page.site + "/check")
    return page.input_value("#url-input")


@pytest.fixture
def watched(browse):  # noqa: F811
    """Opens a page and records every address, header, body and console line of its context."""
    seen = []

    def open_it(path, **options):
        page = browse("/privacy", **options)

        def record(request):
            seen.append((request.method, request.url, request.post_data or "", json.dumps(request.headers)))

        page.context.on("request", record)
        page.context.on("console", lambda message: seen.append(("CONSOLE", "", message.text, "")))
        page.goto(page.site + path)
        return page

    open_it.seen = seen
    return open_it


# --- The ways that keep it ---------------------------------------------------

@pytest.mark.parametrize("width", [375, 1280])
@pytest.mark.parametrize("key", [None, "Enter"])
def test_from_the_front_page_through_a_wrong_password_to_the_check(account, watched, width, key):
    page = watched("/", width=width)
    page.fill("#reader-input", LINK)
    if key:
        page.focus(nav("Sign in"))
        with page.expect_navigation():
            page.keyboard.press(key)
    else:
        go(page, nav("Sign in"))
    assert kept(page) == LINK
    sign_in(page, account, "a wrong long password")
    assert page.inner_text("#form-error") and kept(page) == LINK
    sign_in(page, account)
    assert page.url == page.site + "/check"
    page.wait_for_load_state("networkidle")
    assert page.input_value("#url-input") == LINK
    assert page.inner_text("#kept-note") == NOTE
    assert "kept-note" in page.get_attribute("#url-input", "aria-describedby")
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []

    # Up to here it never left the tab, and nothing was checked
    assert not [entry for entry in watched.seen if MARK in "".join(entry)]
    assert MARK not in str(page.context.cookies())
    assert page.evaluate("JSON.stringify({...localStorage})") == "{}"
    assert count_rows("scan_records") == 0

    page.focus("#url-input")
    page.keyboard.press("Enter")
    page.wait_for_selector("#summary:not([hidden])")
    assert page.locator("#kept-note").is_hidden()
    assert kept(page) is None and page.input_value("#url-input") == ""
    [scan] = [entry for entry in watched.seen if MARK in "".join(entry)]
    assert scan[:2] == ("POST", page.site + "/api/v1/scan")
    assert open_check(page) == ""


def test_it_survives_signing_up_and_confirming_in_another_tab(browse):  # noqa: F811
    page = browse("/")
    page.fill("#reader-input", LINK)
    go(page, nav("Create an account"))
    sign_up(page)
    assert page.locator("#kept-line").inner_text() == (
        "The link you typed is waiting in this tab. After you've confirmed, come back here and open Check.")
    assert page.evaluate(LAYOUT) == []

    other = page.context.new_page()
    other.site = page.site
    other.goto(f"{page.site}/confirm-email#{code_in(mails_to('grace@example.com')[0])}")
    other.fill("#password", GOOD_PASSWORD)
    press(other, "Confirm and sign in")
    assert other.input_value("#url-input") == "" and kept(other) is None     # it stays in its own tab
    go(page, "#kept-line a")
    assert page.input_value("#url-input") == LINK


def test_no_line_about_a_link_without_one(browse):  # noqa: F811
    page = browse("/sign-up")
    sign_up(page)
    assert page.locator("#kept-line").is_hidden()


@pytest.mark.parametrize("path", ["/sign-in", "/sign-up", "/forgot-password", "/resend-confirmation",
                                  "/confirm-email", "/privacy", "/"])
def test_it_survives_the_pages_on_the_way(browse, path):  # noqa: F811
    page = browse("/privacy")
    plant(page)
    page.goto(page.site + path)
    page.wait_for_load_state("networkidle")
    assert kept(page) == LINK


@pytest.mark.parametrize("name", ["Check", "Your scans", "Account"])
def test_signed_in_people_find_it_too(account, browse, name):  # noqa: F811
    page = browse("/", account=account)
    page.fill("#reader-input", LINK)
    go(page, nav(name))
    assert open_check(page) == LINK


@pytest.mark.parametrize("status", [401, 403])
def test_session_that_ends_during_a_check(account, browse, status):  # noqa: F811
    page = browse("/check", account=account)
    page.wait_for_load_state("networkidle")
    if status == 401:
        run_sql("DELETE FROM user_sessions")
    else:
        page.route("**/api/v1/scan", lambda route: route.fulfill(status=403, json={"error": "Reload the page."}))
    scan_link(page, LINK)
    assert page.input_value("#url-input") == LINK and kept(page) == LINK
    if status == 401:
        go(page, "#verdict-text a")
        sign_in(page, account)
    else:
        page.reload()
    assert page.input_value("#url-input") == LINK
    assert count_rows("scan_records") == 0


def test_another_person_does_not_get_the_link(account, new_account, browse):  # noqa: F811
    page = browse("/check", account=account)
    page.wait_for_load_state("networkidle")
    ben = new_account(BEN)
    run_sql("DELETE FROM user_sessions")
    scan_link(page, LINK)
    assert kept(page) == LINK
    go(page, "#verdict-text a")
    sign_in(page, ben)
    assert page.input_value("#url-input") == "" and kept(page) is None


@pytest.mark.parametrize("status", [429, 503])
def test_other_refusals_leave_the_text_where_it_is(account, browse, status):  # noqa: F811
    page = browse("/check", account=account)
    page.route("**/api/v1/scan", lambda route: route.fulfill(status=status, json={"error": "busy"}))
    scan_link(page, LINK)
    assert page.input_value("#url-input") == LINK and kept(page) is None


def test_leaving_the_check_page_and_coming_back(account, browse):  # noqa: F811
    page = browse("/check", account=account)
    page.fill("#url-input", LINK)
    go(page, nav("Your scans"))
    go(page, nav("Check"))
    assert page.input_value("#url-input") == LINK
    page.fill("#url-input", "https://second.example/")          # replaced
    assert page.locator("#kept-note").is_hidden()
    go(page, nav("Account"))
    assert kept(page) == "https://second.example/"
    assert open_check(page) == "https://second.example/"
    page.fill("#url-input", "")                                 # emptied
    go(page, nav("Account"))
    assert kept(page) is None


def test_emptied_or_replaced_and_left_without_a_click(account, browse):  # noqa: F811
    for text in ("", "https://second.example/"):
        page = browse("/privacy", account=account)
        plant(page)
        assert open_check(page) == LINK
        page.fill("#url-input", text)
        page.goto(page.site + "/account")
        assert kept(page) is None


def test_another_link_was_checked_instead(account, browse):  # noqa: F811
    page = browse("/privacy", account=account)
    plant(page)
    assert open_check(page) == LINK
    scan_link(page, "https://second.example/")
    assert kept(page) is None


def test_saved_scan_is_not_disturbed(account, browse):  # noqa: F811
    number = account.scan("https://old.example/").get_json()["scan_id"]
    page = browse("/privacy", account=account)
    plant(page)
    page.goto(f"{page.site}/check#scan-{number}")
    page.wait_for_selector("#summary:not([hidden])")
    assert page.inner_text("#verdict-link strong") == "old.example"
    assert page.input_value("#url-input") == LINK and page.locator("#kept-note").is_visible()


# --- What is not kept --------------------------------------------------------

def test_our_own_examples_are_not_kept(browse):  # noqa: F811
    for number in range(-1, 3):
        page = browse("/")
        if number >= 0:
            page.click(f"[data-link] >> nth={number}")
        go(page, nav("Sign in"))
        assert page.evaluate(STORED) is None


@pytest.mark.parametrize("text, is_kept", [
    ("", False), ("   ", False), ("https://a.example/" + "a" * 2030, True), ("https://a.example/" + "a" * 2031, False),
    ("https://a.example/" + "é" * 1100, False)])
def test_size(browse, text, is_kept):  # noqa: F811
    page = browse("/")
    plant(page, "https://before.example/")
    page.fill("#reader-input", text)
    go(page, nav("Sign in"))
    assert kept(page) == (text if is_kept else None)            # the older one was replaced


@pytest.mark.parametrize("selector", [".site-footer a:text-is('Privacy')", ".brand"])
def test_other_ways_off_the_front_page_keep_nothing(browse, selector):  # noqa: F811
    page = browse("/")
    page.fill("#reader-input", LINK)
    go(page, selector)
    assert page.evaluate(STORED) is None


@pytest.mark.parametrize("saved", ["nonsense", "[]", "{}", "null", "5", '"text"', '{"link": 5, "time": 5}',
                                   '{"link": "https://kept.example/"}', '{"link": "https://kept.example/", "time": "NOW"}',
                                   '{"link": {"a": 1}, "time": NOW}', '{"link": "", "time": NOW}',
                                   '{"link": "https://kept.example/", "time": null}'])
def test_damaged_storage_breaks_nothing(account, browse, saved):  # noqa: F811
    page = browse("/privacy", account=account)
    page.evaluate("saved => sessionStorage.setItem('tabbas_kept_link', saved.replace('NOW', Date.now()))", saved)
    assert open_check(page) == "" and page.locator("#kept-note").is_hidden()
    assert page.evaluate(STORED) is None
    scan_link(page, "https://news.example/")
    assert page.inner_text("#verdict-link strong") == "news.example"


def test_kept_text_is_never_run(account, browse):  # noqa: F811
    evil = "https://evil.example/<img src=x onerror=window.hacked=1>"
    page = browse("/privacy", account=account)
    plant(page, evil)
    assert open_check(page) == evil
    assert page.evaluate("window.hacked") is None and page.locator("main img").count() == 0


# --- An hour -----------------------------------------------------------------

@pytest.mark.parametrize("age, stays", [(HOUR - 60_000, True), (HOUR + 1, False), (-60_000, False)])
@pytest.mark.parametrize("path", ["/privacy", "/check"])
def test_old_and_future_times_count_as_expired(account, browse, path, age, stays):  # noqa: F811
    page = browse("/privacy", account=account)
    plant(page, age=age)
    page.goto(page.site + path)
    assert kept(page) == (LINK if stays else None)


def test_it_ends_while_a_page_stays_open(account, browse):  # noqa: F811
    page = browse("/privacy", account=account)
    page.clock.install()
    plant(page, age=HOUR - 30 * 60_000)
    assert open_check(page) == LINK
    page.clock.run_for(29 * 60_000)
    assert kept(page) == LINK
    page.clock.run_for(2 * 60_000)
    assert page.evaluate(STORED) is None
    assert page.input_value("#url-input") == LINK                # what is visible stays
    go(page, nav("Account"))
    assert page.evaluate(STORED) is None                         # and does not start a new hour


def test_moving_between_pages_does_not_start_a_new_hour(account, browse):  # noqa: F811
    page = browse("/privacy", account=account)
    plant(page, age=HOUR // 2)
    before = json.loads(page.evaluate(STORED))["time"]
    assert open_check(page) == LINK
    go(page, nav("Account"))
    assert json.loads(page.evaluate(STORED))["time"] == before


# --- Signing out -------------------------------------------------------------

@pytest.mark.parametrize("button", ["Sign out", "Sign out everywhere"])
def test_signing_out_removes_it_in_every_open_tab(account, browse, button):  # noqa: F811
    page = browse("/account", account=account)
    other = page.context.new_page()
    other.goto(page.site + "/privacy")
    plant(page)
    plant(other)
    press(page, button)
    assert page.evaluate(STORED) is None
    other.wait_for_function(f"{STORED} === null")
    page.goto(page.site + "/sign-in")
    sign_in(page, account)
    assert page.input_value("#url-input") == ""


@pytest.mark.parametrize("done", ["account-deleted", "password-reset", "signed-out-everywhere"])
def test_the_page_after_the_end_removes_it(browse, done):  # noqa: F811
    page = browse("/privacy")
    other = page.context.new_page()
    other.goto(page.site + "/privacy")
    plant(page)
    plant(other)
    page.goto(f"{page.site}/sign-in?done={done}")
    assert page.evaluate(STORED) is None
    other.wait_for_function(f"{STORED} === null")


def test_nothing_is_said_to_other_tabs(browse):  # noqa: F811
    page = browse("/privacy")
    other = page.context.new_page()
    other.goto(page.site + "/privacy")
    other.evaluate("""() => { window.heard = [];
        new BroadcastChannel('tabbas_signed_out').onmessage = event => heard.push(event.data); }""")
    plant(page)
    page.evaluate("PhishSession.signOut()")
    other.wait_for_function("heard.length > 0")
    assert other.evaluate("heard") == [None]


# --- Scripts -----------------------------------------------------------------

def test_only_the_tab_storage_is_used():
    from tests.test_frontend_and_docs import script_code

    code = script_code()
    assert re.findall(r"\w+\.setItem\(LINK_KEY", code) == ["sessionStorage.setItem(LINK_KEY"]
    assert not re.search(r"localStorage\.(setItem|\w+ =)|console\.", code)
