"""
The waiting dots and the page for too many page loads, in a real browser.
"""

import re
import threading

import pytest

from tests.conftest import FakeClassifier, FakeEncoder, FakeUrlModel, attach_models

LINK = "https://news.example/"
SLOW = "Still checking. Looking up the site's public records can take a few seconds."
SIZES = pytest.mark.parametrize("width", [390, 1280])
MOTION = pytest.mark.parametrize("motion", ["no-preference", "reduce"])


def hold(page, path):
    """Catch the requests to an API path; each waits until the test answers it."""
    held = []
    page.route(f"**/api/v1/{path}*", held.append)
    return held


def wait_until(page, condition):
    for _ in range(100):
        if condition():
            return
        page.wait_for_timeout(50)
    pytest.fail("This did not happen within 5 seconds")


def start_scan(page):
    """Press the button and return the held request."""
    page.wait_for_load_state("networkidle")
    held = hold(page, "scan")
    page.fill("#url-input", LINK)
    page.click("#scan-submit")
    wait_until(page, lambda: held)
    return held


def boxes(page, *selectors):
    return [page.locator(selector).bounding_box() for selector in selectors]


def moving_dots(page, place):
    return page.locator(place).evaluate("""node => [...node.querySelectorAll('.dots-wait > span')]
        .flatMap(dot => dot.getAnimations()).filter(animation => animation.playState === 'running').length""")


# --- While a link is checked -------------------------------------------------

@SIZES
@MOTION
def test_dots_show_at_once_without_moving_the_page(user, open_page, width, motion):
    page = open_page("/check", token=user.token, width=width, reduced_motion=motion)
    page.wait_for_load_state("networkidle")
    places = ("#scan-submit", "#url-input", "#verdict", ".site-footer")
    page.fill("#url-input", LINK)
    before = boxes(page, *places)
    held = hold(page, "scan")
    # Looked at in the same task as the click, before any answer or timer
    at_once = page.evaluate("""() => {
        const button = document.querySelector('#scan-submit');
        button.click();
        return [button.disabled, button.innerText.trim(), button.querySelectorAll('.dots-wait > span').length];
    }""")
    assert at_once == [True, "Checking", 3]
    for _ in range(8):
        assert boxes(page, *places) == before
        page.wait_for_timeout(100)
    assert moving_dots(page, "#scan-submit") == (3 if motion == "no-preference" else 0)
    assert page.locator("#scan-submit .dots-wait").get_attribute("aria-hidden") == "true"
    inside = page.evaluate("""() => {
        const button = document.querySelector('#scan-submit').getBoundingClientRect();
        return [...document.querySelectorAll('#scan-submit .button__wait, #scan-submit .dots-wait span')]
            .map(node => node.getBoundingClientRect())
            .every(box => box.width && box.left >= button.left && box.right <= button.right
                && box.top >= button.top && box.bottom <= button.bottom);
    }""")
    assert inside
    held[0].abort()


def test_dots_rise_one_after_another(user, open_page):
    page = open_page("/check", token=user.token)
    start_scan(page)
    delays = page.locator("#scan-submit .dots-wait > span").evaluate_all(
        "dots => dots.map(dot => dot.getAnimations()[0].effect.getTiming().delay)")
    assert delays[0] < delays[1] < delays[2]
    heights = {tuple(page.locator("#scan-submit .dots-wait > span").evaluate_all(
        "dots => dots.map(dot => Math.round(dot.getBoundingClientRect().top))")) for _ in range(25)
        if page.wait_for_timeout(40) is None}
    assert len(heights) > 3


JSON_ERROR = {"error": "This is a test."}
ENDINGS = {
    "result": (lambda page, route: route.continue_(), "No strong warning signs"),
    "error": (lambda page, route: route.fulfill(status=500, json=JSON_ERROR), "This couldn't be finished"),
    "unreadable": (lambda page, route: route.fulfill(status=502, body="<p>Bad gateway"), "This couldn't be finished"),
    "422": (lambda page, route: route.fulfill(status=422, json=JSON_ERROR), "This couldn't be finished"),
    "401": (lambda page, route: route.fulfill(status=401, json=JSON_ERROR), "A token is needed"),
    "429": (lambda page, route: route.fulfill(status=429, json=JSON_ERROR), "Too many requests for now"),
    "503": (lambda page, route: route.fulfill(status=503, json=JSON_ERROR), "This couldn't be finished"),
    "lost connection": (lambda page, route: route.abort(), "This couldn't be finished"),
    "changed token": (lambda page, route: (page.evaluate("PhishAPI.setToken('another')"), route.continue_()),
                      "Check a link before you open it"),
}


@pytest.mark.parametrize("ending", ENDINGS)
def test_waiting_stops_however_the_scan_ends(app, user, open_page, ending):
    finish, title = ENDINGS[ending]
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(), FakeEncoder())
    page = open_page("/check", token=user.token)
    page.clock.install()
    page.reload()
    size = boxes(page, "#scan-submit")
    held = start_scan(page)
    page.clock.run_for(3100)
    assert page.locator("#scan-wait").is_visible()
    finish(page, held[0])
    page.wait_for_selector("#scan-submit:not([disabled])")
    assert page.inner_text("#scan-submit") == "Check link"
    assert page.locator(".dots-wait").count() == 0
    assert page.locator("#scan-wait").is_hidden()
    assert page.text_content("#wait-status") == ""
    assert boxes(page, "#scan-submit") == size
    assert page.inner_text("h1") == title
    page.clock.run_for(10000)                      # no timer is left over
    assert page.locator("#scan-wait").is_hidden()


def test_quick_scan_never_shows_the_slow_note(app, user, open_page):
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(), FakeEncoder())
    page = open_page("/check", token=user.token)
    page.clock.install()
    page.reload()
    held = start_scan(page)
    page.clock.run_for(2900)
    assert page.locator("#scan-wait").is_hidden()
    held[0].continue_()
    page.wait_for_selector("#scan-submit:not([disabled])")
    page.clock.run_for(5000)
    assert page.locator("#scan-wait").is_hidden()


@SIZES
def test_really_slow_scan(app, user, open_page, width):
    """The server itself is slow here, and the clock is the real one."""
    released = threading.Event()

    class SlowModel(FakeUrlModel):
        def predict(self, rows):
            released.wait(20)
            return super().predict(rows)

    model = SlowModel(0.1)
    attach_models(app, model, FakeClassifier(), FakeEncoder())
    try:
        page = open_page("/check", token=user.token, width=width)
        page.wait_for_load_state("networkidle")
        page.fill("#url-input", LINK)
        page.click("#scan-submit")
        page.wait_for_timeout(2000)
        assert page.locator("#scan-wait").is_hidden()
        page.wait_for_selector("#scan-wait:not([hidden])")
        assert page.inner_text("#scan-wait") == SLOW
        form, note = boxes(page, "#scan-submit", "#scan-wait")
        assert note["y"] >= form["y"] + form["height"]
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert not re.search(r"\d\s*%", page.inner_text("main"))
        assert moving_dots(page, "#scan-submit") == 3
    finally:
        released.set()
    page.wait_for_selector("#summary:not([hidden])")
    assert page.inner_text("h1") == "No strong warning signs"
    assert page.locator("#scan-wait").is_hidden() and page.locator(".dots-wait").count() == 0
    assert model.calls == 1


def test_second_submit_is_ignored_while_waiting(user, open_page):
    page = open_page("/check", token=user.token)
    held = start_scan(page)
    page.focus("#url-input")
    page.keyboard.press("Enter")
    page.evaluate("document.querySelector('#scan-form').requestSubmit()")
    page.evaluate("document.querySelector('#scan-form').dispatchEvent(new Event('submit', {cancelable: true}))")
    page.locator("#scan-submit").click(force=True)
    page.wait_for_timeout(200)
    assert len(held) == 1
    held[0].abort()
    page.wait_for_selector("#scan-submit:not([disabled])")
    page.click("#scan-submit")                     # and it works again afterwards
    wait_until(page, lambda: len(held) == 2)


def test_wait_is_announced_once(user, open_page):
    page = open_page("/check", token=user.token)
    page.clock.install()
    page.reload()
    page.wait_for_load_state("networkidle")
    page.evaluate("""() => {
        window.said = [];
        document.querySelectorAll('[role=status], [role=alert], [aria-live]').forEach(region =>
            new MutationObserver(() => { if (region.textContent.trim()) said.push(region.textContent.trim()); })
                .observe(region, {childList: true, characterData: true, subtree: true}));
    }""")
    start_scan(page)
    page.clock.run_for(20000)
    assert page.evaluate("said") == ["Checking. Please wait."]
    assert page.locator("#scan-wait").evaluate("note => !note.closest('[role=status], [role=alert], [aria-live]')")


# --- The other two places ----------------------------------------------------

@SIZES
@MOTION
@pytest.mark.parametrize("status, label", [(201, "Confirmed as phishing"), (409, "Already confirmed"),
                                           (401, "Confirm as phishing"), (429, "Confirm as phishing"),
                                           (503, "Confirm as phishing"), (0, "Confirm as phishing")])
def test_report_button_waits_with_the_same_dots(user, open_page, width, motion, status, label):
    page = open_page("/check", token=user.token, width=width, reduced_motion=motion)
    page.fill("#url-input", LINK)
    page.click("#scan-submit")
    page.wait_for_selector("#report-button")
    page.wait_for_load_state("networkidle")
    held = hold(page, "report")
    before = boxes(page, "#report-button", "#noticed", ".site-footer")
    page.click("#report-button")
    wait_until(page, lambda: held)
    assert page.inner_text("#report-button").strip() == "Sending"
    assert page.locator("#report-button").is_disabled()
    assert moving_dots(page, "#report-button") == (3 if motion == "no-preference" else 0)
    assert page.locator("#report-button .dots-wait > span").count() == 3
    assert boxes(page, "#report-button", "#noticed", ".site-footer") == before
    assert page.text_content("#wait-status") == "Sending your report. Please wait."
    held[0].fulfill(status=status, json=JSON_ERROR) if status else held[0].abort()
    page.wait_for_selector("#report-button .dots-wait", state="detached")
    assert page.inner_text("#report-button") == label
    assert page.locator("#report-button").is_enabled() is (label == "Confirm as phishing")
    assert page.text_content("#wait-status") == ""


@SIZES
@MOTION
@pytest.mark.parametrize("status", [200, 401, 429, 503, 0, "changed token"])
def test_scans_page_waits_with_the_same_dots(app, user, open_page, width, motion, status):
    page = open_page("/privacy", token=user.token, width=width, reduced_motion=motion)
    held = hold(page, "history")
    page.goto(page.url.replace("/privacy", "/history"))
    wait_until(page, lambda: held)
    assert page.inner_text("#history-list").strip() == "Loading"
    assert page.locator("#history-list .dots-wait[aria-hidden=true] > span").count() == 3
    assert moving_dots(page, "#history-list") == (3 if motion == "no-preference" else 0)
    assert page.text_content("#wait-status") == "Loading your scans. Please wait."
    if status == "changed token":
        page.evaluate("PhishAPI.setToken('another')")
        held[0].fulfill(status=200, json={"scans": []})
    elif status == 200:
        held[0].continue_()
    elif status:
        held[0].fulfill(status=status, json=JSON_ERROR)
    else:
        held[0].abort()
    page.wait_for_selector(".dots-wait", state="detached")
    assert page.text_content("#wait-status") == ""
    if status == 200:
        assert page.inner_text("h1") == "You haven't checked anything yet"


def test_no_dots_without_a_token(open_page):
    page = open_page("/history")
    assert page.locator(".dots-wait").count() == 0


# --- Too many page loads -----------------------------------------------------

def use_up(client, path="/privacy"):
    for _ in range(60):
        assert client.get(path).status_code == 200


@pytest.mark.parametrize("path", ["/", "/check", "/history", "/result", "/privacy", "/dashboard"])
def test_too_many_page_loads_get_a_page(client, path):
    for _ in range(60):
        assert client.get(path).status_code in (200, 301)
    response = client.get(path)
    assert response.status_code == 429
    assert response.mimetype == "text/html"
    assert 1 <= int(response.headers["Retry-After"]) <= 61
    html = response.get_data(as_text=True)
    assert "Too many page loads" in html and "try again" in html
    assert response.headers["Retry-After"] in html
    assert "Rate limit" not in html and "per 1 minute" not in html
    policy = response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in policy and "unsafe" not in policy
    assert response.headers["X-Frame-Options"] == "DENY"


@pytest.mark.parametrize("accept", ["text/html", "*/*", None])
def test_api_still_answers_in_json(client, new_user, accept):
    headers = {"Accept": accept} if accept else {}
    for _ in range(60):
        client.get("/api/v1/health")
    user = new_user(rpm=1)
    client.get("/api/v1/stats", headers=user.headers)
    for response in (client.get("/api/v1/health", headers=headers),
                     client.get("/api/v1/stats", headers={**user.headers, **headers})):
        assert response.status_code == 429
        assert response.mimetype == "application/json"
        assert response.get_json()["error"] == "Rate limit exceeded. Please slow down."
        assert int(response.headers["Retry-After"]) >= 1


def test_limit_page_repeats_nothing_from_the_address(client):
    use_up(client)
    html = client.get("/privacy?next=//evil.example/<script>x</script>").get_data(as_text=True)
    assert "evil" not in html and "<script" not in html


@SIZES
@MOTION
def test_limit_page_in_the_browser(client, open_page, width, motion):
    use_up(client, "/check")          # the limit is counted for each page
    page = open_page("/check", width=width, reduced_motion=motion)
    assert page.inner_text("h1") == "Too many page loads"
    assert re.search(r"Please wait \d+ seconds?, then try again\.", page.inner_text("main"))
    assert page.evaluate("getComputedStyle(document.querySelector('h1')).fontFamily").startswith('"Schibsted')
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    again = page.locator("main a")
    assert again.bounding_box()["height"] >= 44
    from backend.extensions import limiter

    limiter.reset()
    again.click()
    page.wait_for_selector("#scan-form")
