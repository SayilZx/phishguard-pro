"""
"Was this right?" under a result, results that a person corrected, and the About and Credits pages.

The first part answers in place of the server, to reach every state of the page.  The second part
runs with the real server and checks that the page shows exactly what is then saved.
"""

import json
import re
from datetime import datetime, timezone

import pytest

from config.product import PRODUCT_NAME
from tests.conftest import FakeClassifier, FakeEncoder, FakeUrlModel, attach_models, run_sql
from tests.test_pages import CONTRAST, LAYOUT, PROJECT_ROOT, keep_result, models, scan_link, user  # noqa: F401

LINK = "https://news.example/today?name=ada#top"
SHARED = "news.example/today"
SIZES = pytest.mark.parametrize("width", [320, 375, 1280])
REVIEWED = {"kind": "reviewed", "reviewed_on": "2026-12-29",
            "text": f"A person at {PRODUCT_NAME} reviewed this site on 29 December 2026 and found no phishing. "
                    "That does not prove it is safe."}
KNOWN = {"kind": "phishing", "reviewed_on": "2026-12-29",
         "text": f"A person at {PRODUCT_NAME} reviewed this and marked it as known phishing on 29 December 2026."}


def result(scan_id=1, score=0.86, verdict="HIGH_RISK", correction=None, **changes):
    """A scan answer as the contract describes it."""
    return {"success": True, "scan_id": scan_id, "verdict": verdict, "own_verdict": "HIGH_RISK",
            "combined_score": score, "url_result": {"url": LINK, "phishing_probability": score}, "nlp_result": None,
            "url_scanned": LINK, "similarity_result": None, "partial": False, "checks_failed": [], "checks": {}, "reasons": [],
            "shares": {"phishing": SHARED, "genuine": SHARED}, "correction": correction, **changes}


def show(page, scan):
    keep_result(page, scan)
    page.goto(page.url.split("#")[0].rsplit("/", 1)[0] + "/result")
    page.wait_for_selector(".summary")


def answer_reports(page, status=201, body=None, headers=None):
    """Answer POST /report in place of the server and note what was sent."""
    sent = []

    def handle(route):
        data = json.loads(route.request.post_data)
        sent.append(data)
        shared = SHARED if data["answer"] != "unsure" else None
        route.fulfill(status=status, headers=headers or {}, json=body or {
            "success": True, "message": "Saved", "report_id": 7, "answer": data["answer"],
            "may_improve": data["may_improve"], "shared_link": shared})

    page.route("**/api/v1/report", handle)
    return sent


@pytest.fixture
def shown(user, open_page):  # noqa: F811
    def open_it(scan=None, width=1280):
        page = open_page("/privacy", account=user, width=width)
        show(page, scan or result())
        return page
    return open_it


# --- Every state, without the server ------------------------------------------------------------

@SIZES
def test_the_page_tells_what_is_shared_before_it_is_sent(shown, width):
    page = shown(width=width)
    sent = answer_reports(page)
    assert page.inner_text("#feedback-form legend") == "Was this right?"
    assert page.locator("#feedback-form input[type=radio]:checked").count() == 0
    box = page.get_by_label(f"{PRODUCT_NAME} may use this site and path to improve its checks.")
    assert box.is_hidden() and "never changes a score" in page.inner_text("#feedback-form")
    for answer in ("It's phishing", "It's genuine"):
        page.get_by_label(answer).check()
        assert page.inner_text(".feedback__link") == SHARED
        assert f"The people who run {PRODUCT_NAME} will see this site and path" in page.inner_text("#feedback-sharing")
        assert box.is_visible() and not box.is_checked()
        assert "only for review" in page.inner_text("#feedback-form")
        assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    page.get_by_label("I'm not sure").check()
    assert "Nothing is shared" in page.inner_text("#feedback-sharing")
    assert box.is_hidden() and page.locator(".feedback__link").count() == 0
    assert page.locator("#feedback-form a").count() == 0 and sent == []
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []


def test_answer_can_be_sent_seen_and_changed(shown):
    page = shown()
    sent = answer_reports(page)
    page.get_by_label("It's phishing").check()
    page.locator("[name=may_improve]").check()
    page.click("#feedback-send")
    page.wait_for_selector("text=Your answer was saved, and the site and path are on the list for review.")
    assert page.inner_text("#feedback-send") == "Change answer"
    page.reload()
    page.wait_for_selector("text=Your answer: It's phishing. You can change it.")
    assert page.locator("[name=may_improve]").is_checked()
    # Agreeing to one answer is not agreeing to another
    page.get_by_label("It's genuine").check()
    assert not page.locator("[name=may_improve]").is_checked()
    page.click("#feedback-send")
    page.wait_for_selector("text=Thank you.")
    page.locator("[name=may_improve]").check()
    page.get_by_label("I'm not sure").check()
    page.click("#feedback-send")
    page.wait_for_selector("text=Nothing was shared.")
    assert sent == [{"scan_id": 1, "answer": "phishing", "may_improve": True},
                    {"scan_id": 1, "answer": "genuine", "may_improve": False},
                    {"scan_id": 1, "answer": "unsure", "may_improve": False}]
    page.reload()
    page.wait_for_selector("text=Your answer: I'm not sure.")


def test_nothing_to_share_is_told_as_it_is(shown):
    page = shown(result(shares={"phishing": None, "genuine": SHARED}))
    page.get_by_label("It's phishing").check()
    assert "no link that we can share" in page.inner_text("#feedback-sharing")
    assert page.locator("[name=may_improve]").is_hidden()
    page.get_by_label("It's genuine").check()
    assert page.inner_text(".feedback__link") == SHARED


def test_harmful_address_is_only_text(shown):
    evil = "news.example/<img src=x onerror=window.hacked=1>"
    page = shown(result(shares={"phishing": evil, "genuine": evil}))
    page.get_by_label("It's phishing").check()
    assert page.inner_text(".feedback__link") == evil
    assert page.evaluate("window.hacked") is None and page.locator("#feedback-form img").count() == 0


@SIZES
@pytest.mark.parametrize("status, body, headers, words", [
    (401, {"error": "x"}, {}, "Sign in to go on."),
    (403, {"error": "Your account is paused."}, {}, "Your account is paused."),
    (429, {"error": "x"}, {"Retry-After": "600"}, "Too many requests. Try again in 10 minutes."),
    (503, {"error": "The database is down."}, {}, "The database is down.")])
def test_answer_that_was_not_saved(shown, width, status, body, headers, words):
    page = shown(width=width)
    answer_reports(page, status, body, headers)
    page.get_by_label("It's genuine").check()
    page.click("#feedback-send")
    page.wait_for_selector("#feedback-form [role=alert]:has-text(\"Your answer wasn't saved.\")")
    assert words in page.inner_text("#feedback-form [role=alert]")
    assert page.inner_text("#feedback-send") == "Send answer" and page.locator("#feedback-send").is_enabled()
    assert page.get_by_label("It's genuine").is_checked()
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []


def test_no_answer_chosen_and_keyboard_only(shown):
    page = shown()
    sent = answer_reports(page)
    page.focus("#feedback-send")
    page.keyboard.press("Enter")
    assert page.inner_text("#feedback-form [role=alert]") == "Choose an answer first."
    assert sent == [] and page.evaluate("document.activeElement.value") == "phishing"
    page.keyboard.press("ArrowDown")
    assert page.get_by_label("It's genuine").is_checked()
    page.keyboard.press("Tab")
    page.keyboard.press("Space")
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")
    page.wait_for_selector("text=Thank you.")
    assert sent == [{"scan_id": 1, "answer": "genuine", "may_improve": True}]
    assert page.evaluate("document.activeElement.id") == "feedback-send"


@SIZES
def test_reviewed_site(shown, width):
    page = shown(result(verdict="LOW_RISK", correction=REVIEWED), width)
    text = page.inner_text("main")
    assert page.inner_text("h1") == "Reviewed, no phishing found"
    assert page.inner_text(".summary .badge") == "Low risk"
    assert page.inner_text(".correction") == REVIEWED["text"]
    assert "Our own score is 0.86 of 1, which on its own means high risk." in text
    assert "Overall, our own score" in text and "Don't open it" not in text
    assert "That doesn't prove it's safe." in page.inner_text(".advice")
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []


@SIZES
def test_known_phishing_with_a_low_score_of_our_own(shown, width):
    page = shown(result(score=0.09, verdict="HIGH_RISK", correction=KNOWN), width)
    assert page.inner_text("h1") == "This link is known phishing"
    assert page.inner_text(".summary .badge") == "High risk"
    assert page.inner_text(".correction") == KNOWN["text"]
    assert page.inner_text(".advice") == "Don't open it or type in any details."
    assert "Our own score is 0.09 of 1, which on its own means low risk." in page.inner_text(".summary")
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []


def test_list_of_scans_uses_the_corrected_level(user, open_page):  # noqa: F811
    page = open_page("/privacy", account=user)
    row = {"id": 1, "url_scanned": LINK, "message_scanned": None, "url_score": 0.9, "combined_score": 0.9,
           "verdict": "phishing", "risk_level": "LOW_RISK", "correction": REVIEWED, "feedback": "genuine",
           "may_improve": False, "shares": {"phishing": SHARED, "genuine": SHARED},
           "scanned_at": "2026-12-29T10:00:00+00:00"}
    page.route("**/api/v1/history*", lambda route: route.fulfill(json={"success": True, "scans": [row]}))
    page.goto(page.url.replace("/privacy", "/history"))
    page.wait_for_selector(".row")
    assert page.inner_text(".row .badge") == "Low"
    page.click(".row")
    page.wait_for_selector("text=Your answer: It's genuine.")
    assert page.inner_text(".correction") == REVIEWED["text"]


# --- With the real server -----------------------------------------------------------------------

@pytest.mark.parametrize("score", [0.05, 0.5, 0.9])
def test_every_level_can_be_answered(app, user, open_page, score):  # noqa: F811
    models(app, score)
    page = open_page("/check", account=user)
    scan_link(page, LINK)
    page.get_by_label("It's genuine").check()
    shared = page.inner_text(".feedback__link")
    page.click("#feedback-send")
    page.wait_for_selector("text=Thank you.")
    assert [row["url"] for row in run_sql("SELECT url FROM genuine_reports")] == [shared] == [SHARED]
    page.get_by_label("It's phishing").check()
    page.locator("[name=may_improve]").check()
    page.click("#feedback-send")
    page.wait_for_selector(".feedback__status:has-text('Thank you.')")
    assert run_sql("SELECT url, report_count, improve_count FROM phishing_reports") == [
        {"url": SHARED, "report_count": 1, "improve_count": 1}]
    assert run_sql("SELECT url FROM genuine_reports") == []
    page.click("text=See every check")
    page.wait_for_selector("text=Your answer: It's phishing.")
    page.click("text=Your scans")
    page.click(".row")
    page.wait_for_selector("text=Your answer: It's phishing.")
    assert page.locator("[name=may_improve]").is_checked()


def test_message_is_never_shared(app, user, open_page):  # noqa: F811
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(0.9), FakeEncoder())
    page = open_page("/check", account=user)
    page.wait_for_load_state("networkidle")
    page.click("[data-kind=message]")
    page.fill("#message-input", "Hello Ada, please answer today.")
    page.click("#scan-submit")
    page.get_by_label("It's phishing").check()
    assert "no link that we can share" in page.inner_text("#feedback-sharing")
    page.click("#feedback-send")
    page.wait_for_selector("text=Nothing was shared.")
    assert run_sql("SELECT id FROM phishing_reports") == []


@pytest.mark.parametrize("kind, score, title", [("phishing", 0.05, "This link is known phishing"),
                                                 ("reviewed", 0.95, "Reviewed, no phishing found")])
def test_correction_is_shown_with_the_words_of_the_server(app, user, open_page, kind, score, title):  # noqa: F811
    run_sql("INSERT INTO site_corrections (kind, host, created_at, expires_at)"
            " VALUES (:kind, 'news.example', now(), now() + interval '9 days')", kind=kind)
    models(app, score)
    page = open_page("/check", account=user)
    scan_link(page, "https://news.example/today")
    assert page.inner_text("h1") == title
    assert f"A person at {PRODUCT_NAME} reviewed this" in page.inner_text(".correction")
    assert f"Our own score is {score:.2f} of 1" in page.inner_text("#summary")


# --- About, Credits and the end of every page ---------------------------------------------------

ABOUT = """Tabbas helps you check a link before you open it. It shows the real site, gives a risk score and tells you what it noticed. It never opens the link.
Phishing links are made to look like ones you trust. Tabbas gives you a moment to look twice.
Tabbas is Hausa for "certainly".
Tabbas misses some phishing links and warns about some genuine ones. It reads the address, not the page behind it. A low score doesn't prove that a link is safe. If you're unsure, contact the sender another way.
Tabbas is built by Sayilnen Gerlong, a cybersecurity graduate from Nigeria."""


@SIZES
def test_about_page_has_the_agreed_text(open_page, width):
    page = open_page("/about", width=width)
    text = page.inner_text("main")
    for line in ABOUT.splitlines():
        assert line in text, line
    assert page.inner_text("h1") == f"About {PRODUCT_NAME}"
    assert page.locator("main a[href='/credits']").count() == 1
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []


@SIZES
def test_credits_page_has_every_credit(client, open_page, width):
    page = open_page("/credits", width=width)
    text = page.inner_text("main")
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    credits = (PROJECT_ROOT / "CREDITS.md").read_text(encoding="utf-8")
    for word in ("Ninthgrid", "Unsplash License", "Schibsted Grotesk", "tldts-icann 7.0.0", "SecLists",
                 "Daniel Miessler", "Public Suffix List", "PhreshPhish", "CC BY 4.0", "Common Crawl", "TweetFeed",
                 "CERT Polska", "Phishing.Database", "Mitchell Krog", "Wikipedia", "CC BY-SA 4.0", "Wikidata",
                 "National Police Agency", "Majestic Million", "CC BY 3.0"):
        assert word in text and word in credits, word
    addresses = page.locator("main a").evaluate_all("all => all.map(link => link.getAttribute('href'))")
    for address in addresses:
        if address.startswith("/"):
            assert client.get(address).status_code == 200, address
        else:
            assert address in credits, address


@pytest.mark.parametrize("contact", ["hello@tabbas.example", ""])
def test_end_of_every_page(app, client, contact):
    app.jinja_env.globals["contact_email"] = contact
    for path in ("/", "/about", "/privacy", "/credits", "/sign-in"):
        html = client.get(path).get_data(as_text=True)
        footer = re.search(r"<footer.*?</footer>", html, re.S).group(0)
        assert f"© {datetime.now(timezone.utc).year} {PRODUCT_NAME}" in footer
        links = re.findall(r'href="([^"]*)"', footer)
        assert links == ["/about", "/privacy", *([f"mailto:{contact}"] if contact else [])], path
        assert "Built by" not in html and "github.com/SayilZx" not in html
    assert (contact in client.get("/privacy").get_data(as_text=True).split("<footer")[0]) or not contact
