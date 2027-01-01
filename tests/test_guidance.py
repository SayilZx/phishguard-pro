"""
When a result says "Be careful with this link" without a reason, and what it says to do.  The server decides it once, so
the API, the pages and the history tell the same.  All messages and links are invented.
"""

import re

import pytest

from backend.api import guidance as rules_for
from backend.api.guidance import LINK_STEPS, MESSAGE_STEPS, guidance
from backend.link_rules.approval import preview_rules
from backend.url_extractor import link_notes
from tests.conftest import FakeClassifier, FakeEncoder, FakeUrlModel, attach_models, run_sql
from tests.test_api import store_known_threat
from tests.test_pages import CONTRAST, LAYOUT, scan_link, scan_message

PLAIN = "https://news.example/today"
NOT_SURE = {
    "code": "NOT_SURE", "title": "Be careful with this link",
    "text": "It has some warning signs, but we can't tell if it's genuine. Don't sign in or pay through it.",
    "steps": ["Type the official address into your browser yourself, or open the official app.",
              "Contact the organisation using a number or app you already trust."]}
NOT_SURE_MESSAGE = {
    "code": "NOT_SURE", "title": "Be careful with this message",
    "text": "It has some warning signs, but we can't tell if it's genuine. "
            "Don't sign in or pay through any link in it, and don't reply with codes or passwords.",
    "steps": ["Type the official address into your browser yourself, or open the official app.",
              "Contact the organisation or person another way you already trust."]}
NOT_CHECKED = {**NOT_SURE_MESSAGE, "text": (
    "We couldn't check every link, so we can't tell if this message is genuine. "
    "Don't sign in or pay through any link in it, and don't reply with codes or passwords.")}
MANY_LINKS = " ".join(f"https://a{number}.example/" for number in range(301))


@pytest.fixture
def user(account):
    """A person who is signed in: the pages need that, and the API takes it too."""
    return account


class NoCues(FakeClassifier):
    """The wording has a score, and nothing in it stands out."""

    def predict_with_cues(self, text):
        return {**super().predict_with_cues(text), "cues": {}, "cue_keywords_found": {}}


def scan(app, user, link=0.5, wording=0.1, classifier=NoCues, encoder=None, has_rules=True, **request):
    """The answer of /scan.  The same guidance has to be in the history."""
    attach_models(app, FakeUrlModel(link) if isinstance(link, float) else link, classifier(wording), encoder)
    app.config["LINK_RULES_IN_USE"] = preview_rules() if has_rules else None
    response = user.scan(**{"url": None, **request})        # without it the account adds a link of its own
    assert response.status_code == 200, response.get_json()
    body, row = response.get_json(), user.history().get_json()["scans"][0]
    assert row["id"] == body["scan_id"] and row["guidance"] == body["guidance"]
    assert "medium_because" not in body and "medium_because" not in row
    return body


def saved_reason():
    return run_sql("SELECT medium_because FROM scan_records ORDER BY id DESC LIMIT 1")[0]["medium_because"]


# --- Only the score, or only links that were not checked ---------------------------------

@pytest.mark.parametrize("score", [0.4, 0.5, 0.7])
@pytest.mark.parametrize("has_rules", [False, True])
def test_a_link_with_nothing_but_a_medium_score(app, user, score, has_rules):
    body = scan(app, user, score, has_rules=has_rules, url=PLAIN)
    assert (body["verdict"], body["guidance"]) == ("MEDIUM_RISK", NOT_SURE)
    assert body["reasons"] == ["The link model found some warning signs in the address."]
    assert saved_reason() == "score"


def test_a_message_with_nothing_but_a_medium_score(app, user):
    assert scan(app, user, wording=0.5, message="See you at noon.")["guidance"] == NOT_SURE_MESSAGE
    assert scan(app, user, wording=0.1, link=0.5, message=f"See {PLAIN}")["guidance"] == NOT_SURE_MESSAGE
    assert scan(app, user, wording=0.1, link=0.5, message="See you at noon.", url=PLAIN)["guidance"] == NOT_SURE_MESSAGE


@pytest.mark.parametrize("link, message", [
    (0.1, MANY_LINKS), (RuntimeError("broken"), f"See {PLAIN}")])
def test_only_unchecked_links_are_not_called_warning_signs(app, user, link, message):
    body = scan(app, user, FakeUrlModel(link), message=message)
    assert body["partial"] and body["verdict"] == "MEDIUM_RISK" and body["guidance"] == NOT_CHECKED
    assert "warning sign" not in str(body["guidance"]) and saved_reason() == "unchecked_links"


def test_a_medium_score_beside_unchecked_links_is_a_warning_sign(app, user):
    assert scan(app, user, 0.1, wording=0.5, message=MANY_LINKS)["guidance"] == NOT_SURE_MESSAGE


# --- Anything that has a name keeps the usual title -----------------------------------------

@pytest.mark.parametrize("has_rules", [False, True])
@pytest.mark.parametrize("url", [
    "https://news.example/login", "http://news.example/today", "https://micros0ft.com/", "https://ada.github.io/",
    "https://drive.google.com/file/d/example/view", "https://bob@news.example/", "https://203.0.113.7/today",
    "https://news.example:8443/today", "https://www.paypal.com/signin", "https://bit.ly/3example",
    "https://news.example/?u=https://other.example/"])
def test_a_link_with_a_named_sign(app, user, url, has_rules):
    body = scan(app, user, 0.5, has_rules=has_rules, url=url)
    assert body["verdict"] == "MEDIUM_RISK" and saved_reason() == "signs"
    assert body["guidance"]["title"] is None and body["guidance"]["code"] == "BEFORE_YOU_TRUST_IT"


@pytest.mark.parametrize("message", [
    'See <a href="https://other.example/a">www.paypal.com</a>',                                 # shows another address
    "PayPal: your account is limited. Verify https://other.example/a",                          # another company
    "Interview: press Windows + R, paste the line and press Enter.",                            # asks to run something
    "Join https://chat.whatsapp.com/Example", "See https://bit.ly/3example",
    "See https://news.example/login", "See http://news.example/today"])
def test_a_message_with_a_named_sign(app, user, message):
    body = scan(app, user, 0.1, wording=0.5, message=message)
    assert body["verdict"] == "MEDIUM_RISK" and body["guidance"]["title"] is None and saved_reason() == "signs"


def test_a_named_sign_counts_beside_unchecked_links(app, user):
    message = f"Interview: press Windows + R, paste the line and press Enter. {MANY_LINKS}"
    assert scan(app, user, 0.1, message=message)["guidance"]["title"] is None


def test_pressure_reports_and_stories_are_named_signs(app, user, monkeypatch):
    assert scan(app, user, wording=0.5, classifier=FakeClassifier, message="It is urgent")["guidance"]["title"] is None
    store_known_threat(user)
    body = scan(app, user, wording=0.1, encoder=FakeEncoder(0.95), message="See you at noon.")
    assert body["checks"]["community_reports"]["verdict"] and body["guidance"]["title"] is None
    from backend.api import routes
    monkeypatch.setattr(routes, "_check_stories", lambda message: routes.rule_result(True, ["Reads like a story."]))
    assert scan(app, user, wording=0.1, message="See you at noon.")["guidance"]["title"] is None


def test_every_rule_that_raises_a_result_counts():
    from backend.api.combine import FLOORS

    for name in FLOORS:
        expected = "unchecked_links" if name == "unchecked_links" else "signs"
        assert rules_for.why_medium("MEDIUM_RISK", [name], highest_score=0.1) == expected


# --- Registration, DNS and country ------------------------------------------------------------

@pytest.mark.parametrize("url", [PLAIN, "https://news.example/"])
def test_a_missing_record_changes_nothing(app, user, lookups, url):
    lookups.whois_error = lookups.dns_error = RuntimeError("no answer")
    body = scan(app, user, 0.5, url=url)
    assert body["url_result"]["whois"]["status"] == body["url_result"]["dns"]["status"] == "failed"
    assert body["guidance"] == NOT_SURE and body["partial"] is False
    low = scan(app, user, 0.1, url=url)
    assert low["verdict"] == "LOW_RISK" and low["guidance"] is None


def test_a_site_that_was_registered_recently_is_a_named_sign(app, user, monkeypatch):
    from backend.url_extractor import whois_lookup

    known = {**whois_lookup.no_whois("completed"), "domain_age_days": 3, "is_recently_registered": 1}
    monkeypatch.setattr(whois_lookup, "read_whois", lambda host: known)
    body = scan(app, user, 0.5, url=PLAIN)          # scan() compares it with the history, which has no records
    assert body["guidance"]["title"] is None and saved_reason() == "signs"


# --- Low, high, partial and corrected ------------------------------------------------------------

@pytest.mark.parametrize("request_, link, wording", [
    ({"url": PLAIN}, 0.1, 0.1), ({"message": "See you."}, 0.1, 0.1), ({"url": PLAIN}, 0.9, 0.1),
    ({"url": "https://micros0ft.com/"}, 0.9, 0.1), ({"message": MANY_LINKS}, 0.9, 0.1), ({"message": "See you."}, 0.1, 0.9)])
def test_complete_low_and_every_high_have_none(app, user, request_, link, wording):
    body = scan(app, user, link, wording, **request_)
    assert body["verdict"] != "MEDIUM_RISK" and body["guidance"] is None and saved_reason() is None


def test_a_partial_low_result_has_the_steps(app, user):
    body = scan(app, user, 0.1, RuntimeError("no answer"), url=PLAIN, message="See you.")
    assert body["verdict"] == "LOW_RISK" and body["partial"]
    assert body["guidance"] == {"code": "PARTLY_CHECKED", "title": None, "steps": list(MESSAGE_STEPS), "text": (
        "Not everything was checked. Before you trust it:")}


def test_a_low_short_link_has_what_its_note_leaves_out(app, user):
    body = scan(app, user, 0.1, has_rules=False, url="https://bit.ly/3example")
    assert body["verdict"] == "LOW_RISK" and "Do not sign in or pay" in body["link_note"]
    assert body["guidance"]["steps"] == list(LINK_STEPS[1:])


@pytest.mark.parametrize("kind, level", [("phishing", "HIGH_RISK"), ("reviewed", "LOW_RISK")])
def test_a_correction_keeps_its_own_wording(app, user, kind, level):
    scan(app, user, 0.5, url=PLAIN)
    run_sql("INSERT INTO site_corrections (kind, host) VALUES (:kind, 'news.example')", kind=kind)
    body = scan(app, user, 0.5, url=PLAIN)
    assert (body["verdict"], body["own_verdict"], body["guidance"]) == (level, "MEDIUM_RISK", None)
    assert [row["guidance"] for row in user.history().get_json()["scans"]] == [None, None]
    run_sql("DELETE FROM site_corrections")         # it ended: the result says again what it said
    assert [row["guidance"] for row in user.history().get_json()["scans"]] == [NOT_SURE, NOT_SURE]


# --- Nothing is said twice -------------------------------------------------------------------------

def test_a_note_takes_the_place_of_the_steps_that_it_says():
    notes = [link_notes.IMITATION, link_notes.SHORT_ADVICE, link_notes.OWN_SITE, link_notes.SITE_OF, link_notes.NAME_BEFORE_AT,
             link_notes.REFUSED_AT, link_notes.CODED_AT, link_notes.BACKSLASH_AT, *link_notes.WARNED.values()]
    for note in notes:
        found = guidance("MEDIUM_RISK", "signs", is_corrected=False, has_message=False, is_partial=False, link_note=note)
        together = f"{note} {' '.join(found['steps'])}"
        assert len(re.findall(r"(?:Do not|Don't) sign in or pay", together)) == 1, note
        assert len(re.findall(r"Type the (?:official )?address", together)) == 1, note
        assert len(re.findall(r"you already trust", together)) == 1, note


# --- Scans from before, and other parts that must not change ---------------------------------------

def test_an_older_scan_keeps_todays_wording(app, user, open_page):
    scan(app, user, 0.5, url=PLAIN)
    run_sql("UPDATE scan_records SET medium_because = NULL")
    [row] = user.history().get_json()["scans"]
    assert row["risk_level"] == "MEDIUM_RISK" and row["guidance"] is None
    page = open_page("/check", account=user)
    page.click(".recent__row >> nth=0")
    assert page.inner_text("#verdict-title") == "Be careful with this link"
    assert page.inner_text(".advice") == "Go to the company's own website or app instead of using this link."
    assert page.locator(".steps").count() == 0


def test_an_older_partial_scan_can_still_be_told(app, user):
    scan(app, user, 0.1, RuntimeError("no answer"), url=PLAIN, message="See you.")
    run_sql("UPDATE scan_records SET medium_because = NULL")
    assert user.history().get_json()["scans"][0]["guidance"]["code"] == "PARTLY_CHECKED"


# --- The pages show what the server says --------------------------------------------------------------

def shown_guidance(page):
    return {"title": page.inner_text("#verdict-title"), "text": page.inner_text("p.advice"),
            "steps": page.locator(".steps li").all_inner_texts()}


def without_code(found):
    return {name: value for name, value in found.items() if name != "code"}


@pytest.mark.parametrize("width", [320, 375, 1280])
@pytest.mark.parametrize("kind", ["link", "message", "unchecked"])
def test_new_result_details_and_history_look_the_same(app, user, open_page, width, kind):
    expected = {"link": NOT_SURE, "message": NOT_SURE_MESSAGE, "unchecked": NOT_CHECKED}[kind]
    attach_models(app, FakeUrlModel(0.1 if kind == "unchecked" else 0.5), NoCues(0.1 if kind == "unchecked" else 0.5))
    page = open_page("/check", account=user, width=width)
    if kind == "link":
        scan_link(page, PLAIN)
    else:
        scan_message(page, MANY_LINKS if kind == "unchecked" else "See you at noon.")
    page.wait_for_selector(".recent__row")
    for step in ("new", "details", "history"):
        if step == "details":
            page.click("text=See every check")
            page.wait_for_selector(".checks")
        if step == "history":
            page.goto(page.url.replace("/result", "/check"))
            page.click(".recent__row >> nth=0")
            page.mouse.move(0, 0)
        assert shown_guidance(page) == without_code(expected), step
        assert page.inner_text("#verdict-lead .badge") == "Medium risk"
        text = page.inner_text("main")
        assert "company's own website" not in text and "Contact the sender another way before" not in text, step
        assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == [], step


@pytest.mark.parametrize("url, title", [
    ("https://news.example/login", "Be careful with this link"), ("https://micros0ft.com/", "Be careful with this link"),
    ("https://ada.github.io/", "Be careful with this link"), ("https://bit.ly/3example", "We can't tell where this link goes"),
    ("https://paypal.com%40news.example/", "This link hides where it goes"),
    ("https://paypal.com@news.example/", "This link doesn't go where it says it does")])
def test_named_signs_keep_their_title_and_their_note(app, user, open_page, url, title):
    attach_models(app, FakeUrlModel(0.5))
    page = open_page("/check", account=user)
    with page.expect_response("**/scan") as answer:
        scan_link(page, url)
    body, summary = answer.value.json(), page.inner_text("main")
    assert page.inner_text("#verdict-title") == title and body["verdict"] == "MEDIUM_RISK"
    assert page.locator(".steps li").all_inner_texts() == body["guidance"]["steps"]
    assert not body["link_note"] or summary.count(body["link_note"]) == 1
    assert body["guidance"]["text"] in summary
    assert len(re.findall(r"(?:Do not|Don't) sign in", summary)) == 1


def test_the_page_makes_nothing_up(app, user, open_page):
    """Whatever the server sends is shown as text."""
    page = open_page("/check", account=user)
    body = {"scan_id": 1, "verdict": "MEDIUM_RISK", "combined_score": 0.5, "url_scanned": PLAIN, "reasons": [],
            "guidance": {"code": "NEW", "title": "<b>A title</b>", "text": "<i>A text</i>", "steps": ["<u>One</u>"]}}
    page.evaluate("scan => PhishSession.saveResult(scan)", body)
    page.goto(page.url.replace("/check", "/result"))
    assert shown_guidance(page) == without_code(body["guidance"])
