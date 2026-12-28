"""
Every reason that a page shows is in the answer of the API, word for word, and the page
leaves none out.  Compared in a real browser, with the link rules off and tried out.
"""

import pytest

from backend.link_rules.approval import preview_rules
from backend.extensions import limiter
from tests.conftest import FakeClassifier, FakeUrlModel, attach_models

LINKS = {
    "lookalike": "https://micros0ft.com/",
    "foreign letters": "https://xn--pypal-4ve.com/",
    "at sign": "https://paypal.com@evil.example/login",
    "coded at sign": "https://paypal.com%40evil.example/login",
    "backslash and at sign": "https://paypal.com\\@evil.example/login",
    "user name": "https://bob@evil.example/login",
    "short link": "https://bit.ly/3example",
    "whatsapp": "https://chat.whatsapp.com/Example",
    "drive": "https://drive.google.com/file/d/example/view",
    "github": "https://paypal-login.github.io/",
    "redirect": "https://www.google.com/url?q=https://evil.example/login",
    "number": "http://203.0.113.7:8080/verify/account",
    "company": "https://www.paypal.com/signin",
    "sends on": "https://www.linkedin.com/slink",
    "unknown name in front": "https://api.whatsapp.com/send",
    "request page": "https://www.paypal.com/invoice/p/example",
    "ordinary": "https://news.example/",
}
MESSAGE = "PayPal: urgent, see https://bit.ly/3example or https://micros0ft.com/"


def shown(page, selector):
    return [text.strip() for text in page.locator(selector).all_inner_texts()]


@pytest.mark.parametrize("has_rules", [False, True], ids=["rules off", "rules on"])
@pytest.mark.parametrize("score", [0.1, 0.5, 0.9])
def test_page_and_api_give_the_same_reasons(app, account, open_page, has_rules, score):
    user = account
    attach_models(app, FakeUrlModel(score), FakeClassifier(score))
    app.config["LINK_RULES_IN_USE"] = preview_rules() if has_rules else None
    page = open_page("/check", account=account)
    home = page.url.removesuffix("/check")
    for kind, link in [*LINKS.items(), ("message", None)]:
        limiter.reset()         # more checks than an account may make in a minute
        page.goto(home + "/check")
        if link:
            page.fill("#url-input", link)
        else:
            page.click("[data-kind=message]")
            page.fill("#message-input", MESSAGE)
        with page.expect_response("**/scan") as answer:
            page.click("#scan-submit")
        body = answer.value.json()
        assert answer.value.status == 200, (kind, body)
        page.wait_for_selector("#noticed:not([hidden])")
        listed = shown(page, "#noticed-list p")
        assert listed == (body["reasons"] or ["Nothing in the address stood out."]), kind
        # Every other sentence about the link comes from the API as well
        if body["link_note"] and body["verdict"] == body["checks"]["url"]["verdict"]:
            assert body["link_note"] in page.inner_text("#summary"), kind
        if body["link_company"] or body["link_site_of"]:
            assert "Go to the company's own website" not in page.inner_text("#summary"), kind
        if body["link_signs"]:
            assert set(body["link_signs"]) <= set(body["reasons"]), kind

        page.click("text=See every check")
        page.wait_for_selector("#result-content h2")
        panel = page.locator("#result-content section", has=page.locator("h2", has_text="What we noticed")).first
        texts = [text.strip() for text in panel.locator("p:not(.quiet)").all_inner_texts()]
        assert texts == listed, kind

    rows = user.history("?limit=50").get_json()["scans"]
    assert len(rows) == len(LINKS) + 1
    page.goto(home + "/check")
    page.wait_for_selector(".recent__row")
    for number in range(page.locator(".recent__row").count()):
        page.click(f".recent__row >> nth={number}")
        expected = rows[number]["reasons"]
        listed = shown(page, "#noticed-list p")
        assert listed == expected or (not expected and "stood out" in listed[0])


def test_the_name_of_a_lookalike_is_in_the_api(app, user):
    """The page warned about micros0ft.com, but the API did not say why."""
    attach_models(app, FakeUrlModel(0.1))
    for body in (user.scan(url="https://micros0ft.com/").get_json(), user.history().get_json()["scans"][0]):
        assert any("looks like Microsoft" in reason for reason in body["reasons"])


@pytest.mark.parametrize("width", [375, 1280])
@pytest.mark.parametrize("link, off, on", [
    ("https://bit.ly/3example", ("High risk", "We can't tell where this link goes"),
     ("Medium risk", "We can't tell where this link goes")),
    ("https://www.paypal.com/signin", ("High risk", "This link has strong warning signs"),
     ("Medium risk", "Be careful with this one"))])
def test_what_the_page_says_with_and_without_the_rules(app, account, open_page, width, link, off, on):
    for rules, (level, title) in ((None, off), (preview_rules(), on)):
        attach_models(app, FakeUrlModel(0.95))
        app.config["LINK_RULES_IN_USE"] = rules
        page = open_page("/check", account=account, width=width)
        page.fill("#url-input", link)
        page.click("#scan-submit")
        page.wait_for_selector("#noticed:not([hidden])")
        assert page.inner_text("#summary .badge") == level and page.inner_text("#verdict-title") == title
        assert "company's own website" not in page.inner_text("#summary")
