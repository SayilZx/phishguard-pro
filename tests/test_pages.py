"""
The pages: routes, headers and wording, and their behaviour in a real browser
with the fake models and the test database.
"""

import json
import re
from types import SimpleNamespace

import pytest

from backend.link_rules.approval import LinkRules
from backend.url_extractor.feature_extractor import FEATURE_NAMES
from config.product import PRODUCT_NAME
from tests.conftest import (PROJECT_ROOT, Account, FakeClassifier, FakeEncoder, FakeUrlModel, attach_models,
                            run_sql)

FRONTEND = PROJECT_ROOT / "frontend"
PAGES = ["/", "/check", "/history", "/result", "/privacy"]
WIDTHS = [320, 390, 768, 1024, 1440]
BAIT = "https://bank.example@verify-account.example/login"
CODE = "window.hacked=1"


# These send people who are not signed in to the sign-in page
PRIVATE = ["/check", "/history", "/result"]


class PageUser(Account):
    """A signed-in account that can also scan without the browser, with exactly the given fields."""

    def scan(self, **body):
        return self.api_post("scan", body)


@pytest.fixture
def user(new_account):
    """The pages work with accounts, not with tokens."""
    account = new_account()
    return PageUser(account.client, account.email, account.password, account.id)


def keep_result(page, scan):
    """Store a result in the tab as if it had just been made."""
    page.evaluate("scan => PhishSession.saveResult(scan)", scan)


def source(name):
    return (FRONTEND / name).read_text(encoding="utf-8")


# --- Routes and headers ------------------------------------------------------

@pytest.mark.parametrize("page", PAGES)
def test_page_is_served(user, page):
    response = user.client.get(page)
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "Built by Sayilnen Gerlong" in html
    assert '<html lang="en">' in html
    assert html.count("<h1") == 1
    assert re.search(rf"<title>[^<]*{PRODUCT_NAME}", html)


def test_dashboard_leads_to_the_scans(client):
    response = client.get("/dashboard")
    assert response.status_code == 301
    assert response.headers["Location"] == "/history"


@pytest.mark.parametrize("target", ["/dashboard?next=https://evil.example", "/dashboard?//evil.example"])
def test_redirect_cannot_be_pointed_elsewhere(client, target):
    response = client.get(target, headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"})
    assert response.headers["Location"] == "/history"


@pytest.mark.parametrize("path", PAGES + ["/dashboard", "/missing", "/api/v1/health"])
def test_content_security_policy_allows_only_this_site(client, path):
    policy = client.get(path).headers["Content-Security-Policy"]
    rules = dict(part.strip().split(" ", 1) for part in policy.split(";") if part.strip())
    for rule in ("default-src", "script-src", "style-src", "font-src", "img-src", "connect-src", "form-action"):
        assert rules[rule] == "'self'", rule
    for rule in ("object-src", "base-uri", "frame-ancestors"):
        assert rules[rule] == "'none'", rule
    assert "unsafe" not in policy and "http" not in policy


@pytest.mark.parametrize("page", PAGES)
def test_page_has_no_inline_code_and_no_outside_files(user, page):
    client = user.client
    html = client.get(page).get_data(as_text=True)
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)
    assert not re.search(r"\son\w+\s*=|\sstyle\s*=|<style|javascript:", html, re.I)
    for tag in re.findall(r"<(?:script|link|img|source|iframe|video|audio|form)\b[^>]*>", html):
        for address in re.findall(r"(?:src|href|action)=\"([^\"]*)\"", tag):
            assert re.match(r"/static/[\w./-]+$", address), tag
            assert client.get(address).status_code == 200, address


def test_styles_load_only_our_own_files(client):
    for address in re.findall(r"url\(['\"]?([^'\")]+)", source("static/css/style.css")):
        assert address.startswith("/static/fonts/")
        assert client.get(address).status_code == 200
    assert "@import" not in source("static/css/style.css")


def test_borrowed_files_have_their_licence_and_credit():
    credits = (PROJECT_ROOT / "CREDITS.md").read_text(encoding="utf-8")
    for word in ("Ninthgrid", "Unsplash", "Schibsted Grotesk", "tldts", "Public Suffix List"):
        assert word in credits, word
    assert "SIL OPEN FONT LICENSE" in source("static/fonts/LICENSE-schibsted-grotesk.txt").upper()
    assert "MIT" in source("static/vendor/tldts-icann-7.0.0/LICENSE.txt")


def test_photo_has_no_metadata():
    for photo in (FRONTEND / "static/img").glob("*.webp"):
        data = photo.read_bytes()
        assert len(data) < 100_000
        for chunk in (b"EXIF", b"XMP ", b"ICCP"):
            assert chunk not in data, photo.name


# --- Wording -----------------------------------------------------------------

def visible_text():
    """What the templates and scripts can show, without comments."""
    texts = [source(f"templates/{path.name}") for path in (FRONTEND / "templates").glob("*.html")]
    for path in (FRONTEND / "static/js").glob("*.js"):
        code = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
        texts.append(re.sub(r"(?m)(^|\s)//.*$", "", code))
    return "\n".join(texts)


def test_no_old_names():
    text = visible_text()
    for phrase in (r"chart\.js", r"/dashboard", r"\bmatric"):
        assert not re.search(phrase, text, re.I), phrase
    # The storage keys and the address of the source code keep the old name
    kept = r"'phishguard_[a-z_]+'|\"https://github\.com/SayilZx/phishguard-pro\""
    assert not re.search("phishguard", re.sub(kept, "", text), re.I)


def test_scores_are_never_percentages():
    assert not re.search(r"\d\s*%|\}\s*%|per ?cent|\* ?100\b", re.sub(r"\{%.*?%\}", "", visible_text(), flags=re.S))


def test_nothing_is_called_safe():
    """The word is allowed only where the sentence says that something may not be safe."""
    for line in visible_text().splitlines():
        if re.search(r"\bsafe", line, re.I):
            assert re.search(r"doesn't (prove|make).*safe|safe (pages|links)", line), line


def landing(app, client, version_3=None, version_2="2.1", rules=None):
    attach_models(app, FakeUrlModel() if version_2 else None)
    app.config["MODEL_VERSIONS"] = {"url": version_2, "message": None, "attack_stories": None}
    app.config["LINK_MODEL_V3"] = version_3 and SimpleNamespace(version=version_3)
    app.config["LINK_RULES_IN_USE"] = rules
    return client.get("/").get_data(as_text=True)


RULES = LinkRules("1.1", "3.1")
RULES_TESTS = ("The extra rules had their own tests. They always warn about short links they recognise, because "
               "these hide where they lead, so all 1,500 genuine short links in the test got a warning. They "
               "warned about all 1,020 lookalike names and 486 @ tricks, which we made up ourselves, and "
               "wrongly warned about 13 of 2,000 genuine names that only look similar.")


def assert_figures(html, version, links, caught, wrong, rules=False):
    """The page says "in 100", so it needs the share of all links of the one test."""
    what = "the link model on its own, once" if rules else "that score once"
    assert f"version {version} of {what}, on {links:,} links" in html
    assert ("before we added the extra rules for short links, lookalike names and text before an @" in html) is rules
    assert ("not a test of the whole app" in html) is ("On its own, the link model warned about" in html) is rules
    assert "A low score doesn't prove a link is safe." in html and "treat a warning as a reason to check" in html
    assert f"{caught} in 100 of the phishing links" in html and f"{wrong} in 100 genuine" in html
    assert html.count('<span class="on">') == caught + wrong


@pytest.mark.parametrize("rules", [None, RULES, LinkRules("1.2", "3.1")])
def test_landing_figures_are_those_of_version_3_1_while_it_is_in_use(app, client, rules):
    result = json.loads((PROJECT_ROOT / "data/processed/url_evaluation_v3.json").read_text())

    def share(kind):
        parts = [result["headline"][kind]["medium"]["v3"][name] for name in ("homepages", "with_path")]
        return round(100 * sum(part["warned"] for part in parts) / sum(part["links"] for part in parts))

    html = landing(app, client, "3.1", rules=rules)
    assert_figures(html, "3.1", result["rows"]["phishing"] + result["rows"]["genuine, random"],
                   share("phishing caught"), share("false alarms"), bool(rules))
    # Only the tests of this one version of the rules are known
    assert (RULES_TESTS in html) is ("rules had their own tests" in html) is (rules is RULES)


def test_sentence_about_the_rules_agrees_with_their_tests():
    first, second = (json.loads((PROJECT_ROOT / f"data/processed/{name}.json").read_text())
                     for name in ("url_evaluation_link_rules", "url_evaluation_link_rules_1_1"))
    short = first["reported_beside_them"]["short links"]["new"]["medium_or_higher"]
    copies, similar = first["points"]["2"], first["points"]["3"]
    tricks = second["tricks"]
    assert short["warned"] == short["links"] and copies["warned"] == copies["links"]
    assert tricks["reached"] == tricks["tricks"]
    for part in (f"all {short['links']:,} genuine short links", f"all {copies['links']:,} lookalike names",
                 f"{tricks['tricks']} @ tricks", f"about {similar['warned']} of {similar['links']:,} genuine names"):
        assert part in RULES_TESTS, part


@pytest.mark.parametrize("width", [375, 1280])
def test_front_page_with_the_figures_and_the_meaning_of_the_name(app, client, open_page, width):
    landing(app, client, "3.1", rules=RULES)
    page = open_page("/", width=width, reduced_motion="reduce")
    assert page.inner_text("#rules-tests") == RULES_TESTS
    assert page.locator(".dots .on").count() == 65
    title, name, form = (page.locator(place).bounding_box() for place in ("h1", ".hero__name", "#reader-form"))
    assert title["y"] + title["height"] <= name["y"] <= title["y"] + title["height"] + 24
    assert name["y"] + name["height"] <= form["y"] and name["x"] == title["x"]
    assert page.evaluate("getComputedStyle(document.querySelector('.hero__name')).fontSize") == "16px"
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []


def test_landing_figures_are_those_of_the_fallback_while_that_is_in_use(app, client):
    result = json.loads((PROJECT_ROOT / "data/processed/url_evaluation_v2.1.json").read_text())
    part = result["fresh_test"]["all"]["v2.1"]["medium_or_high"]
    counts = part["confusion_matrix"]
    html = landing(app, client)
    assert_figures(html, "2.1", part["rows"], round(100 * counts["true_positive"] / part["phishing"]),
                   round(100 * counts["false_positive"] / part["legitimate"]))
    assert "3.1" not in html and "10,055" not in html


@pytest.mark.parametrize("state, words", [
    ({"version_3": "3.2"}, "don't have test results for the version"),
    ({"version_2": "2.0"}, "don't have test results for the version"),
    ({"version_3": "3.2", "rules": LinkRules("1.1", None, True)}, "don't have test results for the version"),
    ({"version_2": None}, "switched off at the moment")])
def test_landing_page_has_no_figures_without_a_test_of_what_is_in_use(app, client, state, words):
    html = landing(app, client, **state)
    assert words in html and "in 100" not in html and "rules had their own tests" not in html and '<span class="on">' not in html


def test_every_measurement_has_a_label():
    labels = re.search(r"const FEATURE_LABELS = \{(.*?)\n\};", source("static/js/main.js"), re.S).group(1)
    assert set(re.findall(r"^\s*(\w+): \[", labels, re.M)) == set(FEATURE_NAMES)


# --- Scans in the browser ----------------------------------------------------

def scan_link(page, link=BAIT):
    page.fill("#url-input", link)
    page.click("#scan-submit")
    page.wait_for_selector("#scan-submit:not([disabled])")


def models(app, score=0.9, message=0.8, similarity=0.0):
    attach_models(app, FakeUrlModel(score), FakeClassifier(message), FakeEncoder(similarity))


@pytest.mark.parametrize("score, name, title, advice", [
    (0.86, "High risk", "This link has strong warning signs", "Don't open it or type in any details."),
    (0.52, "Medium risk", "Be careful with this one",
     "Go to the company's own website or app instead of using this link."),
    (0.09, "Low risk", "No strong warning signs",
     "That doesn't prove it's safe: our score misses many dangerous links. Take care before you sign in or pay."),
])
def test_each_level_on_all_pages(app, user, open_page, score, name, title, advice):
    models(app, score)
    page = open_page("/check", account=user)
    scan_link(page, "https://www.news.example/today")
    assert page.inner_text("h1") == title
    assert page.inner_text("#summary .badge") == name
    assert f"Score {score:.2f} of 1" in page.inner_text("#summary")
    assert page.inner_text(".advice") == advice
    assert page.locator("#report-button").count() == (1 if score > 0.7 else 0)
    assert page.locator("#verdict-link strong").inner_text() == "news.example"
    page.wait_for_selector(".recent__row")           # loaded after the result is shown
    assert page.locator(".recent__row").count() == 1
    assert page.input_value("#url-input") == ""

    page.click("text=See every check")
    page.wait_for_selector(".checks")
    assert page.inner_text("h1") == title
    assert f"{score:.2f} of 1" in page.inner_text(".checks >> nth=0")
    assert "Example Registrar" in page.inner_text("#result-content")

    page.click("text=Your scans")
    page.wait_for_selector(".row")
    assert page.locator(".row").count() == 1
    assert page.inner_text(".row .badge") == name.split()[0]
    assert "Just now" in page.inner_text(".row")


def test_name_before_an_at_sign_is_called_out(app, user, open_page):
    models(app, 0.2)
    page = open_page("/check", account=user)
    scan_link(page)
    assert page.inner_text("h1") == "This link doesn't go where it says it does"
    assert page.inner_text("#verdict-text") == (
        "The name before the @ is bait. The highlighted part is the real site.")
    assert page.inner_text("#summary .badge") == "Low risk"


@pytest.mark.parametrize("score, shown", [(0.7, "0.70 of 1"), (0.7004, "0.7004 of 1"), (0.3996, "0.3996 of 1")])
def test_score_beside_a_limit_is_not_rounded_across_it(app, user, open_page, score, shown):
    models(app, score)
    page = open_page("/check", account=user)
    scan_link(page, "https://news.example/")
    assert f"Score {shown}" in page.inner_text("#summary")


@pytest.mark.parametrize("score, title", [(0.1, "No strong warning signs in the part we checked"),
                                          (0.9, "We found strong warning signs")])
def test_partial_result_is_marked_everywhere(app, user, open_page, score, title):
    models(app, score, message=RuntimeError("no answer"))
    page = open_page("/check", account=user)
    page.click("[data-kind=both]")
    page.fill("#message-input", "Hello there")
    scan_link(page, "https://news.example/")
    assert page.inner_text("h1") == title
    assert "Partial result: the message check couldn't be finished" in page.inner_text("#summary")
    if score < 0.4:
        assert "don't rely on this result" in page.inner_text(".advice")
    page.wait_for_selector(".recent__row")
    assert "Partial" in page.inner_text(".recent__row")
    page.click("text=See every check")
    page.wait_for_selector(".checks")
    assert "Partial result" in page.inner_text("#result-content")
    assert "Couldn't be finished" in page.inner_text(".checks >> nth=0")
    page.click("text=Your scans")
    page.wait_for_selector(".row")
    assert "Partial" in page.inner_text(".row")


def test_message_only(app, user, open_page):
    models(app, message=0.9)
    page = open_page("/check", account=user)
    page.click("[data-kind=message]")
    assert page.locator("#url-input").is_hidden()
    page.fill("#message-input", "urgent, open https://evil.example/a now")
    page.click("#scan-submit")
    page.wait_for_selector("#summary:not([hidden])")
    assert page.inner_text("h1") == "This message has strong warning signs"
    assert "The message rushes you: “urgent”." in page.inner_text("#noticed")
    assert "evil.example/a now" not in page.evaluate("sessionStorage.getItem('phishguard_last_result')")
    page.click("text=See every check")
    page.wait_for_selector(".checks")
    assert "https://evil.example/a" in page.inner_text("#result-content")
    assert page.locator("a[href*='evil']").count() == 0


def scan_message(page, message, url=None):
    page.click(f"[data-kind={'both' if url else 'message'}]")
    if url:
        page.fill("#url-input", url)
    page.fill("#message-input", message)
    page.click("#scan-submit")
    page.wait_for_selector("#summary:not([hidden])")


RISKY_MESSAGE = ('PayPal: your account is limited. <a href="https://evil.example/pay">www.paypal.com</a> '
                 "Coding test for the job: git clone the repo and run it.")


@pytest.mark.parametrize("width", [375, 1440])
def test_warnings_about_a_message(app, user, open_page, width):
    models(app, 0.1, message=0.1)
    page = open_page("/check", account=user, width=width)
    scan_message(page, RISKY_MESSAGE)
    assert page.inner_text("h1") == "Be careful with this one"
    noticed = page.inner_text("#noticed")
    assert "paypal.com" in noticed and "evil.example" in noticed
    assert f"{PRODUCT_NAME} does not scan the code or files" in noticed
    assert page.evaluate(LAYOUT) == []
    page.click("text=See every check")
    page.wait_for_selector(".outcomes")
    text = page.inner_text("#result-content")
    for part in ("Which checks ran", "Links in the message", "We checked 1 of 1 link.", "https://evil.example/pay",
                 "We didn't open them or look up their sites."):
        assert part in text, part
    assert page.locator("#result-content a[href*='evil'], #result-content a[href*='paypal']").count() == 0
    assert page.evaluate(LAYOUT) == []


@pytest.mark.parametrize("width", [375, 1440])
def test_unchecked_links_are_not_passed_over(app, user, open_page, width):
    models(app, 0.1, message=0.1)
    page = open_page("/check", account=user, width=width)
    scan_message(page, " ".join(f"https://site{n}.example/{'x' * 8}" for n in range(303)))
    assert page.inner_text("h1") == "Be careful with this one"
    assert "3 of the 303 links in the message were not checked" in page.inner_text("#limits")
    page.click("text=See every check")
    page.wait_for_selector(".outcomes")
    assert "We checked 300 of 303 links." in page.inner_text("#result-content")
    assert "283 more links not shown here" in page.inner_text("#result-content")
    assert page.locator("section", has_text="Links in the message").locator(".outcomes li").count() >= 20
    assert page.evaluate(LAYOUT) == []


def test_short_values_stay_on_one_line(app, user, open_page):
    models(app, 0.1)
    page = open_page("/check", account=user, width=375)
    scan_link(page)
    page.click("text=See every check")
    page.wait_for_selector(".wide .checks")
    lines = page.evaluate("""[...document.querySelectorAll('.checks dd')]
        .filter(cell => ['Yes', 'No'].includes(cell.textContent)).map(cell => {
          const words = document.createRange();
          words.selectNodeContents(cell);
          return words.getClientRects().length;
        })""")
    assert len(lines) > 5 and set(lines) == {1}
    assert page.evaluate(LAYOUT) == []


def test_parts_that_did_not_run_say_so(app, user, open_page):
    """The buttons are off without the message model, so this answer comes from the API."""
    models(app, 0.1, message=None)
    app.config["NLP_CLASSIFIER"] = None
    answer = user.scan(url="https://news.example/", message="Hello there").get_json()
    page = open_page("/check", account=user)
    keep_result(page, {**answer, "has_message": True})
    page.goto(page.url.replace("/check", "/result"))
    page.wait_for_selector(".outcomes")
    row = page.locator(".outcomes li", has_text="Wording of the message").inner_text()
    assert "Not checked" in row and "not turned on" in row and "Low risk" not in row
    assert "What this result leaves out" in page.inner_text("#result-content")


def test_saved_scan_says_that_its_warnings_are_not_kept(app, user, open_page):
    models(app, 0.1, message=0.1)
    user.scan(message=RISKY_MESSAGE)
    page = open_page("/history", account=user)
    page.click(".row >> nth=0")
    page.click("text=See every check")
    page.wait_for_selector(".checks")
    assert "but not which ones they were" in page.inner_text("#result-content")


@pytest.mark.parametrize("loaded", [False, True])
def test_message_checks_wait_for_the_model(app, client, user, open_page, loaded):
    """/health answers 200 in both cases: the message check is not needed to check links."""
    attach_models(app, FakeUrlModel(), FakeClassifier() if loaded else None, None)
    assert client.get("/api/v1/health").status_code == 200
    page = open_page("/check", account=user)
    page.wait_for_load_state("networkidle")
    for kind in ("message", "both"):
        option = page.locator(f"[data-kind={kind}]")
        assert option.is_enabled() is loaded
        assert ("Coming soon" in option.inner_text()) is not loaded


def test_reports(app, user, open_page):
    models(app, 0.9)
    page = open_page("/check", account=user)
    scan_link(page)
    page.click("#report-button")
    page.wait_for_selector("text=Your report was saved.")
    assert page.inner_text("#report-button") == "Confirmed as phishing"
    assert page.locator("#report-button").is_disabled()
    page.click("text=See every check")
    page.click("#report-button")
    page.wait_for_selector("text=You confirmed this scan before.")
    assert page.inner_text("#report-button") == "Already confirmed"
    assert len(run_sql("SELECT id FROM phishing_reports")) == 1


def test_report_without_anything_to_share_is_told_as_it_is(app, user, open_page):
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(0.9))
    page = open_page("/check", account=user)
    scan_message(page, "Hello, please answer today.")
    page.click("#report-button")
    page.wait_for_selector("text=nothing was added to the community list")
    assert "Your report was saved" not in page.inner_text("main")
    assert run_sql("SELECT id FROM phishing_reports") == []


def test_past_scan_can_be_opened_again(app, user, open_page):
    models(app, 0.9)
    user.scan(url=BAIT)
    models(app, 0.1)
    user.scan(url="https://news.example/")
    page = open_page("/history", account=user)
    page.wait_for_selector(".row")
    assert page.inner_text("h1") == "1 of your last 2 scans was high risk"
    page.click(".row >> nth=1")
    page.wait_for_selector("#summary:not([hidden])")
    assert page.url.endswith("/check")
    assert page.inner_text("#summary .badge") == "High risk"
    page.click(".recent__row >> nth=1")
    assert page.locator(".recent__row[aria-pressed=true]").count() == 1
    page.click(".recent__row >> nth=0")
    assert page.inner_text("#summary .badge") == "Low risk"
    page.click("text=See every check")
    page.wait_for_selector("text=This is a saved scan.")


def test_history_filters_and_empty_states(app, user, open_page):
    page = open_page("/history", account=user)
    page.wait_for_selector("text=Your scans will appear here.")
    assert page.inner_text("h1") == "You haven't checked anything yet"
    assert page.locator("#history-filters").is_hidden()
    page = open_page("/check", account=user)
    page.wait_for_selector("text=No scans yet.")
    page = open_page("/result", account=user)
    assert page.inner_text("h1") == "No result to show yet"

    for score in (0.9, 0.9, 0.1):
        models(app, score)
        user.scan(url="https://news.example/")
    page = open_page("/history", account=user)
    page.wait_for_selector(".row")
    assert page.inner_text("h1") == "2 of your last 3 scans were high risk"
    for level, count in (("high", 2), ("low", 1), ("medium", 0), ("all", 3)):
        page.click(f"[data-level={level}].pill")
        assert page.locator(".row").count() == count
        assert page.locator(".pill[aria-pressed=true]").count() == 1
    page.click("[data-level=medium].pill")
    assert page.inner_text("#history-list") == "None of these scans were medium risk."


# --- Signs in the address and public records ---------------------------------

SIGNS_LINK = "https://paypal.com@micros0ft-login.example.com:8443/verify"


@pytest.mark.parametrize("width, height", [(375, 812), (1280, 800)])
@pytest.mark.parametrize("score", [0.1, 0.9])
def test_signs_are_shown_as_facts(app, user, open_page, width, height, score):
    models(app, score)
    app.config["MODEL_VERSIONS"] = {"url": "2.1", "message": None, "attack_stories": None}
    page = open_page("/check", account=user, width=width, height=height)
    scan_link(page, SIGNS_LINK)
    noticed = page.inner_text("#noticed")
    for part in ("looks like Microsoft", "Everything before the @ is ignored", "no proof either way"):
        assert part in noticed, part
    assert page.evaluate(LAYOUT) == []
    page.click("text=See every check")
    page.wait_for_selector(".outcomes")
    text = page.inner_text("#result-content")
    for part in ("looks like Microsoft", "What we noticed is no proof.", "Version 2.1"):
        assert part in text, part
    assert text.count("Everything before the @") == 1        # said once, not by two parts of the page
    # The part about the model does not give a fact as its reason
    row = page.locator(".outcomes li", has_text="The link you entered").inner_text()
    assert "Microsoft" not in row
    if score < 0.4:
        assert "That doesn't prove it's safe: our score misses many" in text
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []


@pytest.mark.parametrize("width", [320, 375, 1280])
@pytest.mark.parametrize("link, score, title, words", [
    ("https://bit.ly/3example", 0.95, "We can't tell where this link goes", "including genuine ones"),
    ("https://micros0ft.com/", 0.2, "A low score, but look at the name", "Our score can miss such links"),
])
def test_how_to_read_the_level(app, user, open_page, width, link, score, title, words):
    models(app, score)
    page = open_page("/check", account=user, width=width)
    scan_link(page, link)
    assert page.inner_text("#verdict-title") == title and words in page.inner_text("#summary")
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    page.click("text=See every check")
    page.wait_for_selector(".outcomes")
    assert words in page.inner_text("#result-content") and page.evaluate(LAYOUT) == []
    page = open_page("/check", account=user, width=width)
    page.click(".recent__row >> nth=0")
    assert words in page.inner_text("#summary")


@pytest.mark.parametrize("width", [320, 375, 1280])
def test_a_long_site_name_in_a_sign_does_not_widen_the_page(app, user, open_page, width):
    models(app, 0.9)
    site = "a" * 63 + ".example"
    page = open_page("/check", account=user, width=width)
    scan_link(page, f"https://www.paypal.com.{site}/")
    assert site in page.inner_text("#noticed") and "PayPal" in page.inner_text("#noticed")
    assert page.evaluate(LAYOUT) == []
    page.click("text=See every check")
    page.wait_for_selector(".outcomes")
    assert page.evaluate(LAYOUT) == []


@pytest.mark.parametrize("width, height", [(375, 812), (1280, 800)])
def test_failed_lookups_are_not_shown_as_findings(app, user, open_page, lookups, width, height):
    models(app, 0.1)
    lookups.whois_error = lookups.dns_error = OSError("refused")
    page = open_page("/check", account=user, width=width, height=height)
    scan_link(page, "https://news.example.com/")
    page.click("text=See every check")
    records = page.locator("section", has_text="Public records about the site")
    records.wait_for()
    assert records.inner_text().count("Couldn't be checked") == 2
    assert "that says nothing about the site" in records.inner_text()
    assert "ound" not in records.locator(".checks").inner_text()     # neither Found nor Not found
    assert page.evaluate(LAYOUT) == []


def test_records_answered_in_part_and_not_looked_up(app, user, open_page, monkeypatch, lookups):
    import dns.resolver

    models(app, 0.1)
    answer = lookups.resolve
    lookups.records["A"] = ["203.0.113.7"]

    def resolve(name, record_type="A", *args, **kwargs):
        if record_type == "MX":
            raise dns.resolver.LifetimeTimeout()
        return answer(name, record_type)

    monkeypatch.setattr(lookups, "resolve", resolve)
    page = open_page("/check", account=user)
    for link, parts in (
        ("https://news.example.com/", ["203.0.113.7", "Mail servers\nCouldn't be checked", "Name servers\nNot found"]),
        ("http://192.168.0.1/", ["Not looked up, because the name is private"]),
    ):
        scan_link(page, link)
        page.click("text=See every check")
        records = page.locator("section", has_text="Public records about the site")
        records.wait_for()
        text = re.sub(r"\s*\n\s*", "\n", records.inner_text())
        for part in parts:
            assert part in text, (part, text)
        page.goto(page.url.replace("/result", "/check"))


# --- Refused and failed requests ---------------------------------------------

@pytest.mark.parametrize("path", PRIVATE)
def test_signed_out_visitors_are_asked_to_sign_in(app, client, path):
    response = client.get(path)
    assert response.status_code == 302
    assert response.headers["Location"] in (f"/sign-in?next={path}", f"/sign-in?next=%2F{path[1:]}")


def test_session_that_ended_shows_no_old_result(app, user, open_page):
    models(app, 0.1)
    page = open_page("/check", account=user)
    scan_link(page)
    page.wait_for_selector(".recent__row")
    run_sql("DELETE FROM user_sessions")
    scan_link(page, BAIT)
    assert page.inner_text("h1") == "You're signed out"
    assert page.locator("#summary").is_hidden() and page.locator("#noticed").is_hidden()
    assert page.input_value("#url-input") == BAIT
    assert page.evaluate("Object.keys(sessionStorage)") == ["tabbas_kept_link"]     # see test_kept_link.py
    page.click("#verdict-text a")
    page.wait_for_url("**/sign-in?next=*")
    assert page.input_value("[name=next]") == "/check"


def test_too_many_requests(app, user, open_page, monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 2)
    models(app, 0.1)
    page = open_page("/check", account=user)
    page.wait_for_selector("text=No scans yet.")
    scan_link(page)
    page.wait_for_selector("text=Your scans couldn't be loaded. Too many requests.")
    scan_link(page)
    assert page.inner_text("h1") == "Too many requests for now"
    assert re.search(r"Try again in \d+ (seconds|minutes)", page.inner_text("#verdict-text"))
    assert page.locator("#summary").is_hidden()


def test_missing_model(app, user, open_page):
    attach_models(app)
    page = open_page("/check", account=user)
    scan_link(page)
    assert page.inner_text("h1") == "This couldn't be finished"
    assert page.inner_text("#verdict-text")
    assert page.locator("#summary").is_hidden()
    assert page.input_value("#url-input") == BAIT


def test_missing_database(app, user, open_page, broken_database):
    """Nobody can be recognised without the database, so the page itself is refused."""
    page = open_page("/history", account=user)
    page.wait_for_load_state("networkidle")
    broken_database()
    assert page.reload().status == 503
    assert page.locator("h1").count() == 1 and page.locator("#history-list").count() == 0
    assert page.locator("main a").evaluate_all("all => all.map(link => [link.textContent, link.getAttribute('href')])") == [
        ["Go to the front page", "/"]]             # signing in would be refused too
    assert page.evaluate(LAYOUT) == []


def test_server_out_of_reach(user, open_page):
    page = open_page("/check", account=user, allow_problems=True)
    page.wait_for_load_state("networkidle")
    page.context.set_offline(True)
    scan_link(page)
    assert f"{PRODUCT_NAME} can't be reached." in page.inner_text("#verdict-text")


@pytest.mark.parametrize("text, message", [("", "Paste a link first."), ("hello", "doesn't look like a link"),
                                           ("https://a.example/" + "a" * 2100, "too long")])
def test_unusable_input_is_explained(user, open_page, text, message):
    page = open_page("/check", account=user)
    scan_link(page, text)
    assert message in page.inner_text("#scan-error")
    assert page.get_attribute("#url-input", "aria-invalid") == "true"
    assert page.evaluate("document.activeElement.id") == "url-input"


# --- Escaping ----------------------------------------------------------------

EVIL = f"https://evil.example/<img src=x onerror={CODE}>"
EVIL_TEXT = f"urgent <img src=x onerror={CODE}><svg onload={CODE}>"


def assert_clean(page):
    assert page.evaluate("window.hacked") is None
    assert page.locator("main img, main svg, main script:not([src])").count() == 0
    assert page.locator("a[href*='evil'], a[href^='javascript']").count() == 0


def test_scanned_text_is_never_run(app, user, open_page, monkeypatch):
    class Registrar:
        creation_date = expiration_date = None
        registrar = EVIL_TEXT

    monkeypatch.setattr("whois.whois", lambda *args, **kwargs: Registrar)
    models(app, 0.9, message=0.9)
    page = open_page("/check", account=user)
    page.click("[data-kind=both]")
    page.fill("#message-input", EVIL_TEXT)
    scan_link(page, EVIL)
    assert page.locator("#summary").is_visible(), page.inner_text("main")
    assert_clean(page)
    page.click("text=See every check")
    page.wait_for_selector(".checks")
    records = page.locator("section", has_text="Public records about the site")
    assert "<img src=x onerror" in records.inner_text()       # the registrar, as text
    assert_clean(page)
    page.click("text=Your scans")
    page.wait_for_selector(".row")
    assert_clean(page)
    page.goto(page.url.replace("/history", "/check"))
    page.wait_for_selector(".recent__row")
    assert_clean(page)


def test_every_field_of_an_answer_is_treated_as_text(user, open_page):
    """Even a server answer full of HTML changes nothing on the page."""
    page = open_page("/check", account=user)
    evil = f"<img src=x onerror={CODE}>"
    saved = {
        "scan_id": evil, "verdict": evil, "combined_score": 0.9, "url_scanned": evil, "partial": True,
        "checks_failed": [evil], "cues_detected": [evil],
        "url_result": {"url_score": 0.9, "features": {"url_length": evil, evil: evil},
                       "whois": {"registrar": evil, "domain_age_days": 3, "is_recently_registered": 1,
                                 "days_until_expiry": 5},
                       "dns": {"ip_address": evil, "ip_country_code": evil}},
        "nlp_result": {"nlp_score": 0.9, "cue_keywords_found": {evil: [evil]}, "embedded_urls": [evil]},
        "checks": {name: {"status": evil, "score": evil, "verdict": evil, "reasons": [evil]}
                   for name in ("message", "message_links", evil)},
        "warnings": [{"code": evil, "text": evil}], "notices": [evil], "link_signs": [evil],
        "model_versions": {"url": evil},
        "message_links": {"found": 1, "checked": 1, "not_checked": 0, "limit": 20, "links": [
            {"url": evil, "site": evil, "text": evil, "status": evil, "verdict": evil, "reasons": [evil]}]},
    }
    keep_result(page, saved)
    page.goto(page.url.replace("/check", "/result"))
    page.wait_for_selector(".checks")
    assert "<img" in page.inner_text("#result-content")
    assert_clean(page)


@pytest.mark.parametrize("saved", ["nonsense", "[]", "{}", "null", "5", '{"url_result": 5}', '{"combined_score": 0.9}'])
def test_unusable_saved_result(user, open_page, saved):
    page = open_page("/check", account=user)
    page.evaluate("saved => sessionStorage.setItem('phishguard_last_result', saved)", saved)
    page.goto(page.url.replace("/check", "/result"))
    assert page.inner_text("h1") == "No result to show yet"


# --- Answers that arrive late, and other findings of the review ---------------

def two_scans(app, user):
    models(app, 0.9)
    old = user.scan(url="https://old.example/").get_json()["scan_id"]
    models(app, 0.1)
    return old


def assert_shows_new_scan(page):
    assert page.inner_text("#verdict-link strong") == "new.example"
    assert page.inner_text("#summary .badge") == "Low risk"
    assert "new.example" in page.evaluate("sessionStorage.getItem('phishguard_last_result')")
    page.wait_for_selector(".recent__row:has-text('new.example')")
    assert page.locator(".recent__row").count() == 2


def test_failed_history_does_not_bring_back_an_old_scan(app, user, open_page):
    old = two_scans(app, user)
    page = open_page("/privacy", account=user)
    page.route("**/api/v1/history*", lambda route: route.fulfill(status=503, json={"error": "busy"}), times=1)
    page.goto(page.url.replace("/privacy", f"/check#scan-{old}"))
    page.wait_for_selector("text=Your scans couldn't be loaded.")
    scan_link(page, "https://new.example/")
    page.wait_for_selector(".recent__row")
    assert_shows_new_scan(page)


def test_late_history_does_not_replace_a_new_scan(app, user, open_page):
    old = two_scans(app, user)
    page = open_page("/privacy", account=user)
    page.add_init_script("""
        const send = window.fetch;
        let first = true;
        window.fetch = async (address, options) => {
            const answer = await send(address, options);
            if (String(address).includes('/history') && first) {
                first = false;
                await new Promise(resolve => { window.releaseHistory = resolve; });
            }
            return answer;
        };""")
    page.goto(page.url.replace("/privacy", f"/check#scan-{old}"))
    for _ in range(50):
        if page.evaluate("Boolean(window.releaseHistory)"):
            break
        page.wait_for_timeout(50)
    scan_link(page, "https://new.example/")
    assert_shows_new_scan(page)
    page.evaluate("releaseHistory()")
    page.wait_for_timeout(200)
    assert_shows_new_scan(page)


def test_what_is_typed_during_a_scan_stays(app, user, open_page):
    models(app, 0.1)
    page = open_page("/check", account=user)
    page.wait_for_load_state("networkidle")
    page.evaluate("""() => {
        const send = PhishAPI.scan;
        PhishAPI.scan = async payload => {
            await new Promise(resolve => { window.releaseScan = resolve; });
            return send(payload);
        };
    }""")
    page.fill("#url-input", BAIT)
    page.click("#scan-submit")
    page.fill("#url-input", "https://second.example/")
    page.click("[data-kind=both]")
    page.evaluate("releaseScan()")
    page.wait_for_selector("#scan-submit:not([disabled])")
    assert page.input_value("#url-input") == "https://second.example/"
    assert page.inner_text("#scan-submit") == "Check both"


def test_confirmed_scan_stays_confirmed_in_the_list(app, user, open_page):
    models(app, 0.9)
    page = open_page("/check", account=user)
    scan_link(page)
    page.click("#report-button")
    page.wait_for_selector("text=Your report was saved.")
    page.click(".recent__row")
    assert page.inner_text("#report-button") == "Confirmed as phishing"
    assert page.locator("#report-button").is_disabled()


def test_unknown_registration_is_not_called_a_missing_record(app, user, open_page, lookups):
    models(app, 0.1)
    lookups.whois_error = TimeoutError("no answer")
    page = open_page("/check", account=user)
    scan_link(page, "https://news.example/")
    assert "We couldn't find out when the site was registered." in page.inner_text("#noticed")
    scan_link(page, "http://192.168.0.1/")
    assert "registered" not in page.inner_text("#noticed")


def test_at_sign_is_noticed(app, user, open_page):
    models(app, 0.1)
    page = open_page("/check", account=user)
    scan_link(page, "https://news.example@other.example/")
    assert "Everything before the @ is ignored." in page.inner_text("#noticed")
    page.click(".recent__row")                       # for a saved scan the address is read again
    assert "Everything before the @ is ignored." in page.inner_text("#noticed")
    assert "stood out" not in page.inner_text("#noticed")


def test_refused_link_gets_a_plain_message(user, open_page):
    page = open_page("/check", account=user)
    scan_link(page, "https://news.example/a\x00b")
    assert f"{PRODUCT_NAME} couldn't read that." in page.inner_text("#verdict-text")
    scan_link(page, "https://news.example/" + "é" * 1100)
    assert "too long" in page.inner_text("#scan-error")
    scan_link(page, "bob.smith@mail.example")
    assert "looks like an email address" in page.inner_text("#scan-error")


def test_links_in_a_message_are_marked_and_cleaned(user, open_page):
    page = open_page("/check", account=user)
    keep_result(page, {
        "combined_score": 0.9, "verdict": "HIGH_RISK", "has_message": True,
        "nlp_result": {"nlp_score": 0.9, "embedded_urls": ["https://bank.example@evil.example/\u202egnp.exe"]}})
    page.goto(page.url.replace("/check", "/result"))
    item = page.locator("#result-content li")
    assert item.locator("strong").inner_text() == "evil.example"
    assert "\u202e" not in item.text_content()


# --- Layout, keyboard and contrast -------------------------------------------

LAYOUT = """() => {
  const problems = [];
  if (document.documentElement.scrollWidth > innerWidth) problems.push('scrolls sideways');
  for (const node of document.querySelectorAll('body *')) {
    if (!node.checkVisibility({visibilityProperty: true}) || node.closest('.visually-hidden, .skip-link, #deck')) continue;
    const box = node.getBoundingClientRect();
    if (box.right > innerWidth + 1 || box.left < -1) problems.push(`outside: ${node.className || node.tagName}`);
    const style = getComputedStyle(node);
    if (!node.matches('input, textarea, .recent__name') && style.overflowX !== 'visible'
        && node.scrollWidth > node.clientWidth + 1) problems.push(`cut off: ${node.className}`);
    if (node.matches('a, button, input, textarea') && (box.height < 43.9 || box.width < 43.9)) {
      problems.push(`small target: ${node.textContent.trim() || node.id} ${box.width}x${box.height}`);
    }
  }
  return problems;
}"""


@pytest.mark.parametrize("width", WIDTHS)
def test_layout(app, user, open_page, width):
    models(app, 0.52, message=RuntimeError("no answer"))
    user.scan(url="https://" + "bank.example." * 8 + "a-very-long-name-without-any-end.example/" + "x" * 200,
              message="W" * 300)
    models(app, 0.9, message=RuntimeError("no answer"))
    user.scan(message="W" * 300, url="https://" + "a" * 63 + "." + "b" * 63 + ".example/")

    for path in PAGES:
        for account in (None, user):
            page = open_page(path, width=width, account=account)
            page.wait_for_load_state("networkidle")
            assert page.evaluate(LAYOUT) == [], (path, bool(account))
    for row in (0, 1):
        page = open_page("/check", account=user, width=width)
        page.click(f".recent__row >> nth={row}")
        assert page.evaluate(LAYOUT) == [], "result"
        page.click("text=See every check")
        page.wait_for_selector(".checks")
        assert page.evaluate(LAYOUT) == [], "every check"
    page.click("text=Your scans")
    page.wait_for_selector(".row")
    assert page.evaluate(LAYOUT) == [], "scans"


@pytest.mark.parametrize("size", [1, 2])
@pytest.mark.parametrize("width", [320, 390, 1280])
def test_cards_show_their_whole_text(open_page, width, size):
    """Also with the text at twice its size."""
    page = open_page("/", width=width, reduced_motion="reduce")
    page.evaluate("""size => [...document.querySelectorAll('body, body *')]
        .map(node => [node, parseFloat(getComputedStyle(node).fontSize)])
        .forEach(([node, pixels]) => { node.style.fontSize = `${pixels * size}px`; })""", size)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    for card in page.locator(".card").all():
        assert card.evaluate("card => card.scrollHeight <= card.clientHeight && card.scrollWidth <= card.clientWidth")


@pytest.mark.parametrize("path", PAGES)
def test_keyboard_reaches_every_control_with_a_visible_outline(app, user, open_page, path):
    models(app)
    user.scan(url=BAIT)
    page = open_page(path, account=user)
    page.wait_for_load_state("networkidle")
    controls = page.evaluate("""() => [...document.querySelectorAll('a, button, input, textarea')]
        .filter(node => node.checkVisibility() && !node.disabled).length""")
    seen = set()
    for _ in range(controls):
        page.keyboard.press("Tab")
        number, outline = page.evaluate("""() => {
            const node = document.activeElement, style = getComputedStyle(node);
            return [[...document.querySelectorAll('*')].indexOf(node), `${style.outlineStyle} ${style.outlineWidth}`]}""")
        assert outline == "solid 3px"
        seen.add(number)
    assert len(seen) == controls


def test_scan_by_keyboard_only(app, user, open_page):
    models(app, 0.9)
    page = open_page("/check", account=user)
    page.focus("#url-input")
    page.keyboard.type(BAIT)
    page.keyboard.press("Enter")
    page.wait_for_selector("#report-button")
    page.focus("#report-button")
    page.keyboard.press("Enter")
    page.wait_for_selector("text=Your report was saved.")


CONTRAST = """() => {
  const light = text => {
    const [r, g, b] = text.match(/[\\d.]+/g).map(value => value / 255)
      .map(value => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const behind = node => {
    for (; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.backgroundImage !== 'none') return 'rgb(255, 179, 26)';
      if (style.backgroundColor !== 'rgba(0, 0, 0, 0)') return style.backgroundColor;
    }
    return 'rgb(255, 255, 255)';
  };
  const poor = [];
  for (const node of document.querySelectorAll('body *')) {
    const hasText = [...node.childNodes].some(child => child.nodeType === 3 && child.data.trim());
    if (!hasText || !node.checkVisibility()) continue;
    const pair = [light(getComputedStyle(node).color), light(behind(node))].sort((a, b) => b - a);
    const ratio = (pair[0] + 0.05) / (pair[1] + 0.05);
    if (ratio < 4.5) poor.push(`${node.textContent.trim().slice(0, 40)}: ${ratio.toFixed(2)}`);
  }
  return poor;
}"""


def test_contrast(app, user, open_page):
    """Text against its background, at least 4.5 to 1 as in WCAG AA."""
    for score in (0.1, 0.5, 0.9):
        models(app, score)
        user.scan(url=BAIT)
    attach_models(app)
    for path, account in [(path, account) for path in PAGES for account in (None, user)]:
        page = open_page(path, reduced_motion="reduce", account=account)
        page.wait_for_load_state("networkidle")
        assert page.evaluate(CONTRAST) == [], path
    page = open_page("/history", account=user)
    page.wait_for_selector(".row")
    assert page.evaluate(CONTRAST) == []
    page.click(".row")
    page.wait_for_selector("#summary:not([hidden])")
    assert page.evaluate(CONTRAST) == []


@pytest.mark.parametrize("path", PAGES)
def test_every_field_has_a_label(user, open_page, path):
    page = open_page(path, account=user)
    assert page.evaluate("""() => [...document.querySelectorAll('input, textarea')]
        .filter(node => !node.labels.length).length""") == 0
    assert page.evaluate("""() => [...document.querySelectorAll('a, button')]
        .filter(node => !node.textContent.trim()).length""") == 0


# --- Animation ---------------------------------------------------------------

def deck_state(page):
    return page.evaluate("[...document.querySelectorAll('#deck .card')].map(card => card.className + card.dataset.place).join()")


def test_examples_move_and_can_be_paused(open_page):
    page = open_page("/")
    page.clock.install()
    page.reload()
    first = deck_state(page)
    page.clock.run_for(4000)
    assert deck_state(page) != first
    page.click("#deck-pause")
    assert page.inner_text("#deck-pause") == "Play the examples"
    paused = deck_state(page)
    page.clock.run_for(20000)
    assert deck_state(page) == paused
    page.click("#deck-pause")
    page.clock.run_for(4000)
    assert deck_state(page) != paused


def test_examples_stop_in_a_hidden_tab(open_page):
    page = open_page("/")
    page.clock.install()
    page.reload()
    hide = """hidden => {
        Object.defineProperty(document, 'hidden', {value: hidden, configurable: true});
        document.dispatchEvent(new Event('visibilitychange'));
    }"""
    page.evaluate(hide, True)
    hidden = deck_state(page)
    page.clock.run_for(20000)
    assert deck_state(page) == hidden
    page.evaluate(hide, False)
    page.clock.run_for(4000)
    assert deck_state(page) != hidden


def test_reduced_motion_shows_a_still_page(open_page):
    page = open_page("/", reduced_motion="reduce")
    assert page.locator("#deck-pause").is_hidden()
    still = deck_state(page)
    assert "is-read is-done0" in still
    page.locator("#limits").scroll_into_view_if_needed()
    page.wait_for_timeout(1500)
    assert deck_state(page) == still
    assert page.evaluate("document.getAnimations().length") == 0


def test_photo_keeps_its_place_while_loading(open_page):
    page = open_page("/")
    image = page.locator(".friend__photo")
    assert image.get_attribute("alt") == "A woman looks over a man's shoulder at the phone in his hand."
    assert image.get_attribute("width") and image.get_attribute("height")
    before = image.bounding_box()["height"]
    image.scroll_into_view_if_needed()
    image.evaluate("image => image.decode()")
    assert before > 100 and image.bounding_box()["height"] == before


def test_landing_page_reads_without_scripts(open_page):
    page = open_page("/", java_script_enabled=False)
    assert "this link really goes to verify-account.example." in page.inner_text("#reading")
    assert "Reading your own link needs JavaScript" in page.inner_text("main")
    assert page.locator("#deck-pause").is_hidden()
