"""
The sign-up, sign-in and account pages in a real browser: what people see, what the
keyboard reaches and what the browser keeps.  tests/test_accounts_*.py test the rules
behind them without a browser.
"""

import json
import re

import pytest

from backend.accounts.keyed import new_secret
from config.product import PRODUCT_NAME
from tests.conftest import GOOD_PASSWORD, FakeUrlModel, attach_models, code_in, count_rows, mails_to, run_sql
from tests.test_pages import CONTRAST, LAYOUT, scan_link

EMAIL = "grace@example.com"
OTHER_PASSWORD = "quiet harbour lantern fog"
HINT = "At least 12 characters. A few random words work well."
SIGNED_OUT = ["/sign-up", "/sign-in", "/confirm-email", "/resend-confirmation", "/forgot-password", "/reset-password",
              "/change-email"]
SIGNED_IN = ["/account", "/account/delete-scans", "/account/delete"]
LAST = "sessionStorage.getItem('phishguard_last_result')"


def press(page, name):
    """Press a button and wait for the page that answers."""
    with page.expect_navigation():
        page.click(f"main button:text-is('{name}')")


def sign_up(page, email=EMAIL, password=GOOD_PASSWORD):
    page.fill("#email", email)
    page.fill("#password", password)
    press(page, "Create account")


def follow(page, path, code):
    """Open an email link in the test's own browser."""
    page.goto("about:blank")
    page.goto(f"{page.site}{path}#{code}")


@pytest.fixture
def browse(open_page, site):
    def open_it(path, **options):
        page = open_page(path, **options)
        page.site = site
        return page

    return open_it


# --- The whole way -----------------------------------------------------------

def test_from_sign_up_to_a_deleted_account(app, browse):
    attach_models(app, FakeUrlModel(0.1))
    page = browse("/sign-up")
    sign_up(page)
    assert page.inner_text("h1") == "Check your email"
    assert EMAIL in page.inner_text("main")

    [mail] = mails_to(EMAIL)
    follow(page, "/confirm-email", code_in(mail))
    page.fill("#password", GOOD_PASSWORD)
    press(page, "Confirm and sign in")
    assert page.url == page.site + "/check"

    scan_link(page, "https://news.example/")
    assert page.inner_text("#verdict-link strong") == "news.example"
    page.click("text=Your scans")
    page.wait_for_selector(".row")
    assert page.locator(".row").count() == 1

    page.click(".site-nav a:text-is('Account')")
    page.fill("#token-name", "Home script")
    page.fill("#token-password", GOOD_PASSWORD)
    press(page, "Create token")
    token = page.input_value("#new-token-value")
    assert len(token) >= 43
    page.goto(page.site + "/account")
    assert token not in page.content() and "Home script" in page.inner_text(".tokens")
    press(page, "Turn off")
    assert "You have no tokens." in page.inner_text("#tokens")

    page.click("text=Delete all scans")
    page.fill("#password", GOOD_PASSWORD)
    press(page, "Delete all scans")
    assert "All your scans were deleted." in page.inner_text("main")
    assert count_rows("scan_records") == 0
    assert page.evaluate(LAST) is None

    page.click("text=Delete account")
    page.fill("#password", GOOD_PASSWORD)
    press(page, "Delete account")
    assert "Your account was deleted." in page.inner_text("main")
    assert count_rows("users") == 0
    page.goto(page.site + "/check")
    assert "/sign-in" in page.url


def test_forgotten_password(account, browse):
    page = browse("/sign-in")
    page.click("text=Forgot password?")
    page.fill("#email", account.email)
    press(page, "Send link")
    assert page.inner_text("h1") == "Check your email"
    code = code_in(mails_to(account.email)[-1])
    follow(page, "/reset-password", code)
    text = page.inner_text("#reset-effects")
    assert "signed out on every device" in text and "All your API tokens are turned off" in text
    page.fill("#password", "short")
    press(page, "Save new password")
    assert page.get_attribute("#password", "aria-invalid") == "true"
    page.fill("#password", OTHER_PASSWORD)            # the first try did not use the link up
    press(page, "Save new password")
    assert "/sign-in" in page.url and "Your password was changed." in page.inner_text("main")
    page.fill("#email", account.email)
    page.fill("#password", OTHER_PASSWORD)
    press(page, "Sign in")
    assert page.url == page.site + "/check"


NEW_EMAIL = "grace.new@example.com"


def ask_for_new_address(page, address=NEW_EMAIL, password=GOOD_PASSWORD):
    page.fill("#new-email", address)
    page.fill("#email-password", password)
    press(page, "Change email address")


@pytest.mark.parametrize("width", [375, 1280])
def test_change_of_the_email_address(account, browse, width):
    page = browse("/account", account=account, width=width)
    ask_for_new_address(page)
    assert page.inner_text("h1") == "Check your email" and page.evaluate(LAYOUT) == []
    assert run_sql("SELECT email FROM users") == [{"email": account.email}]       # nothing has changed yet
    [mail] = mails_to(NEW_EMAIL)
    follow(page, "/change-email", code_in(mail))
    assert page.inner_text("h1") == "Confirm your new email address"
    assert account.email not in page.inner_text("main") and NEW_EMAIL not in page.content()
    page.fill("#password", "a wrong long password")
    press(page, "Change email address")
    assert page.inner_text("#password-error") and page.evaluate("document.activeElement.id") == "password"
    page.fill("#password", GOOD_PASSWORD)                # the code is still in the form
    page.focus("#password")
    with page.expect_navigation():
        page.keyboard.press("Enter")
    assert page.url == page.site + "/account?done=email-changed"
    assert "Your email address was changed. Your other devices are signed out." in page.inner_text(".done")
    assert NEW_EMAIL in page.inner_text(".band")


def test_change_finished_by_somebody_who_is_not_signed_in(account, browse):
    page = browse("/account", account=account)
    ask_for_new_address(page)
    other = browse("/change-email#" + code_in(mails_to(NEW_EMAIL)[0]))
    assert account.email not in other.content() and NEW_EMAIL not in other.content()
    other.fill("#password", GOOD_PASSWORD)
    press(other, "Change email address")
    assert "/sign-in" in other.url
    assert "Your email address was changed. Sign in with the new one." in other.inner_text(".done")


def test_answer_to_a_change_tells_nothing_about_the_address(account, new_account, browse):
    new_account("taken@example.com")
    texts = set()
    for address in ("taken@example.com", "free@example.com"):
        page = browse("/account", account=account)
        ask_for_new_address(page, address)
        text = page.inner_text("main")
        texts.add(text.replace(address, "ADDRESS"))
        assert "If the address can be used, the email has a link." in text and "notice to your present address" in text
        assert page.locator("main a").evaluate_all("all => all.map(link => link.getAttribute('href'))") == ["/account"]
    assert len(texts) == 1


def test_mistakes_in_a_change_are_shown_beside_the_field(account, browse):
    page = browse("/account", account=account)
    ask_for_new_address(page, "not an address")
    assert page.inner_text("#new-email-error") and page.input_value("#new-email") == "not an address"
    assert page.evaluate("document.activeElement.id") == "new-email"
    ask_for_new_address(page, password="a wrong long password")
    assert page.inner_text("#email-password-error") and page.input_value("#new-email") == NEW_EMAIL
    assert mails_to(NEW_EMAIL) == []


# --- Words and parts ---------------------------------------------------------

@pytest.mark.parametrize("path", ["/sign-up", "/sign-in"])
def test_address_is_shown_beside_the_form(browse, path):
    from config.settings import settings

    page = browse(path)
    side = page.locator(".split__side")
    assert side.locator("h2").inner_text() == "Before you type a password, read the address"
    assert "That goes for us too. If the highlighted part looks different in your browser, don't sign in." in side.inner_text()
    assert side.locator("#own-address").inner_text() == settings.SITE_URL
    form, side = page.locator(".split__form").bounding_box(), side.bounding_box()
    assert side["x"] == 0 and form["x"] >= side["width"] - 1 and abs(form["width"] - side["width"]) < 2


@pytest.mark.parametrize("address, marked", [("https://tabbas.example", "tabbas.example"),
                                           ("https://www.tabbas.example", "tabbas.example")])
def test_real_site_is_marked_in_our_own_address(browse, monkeypatch, address, marked):
    from config.settings import settings

    monkeypatch.setattr(settings, "SITE_URL", address)
    page = browse("/sign-in")
    assert page.inner_text("#own-address") == address
    assert page.inner_text("#own-address .link-site") == marked


@pytest.mark.parametrize("path", ["/sign-up", "/sign-in"])
@pytest.mark.parametrize("width", [320, 390])
def test_form_comes_first_on_a_phone(browse, path, width):
    page = browse(path, width=width, height=844)
    button = page.locator("main button[type=submit]").bounding_box()
    assert button["y"] + button["height"] < 844              # reached without scrolling
    assert page.locator(".split__side").bounding_box()["y"] > button["y"]


@pytest.mark.parametrize("path, field", [("/sign-up", "#password"), ("/reset-password#x", "#password"),
                                         ("/account", "#new-password")])
def test_password_hint(account, browse, path, field):
    page = browse(path, account=account if path == "/account" else None)
    hint = page.get_attribute(field, "aria-describedby")
    assert page.inner_text(f"#{hint}") == HINT
    assert page.get_attribute(field, "autocomplete") == "new-password"


def test_sign_up_links_to_the_privacy_page(browse):
    assert browse("/sign-up").locator("main a[href='/privacy']").count() == 1


def test_password_managers_can_tell_the_fields(account, browse):
    for path, wanted in (("/sign-up", ["username", "new-password"]), ("/sign-in", ["username", "current-password"])):
        page = browse(path)
        assert page.evaluate("[...document.querySelectorAll('main input:not([type=hidden])')].map(x => x.autocomplete)") == wanted
    for path in SIGNED_IN:
        page = browse(path, account=account)
        forms = page.locator("form:has(input[type=password])")
        assert forms.count() >= 1
        for form in forms.all():
            assert form.locator("input[autocomplete=username]").input_value() == account.email


@pytest.mark.parametrize("path", ["/", "/privacy"])
def test_navigation(account, browse, path):
    links = "[...document.querySelectorAll('.site-nav a:not(.wide-only)')].map(link => [link.textContent, link.getAttribute('href')])"
    assert browse(path).evaluate(links) == [["Sign in", "/sign-in"], ["Create an account", "/sign-up"]]
    assert browse(path, account=account).evaluate(links) == [
        ["Check", "/check"], ["Your scans", "/history"], ["Account", "/account"]]


def test_account_page(account, browse):
    page = browse("/account", account=account)
    assert page.inner_text("h1") == "Your account"
    assert account.email in page.inner_text(".band")
    assert page.locator(".facts h2").all_inner_texts() == ["Email address", "Password", "Tokens for developers",
                                                           "Your data"]
    assert (f"You don't need one to use {PRODUCT_NAME} here. Create a token only to connect your own app or script."
            in page.inner_text("#tokens"))
    for button in page.locator("#data .button").all():
        style = button.evaluate("node => [getComputedStyle(node).borderTopColor, getComputedStyle(node).backgroundColor]")
        assert style == ["rgb(156, 28, 46)", "rgb(255, 255, 255)"]


def test_delete_pages_say_what_goes_and_what_stays(account, browse):
    scans = browse("/account/delete-scans", account=account).inner_text("main")
    everything = browse("/account/delete", account=account).inner_text("main")
    for text in (scans, everything):
        assert "What goes" in text and "What stays" in text and "can't undo" in text
        assert "doesn't say who answered" in text and "keeps the site and the path of each link" in text
        assert "nothing after a ? or #" in text and "full link" not in text
        assert "log file and any backups" in text
    assert "scrambled form of your address" in everything and "For 2 days" in everything
    assert "end within a day" in everything and "up to a day" not in everything
    assert "Your account, your password and your tokens stay" in scans


def test_privacy_page_names_what_the_code_does(client):
    text = re.sub(r"<[^>]+>|\s+", " ", client.get("/privacy").get_data(as_text=True))
    text = re.sub(r"\s+", " ", text)
    for fact in ("7 days without use", "30 days at most", "90 days", "three cookies", "The links work for 1 hour",
                 "within 7 days", "gone within a day", "for 2 days", "that ends when the 2 days are over",
                 "no other trace of old addresses", "the site and the path of the link", "anything after a ? or #",
                 "change your email address", "A new email address you asked for", "a link to confirm a new address",
                 "a notice to your present address", "for that address for 24 hours", "at its next run", "at most about once an hour", "It doesn't say who used it", "1 hour after you typed it", "your IP address",
                 "Your IP address", "Delete all scans", "Delete your account", "your answers are taken out of the counts"):
        assert fact in text, fact
    assert "it isn't saved" not in text and "up to a day" not in text
    assert "no delete button" not in text.lower() and "Forget my token" not in text


# --- Mistakes ----------------------------------------------------------------

@pytest.mark.parametrize("email, password, wrong", [
    ("not an address", GOOD_PASSWORD, ["email"]), (EMAIL, "short", ["password"]),
    ("", "", ["email", "password"]), (EMAIL, f"my {PRODUCT_NAME} password", ["password"])])
def test_sign_up_mistakes_are_shown_beside_the_field(browse, email, password, wrong):
    page = browse("/sign-up")
    sign_up(page, email, password)
    assert page.locator("[aria-invalid=true]").evaluate_all("all => all.map(x => x.id)") == wrong
    for name in wrong:
        assert f"{name}-error" in page.get_attribute(f"#{name}", "aria-describedby").split()
        assert page.inner_text(f"#{name}-error")
    assert page.evaluate("document.activeElement.id") == wrong[0]
    assert page.input_value("#email") == email
    assert page.input_value("#password") == ""
    assert count_rows("users") == 0


def test_sign_in_mistake_is_general_and_read_out(account, browse):
    seen = set()
    for email, password in ((account.email, "a wrong long password"), ("nobody@example.com", GOOD_PASSWORD)):
        page = browse("/sign-in?next=/history")
        page.fill("#email", email)
        page.fill("#password", password)
        press(page, "Sign in")
        assert page.get_attribute("#form-error", "role") == "alert"
        assert page.evaluate("document.activeElement.id") == "form-error"
        assert page.input_value("#email") == email and page.input_value("#password") == ""
        assert page.input_value("[name=next]") == "/history"
        seen.add(page.inner_text("#form-error"))
    assert len(seen) == 1


def test_account_page_mistakes(account, browse):
    page = browse("/account", account=account)
    page.fill("#current-password", "a wrong long password")
    page.fill("#new-password", OTHER_PASSWORD)
    press(page, "Change password")
    assert page.inner_text("#current-password-error")
    assert page.evaluate("document.activeElement.id") == "current-password"
    page.fill("#token-name", "Mine")
    page.fill("#token-password", "a wrong long password")
    press(page, "Create token")
    assert page.inner_text("#token-password-error") and page.input_value("#token-name") == "Mine"
    for path, name in (("/account/delete-scans", "Delete all scans"), ("/account/delete", "Delete account")):
        page.goto(page.site + path)
        page.fill("#password", "a wrong long password")
        press(page, name)
        assert page.inner_text("#password-error")
    assert count_rows("users") == 1 and count_rows("api_consumers") == 0


# --- Email links -------------------------------------------------------------

@pytest.mark.parametrize("path", ["/confirm-email", "/reset-password", "/change-email"])
def test_code_moves_out_of_the_address(browse, path):
    first, second = new_secret(), new_secret()
    page = browse(f"{path}#{first}")
    assert page.url == page.site + path
    assert page.input_value("#code") == first
    assert page.locator("#code-missing").is_hidden()
    assert not any(first in address.split("#")[0] for address in page.requested)
    assert page.evaluate("JSON.stringify([{...sessionStorage}, {...localStorage}])") == "[{},{}]"

    page.evaluate("code => { location.hash = code; }", second)      # another link in the same tab
    page.wait_for_function("code => document.getElementById('code').value === code", arg=second)
    assert page.url == page.site + path


def test_every_real_code_is_taken_from_the_address(browse):
    """Hundreds of codes from the real generator, also those that start with - or _."""
    page = browse("/confirm-email")
    codes = [new_secret() for _ in range(500)]
    codes += [mark + code[1:] for mark in "-_" for code in codes[:5]]
    refused = page.evaluate("""codes => codes.filter(code => {
        history.replaceState(null, '', '#' + code);
        return codeInAddress() !== code;
    })""", codes)
    assert refused == []


@pytest.mark.parametrize("path", ["/confirm-email", "/reset-password", "/change-email"])
@pytest.mark.parametrize("has_code", [False, True])
def test_the_skip_link_is_no_code(browse, path, has_code):
    code = new_secret() if has_code else ""
    page = browse(f"{path}#{code}" if has_code else path)
    page.focus(".skip-link")
    page.keyboard.press("Enter")
    page.wait_for_function("location.hash === '#main'")
    page.wait_for_timeout(100)
    assert page.input_value("#code") == code
    assert page.locator("main button[type=submit]").is_disabled() is not has_code
    assert page.locator("#code-missing").is_visible() is not has_code
    page = browse(f"{path}#main")                           # also when the page is opened like this
    assert page.input_value("#code") == "" and page.locator("main button[type=submit]").is_disabled()


@pytest.mark.parametrize("path", ["/confirm-email", "/reset-password", "/change-email"])
def test_page_without_a_code_says_so(browse, path):
    page = browse(path)
    assert page.locator("#code-missing").is_visible()
    assert page.locator("main button[type=submit]").is_disabled()


def test_opening_a_link_uses_nothing_up(browse):
    page = browse("/sign-up")
    sign_up(page)
    code = code_in(mails_to(EMAIL)[0])
    for _ in range(3):
        follow(page, "/confirm-email", code)
        page.wait_for_load_state("networkidle")
    assert run_sql("SELECT used_at FROM email_links") == [{"used_at": None}]
    assert run_sql("SELECT confirmed_at FROM users") == [{"confirmed_at": None}]
    page.fill("#password", "a wrong long password")
    press(page, "Confirm and sign in")
    assert page.inner_text(".form-error")
    assert "Forgot password" in page.inner_text("main")
    page.fill("#password", GOOD_PASSWORD)                  # the code is still in the form
    press(page, "Confirm and sign in")
    assert page.url == page.site + "/check"


# --- What the browser keeps --------------------------------------------------

OLD_TOKEN = """for (const store of [sessionStorage, localStorage]) {
    if (!sessionStorage.getItem('planted-' + (store === localStorage))) store.setItem('phishguard_api_token', 'old-secret');
    sessionStorage.setItem('planted-' + (store === localStorage), '1');
}"""


@pytest.mark.parametrize("path", ["/", "/privacy", "/sign-in", "/check"])
def test_old_token_is_cleared_from_the_browser(account, browse, path):
    page = browse("/privacy", account=account if path == "/check" else None)
    page.add_init_script(OLD_TOKEN)
    page.goto(page.site + path)
    page.wait_for_load_state("networkidle")
    assert page.evaluate("sessionStorage.getItem('planted-true')") == "1"
    assert page.evaluate("[sessionStorage.getItem('phishguard_api_token'), localStorage.getItem('phishguard_api_token')]") == [None, None]


@pytest.mark.parametrize("button", ["Sign out", "Sign out everywhere"])
def test_last_result_goes_with_the_session(app, account, browse, button):
    attach_models(app, FakeUrlModel(0.1))
    page = browse("/check", account=account)
    scan_link(page, "https://news.example/")
    page.goto(page.site + "/account")
    assert "news.example" in page.evaluate(LAST)
    press(page, button)
    assert page.evaluate(LAST) is None
    page.go_back()
    page.wait_for_load_state("networkidle")
    assert account.email not in page.inner_text("body")


def test_last_result_is_not_shown_to_another_account(app, account, new_account, browse):
    attach_models(app, FakeUrlModel(0.1))
    page = browse("/check", account=account)
    scan_link(page, "https://news.example/")
    other = new_account("other@example.com")
    page.context.add_cookies([{"name": "tabbas_session", "value": other.session_id, "url": page.site}])
    page.goto(page.site + "/result")
    assert page.inner_text("h1") == "No result to show yet"
    assert "news.example" not in page.content() and page.evaluate(LAST) is None


def test_scripts_cannot_read_the_session(account, browse):
    page = browse("/check", account=account)
    assert page.evaluate("document.cookie") == ""
    assert account.session_id not in page.content()


def test_landing_reader_works_without_an_account(browse):
    page = browse("/")
    page.fill("#reader-input", "https://bank.example@other.example/")
    before = len(page.requested)
    page.click("text=Read this link")
    assert page.inner_text("#reading-link strong") == "other.example"
    assert len(page.requested) == before


# --- Clicks, keyboard, layout and contrast -----------------------------------

def test_double_click_sends_one_request(account, browse):
    page = browse("/account", account=account)
    page.fill("#token-name", "Once")
    page.fill("#token-password", GOOD_PASSWORD)
    page.dblclick("main button:text-is('Create token')")
    page.wait_for_selector("#new-token")
    assert count_rows("api_consumers") == 1


def test_new_token_can_be_copied(account, browse):
    page = browse("/account", account=account, permissions=["clipboard-read", "clipboard-write"])
    page.fill("#token-name", "Copy me")
    page.fill("#token-password", GOOD_PASSWORD)
    press(page, "Create token")
    assert page.evaluate("document.activeElement.id") == "new-token"
    page.click("#copy-token")
    page.wait_for_selector("text=Copied.")
    assert page.evaluate("navigator.clipboard.readText()") == page.input_value("#new-token-value")


def test_token_name_is_treated_as_text(account, browse):
    evil = "<img src=x onerror=window.hacked=1>"
    page = browse("/account", account=account)
    page.fill("#token-name", evil)
    page.fill("#token-password", GOOD_PASSWORD)
    press(page, "Create token")
    assert evil in page.inner_text(".tokens")
    assert page.evaluate("window.hacked") is None and page.locator("main img").count() == 0


def test_sign_in_by_keyboard_only(account, browse):
    page = browse("/sign-in")
    page.focus("#email")
    page.keyboard.type(account.email)
    page.keyboard.press("Tab")
    page.keyboard.type(account.password)
    with page.expect_navigation():
        page.keyboard.press("Enter")
    assert page.url == page.site + "/check"


@pytest.mark.parametrize("path", SIGNED_OUT + SIGNED_IN)
def test_keyboard_reaches_every_control(account, browse, path):
    page = browse(f"{path}#{new_secret()}", account=account if path in SIGNED_IN else None)
    controls = page.evaluate("""() => [...document.querySelectorAll('a, button, input')]
        .filter(node => node.checkVisibility() && !node.disabled && node.type !== 'hidden' && node.tabIndex >= 0).length""")
    page.evaluate("document.activeElement.blur()")
    seen = set()
    for _ in range(controls):
        page.keyboard.press("Tab")
        number, outline = page.evaluate("""() => {
            const node = document.activeElement, style = getComputedStyle(node);
            return [[...document.querySelectorAll('*')].indexOf(node), `${style.outlineStyle} ${style.outlineWidth}`]}""")
        assert outline == "solid 3px"
        seen.add(number)
    assert len(seen) == controls


@pytest.mark.parametrize("width", [320, 390, 1280])
def test_layout_contrast_and_labels(account, browse, width):
    for number in range(2):
        account.new_token("W" * 100 if number else "Home")
    for path in SIGNED_OUT + SIGNED_IN:
        page = browse(path, width=width, account=account if path in SIGNED_IN else None, reduced_motion="reduce")
        for state in ("fresh", "with errors"):
            page.wait_for_load_state("networkidle")
            assert page.evaluate(LAYOUT) == [], (path, state)
            assert page.evaluate(CONTRAST) == [], (path, state)
            assert page.locator("h1").count() == 1
            assert page.evaluate("[...document.querySelectorAll('input:not([type=hidden])')].filter(x => !x.labels.length).length") == 0
            if state == "fresh":
                button = page.locator("main form:has(.field) button[type=submit]").first
                if button.is_disabled():
                    break
                with page.expect_navigation():
                    button.click()


@pytest.mark.parametrize("path", SIGNED_OUT + SIGNED_IN)
def test_no_inline_code_and_only_our_own_files(account, app, path):
    client = account.client if path in SIGNED_IN else app.test_client()
    response = client.get(path)
    html = response.get_data(as_text=True)
    assert response.status_code == 200 and "no-store" in response.headers["Cache-Control"]
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)
    assert not re.search(r"\son\w+\s*=|\sstyle\s*=|<style|javascript:", html, re.I)
    for tag in re.findall(r"<(?:script|link|img)\b[^>]*>", html):
        for address in re.findall(r"(?:src|href)=\"([^\"]*)\"", tag):
            assert re.match(r"/static/[\w./-]+$", address), tag
    for action in re.findall(r"<form[^>]*action=\"([^\"]*)\"", html):
        assert re.match(r"/[a-z][\w/-]*$", action), action


def test_stored_result_belongs_to_the_session(app, account, browse):
    attach_models(app, FakeUrlModel(0.1))
    page = browse("/check", account=account)
    scan_link(page, "https://news.example/")
    saved = json.loads(page.evaluate(LAST))
    assert set(saved) == {"tag", "scan"} and saved["tag"]
    assert account.session_id not in json.dumps(saved)


# --- Signing up with an invitation ---------------------------------------------

@pytest.fixture
def invitation(app, monkeypatch):
    """Signing up needs an invitation.  This is the code of one."""
    from backend.accounts import invitations
    from backend.community_db.db_connector import get_db
    from config.settings import settings

    monkeypatch.setattr(settings, "SIGN_UP", "invite")
    with get_db() as session:
        return invitations.create(session)[1]


def test_sign_up_with_the_link_of_an_invitation(browse, invitation):
    page = browse(f"/sign-up#{invitation}")
    assert page.url == page.site + "/sign-up"                   # the code is out of the address
    assert page.input_value("#invitation") == invitation
    assert not [address for address in page.requested if invitation in address]
    page.evaluate("location.hash = '#main'")                    # the skip link changes nothing
    assert page.input_value("#invitation") == invitation
    sign_up(page, password="short")
    assert page.input_value("#invitation") == invitation and page.get_attribute("#password", "aria-invalid") == "true"
    sign_up(page)
    assert page.inner_text("h1") == "Check your email"
    follow(page, "/confirm-email", code_in(mails_to(EMAIL)[-1]))
    page.fill("#password", GOOD_PASSWORD)
    press(page, "Confirm and sign in")
    assert page.url == page.site + "/check"


def test_sign_up_with_an_invitation_without_scripts(browse, invitation):
    page = browse("/sign-up", java_script_enabled=False)
    page.fill("#invitation", f"{page.site}/sign-up#{invitation}")
    sign_up(page)
    assert page.inner_text("h1") == "Check your email"


@pytest.mark.parametrize("width", [320, 375, 1280])
def test_invitation_page_layout(browse, invitation, width):
    for path in ("/sign-up", "/sign-in", "/"):
        page = browse(path, width=width)
        assert page.evaluate(LAYOUT) == [], path
        assert page.evaluate(CONTRAST) == [], path
    page = browse("/sign-up", width=width)
    page.fill("#invitation", "x" * 43)
    sign_up(page)
    assert page.get_attribute("#invitation", "aria-invalid") == "true"
    assert page.evaluate("document.activeElement.id") == "invitation"
    assert "This invitation doesn't work." in page.inner_text("#invitation-error")
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    page.fill("#invitation", invitation)
    sign_up(page)
    assert "for 24 hours" in page.inner_text("#wrong-address")
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
