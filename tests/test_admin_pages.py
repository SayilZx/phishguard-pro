"""
The pages of the admin site in a real browser: what an admin sees, what the keyboard reaches
and how text from outside is shown.  Also what the public pages say about admins and pauses.
tests/test_admin_*.py test the rules behind the pages without a browser.
"""

import html
import re

import pytest

from config.product import PRODUCT_NAME
from tests.conftest import GOOD_PASSWORD, PROJECT_ROOT, FakeUrlModel, attach_models, count_rows, run_sql
from tests.test_pages import CONTRAST, LAYOUT, scan_link

ADMIN = PROJECT_ROOT / "admin"
EVIL = "<img src=x onerror=window.hacked=1><script>window.hacked=1</script>"
TURNED = "invoice\u202egnp.exe\u200b"
READABLE = "invoice[U+202E]gnp.exe[U+200B]"
LONG = "site.example/" + "a" * 1987
REASON = "a check after a question"
OPEN = ["/", "/?days=30", "/users", "/account", "/invitations", "/keys", "/reports", "/corrections", "/log"]


@pytest.fixture
def visit(_chrome, admin_site):
    """visit("/keys") opens an admin page as a signed-in admin.  Requests to anywhere else fail the test."""
    contexts, outside, problems = [], [], []

    def open_it(path, signed_in=True, width=1280):
        context = _chrome.new_context(viewport={"width": width, "height": 900}, reduced_motion="reduce")
        contexts.append(context)

        def check_request(route):
            if route.request.url.startswith(admin_site.url + "/"):
                route.continue_()
            else:
                outside.append(route.request.url)
                route.abort()

        context.route("**/*", check_request)
        if signed_in:
            context.add_cookies([{"name": name, "value": value, "url": admin_site.url, "httpOnly": True,
                                  "sameSite": "Strict"} for name, value in admin_site.cookies.items()])
        page = context.new_page()
        page.set_default_timeout(5000)
        page.on("console", lambda message: problems.append(message.text)
                if message.type == "error" and "Failed to load resource" not in message.text else None)
        page.goto(admin_site.url + path)
        return page

    yield open_it
    for context in contexts:
        context.close()
    assert not outside, f"The page tried to load something from outside: {outside}"
    assert not problems, problems


def press(page, name):
    with page.expect_navigation():
        page.click(f"main button:text-is('{name}')")


def find(page, admin_site, email):
    page.goto(admin_site.url + "/users")
    page.fill("#search-email", email)
    page.fill("#search-reason", REASON)
    press(page, "Find account")
    assert page.url == admin_site.url + "/account"


def add_report(address):
    return run_sql("INSERT INTO phishing_reports (url, attack_types, confidence, report_count, source)"
                   " VALUES (:url, '[]', 0.9, 3, 'scan') RETURNING id", url=address)[0]["id"]


def add_key(name, note=None):
    return run_sql("INSERT INTO api_consumers (org_name, contact_note, token_hash, is_active, total_requests)"
                   " VALUES (:name, :note, md5(random()::text) || md5(random()::text), true, 0) RETURNING id",
                   name=name, note=note)[0]["id"]


@pytest.fixture
def full(account, admin_site):
    """Something on every page, with the longest and the worst texts."""
    account.new_token("W" * 100)
    account.new_token(EVIL[:100])
    reports = [add_report(address) for address in (LONG, "site.example/" + EVIL, "javascript:alert(1)")]
    return {"key": add_key("W" * 100, EVIL + TURNED), "reports": reports}


# --- Every page --------------------------------------------------------------

@pytest.mark.parametrize("width", [320, 375, 860, 1280])
def test_layout_contrast_labels_and_names(full, account, admin_site, visit, width):
    page = visit("/", width=width)
    find(page, admin_site, account.email)
    paths = OPEN + [f"/keys/{full['key']}", "/missing"] + [f"/reports/{number}" for number in full["reports"]]
    for path in paths:
        page.goto(admin_site.url + path)
        assert page.evaluate(LAYOUT) == [], path
        assert page.evaluate(CONTRAST) == [], path
        assert page.locator("h1").count() == 1, path
        assert page.title().endswith(f"| {PRODUCT_NAME} Admin"), path
        assert page.inner_text(".top .brand__admin") == "Admin", path
        assert page.evaluate("[...document.querySelectorAll('input:not([type=hidden]), select, textarea')]"
                             ".filter(x => !x.labels.length).length") == 0, path
        assert page.evaluate("[...document.querySelectorAll('table')].filter(x => !x.caption"
                             " || [...x.querySelectorAll('th')].some(y => !y.scope)).length") == 0, path
        ids = page.evaluate("[...document.querySelectorAll('[id]')].map(x => x.id)")
        assert len(ids) == len(set(ids)), path


@pytest.mark.parametrize("width", [320, 375, 1280])
def test_sign_in_page(visit, width):
    page = visit("/sign-in", signed_in=False, width=width)
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    assert page.title() == f"Sign in | {PRODUCT_NAME} Admin"
    assert page.inner_text(".brand__admin") == "Admin"
    assert page.locator(".menu").count() == 0 and "Sign out" not in page.content()
    header = page.evaluate("getComputedStyle(document.querySelector('.top')).backgroundColor")
    assert header == "rgb(20, 36, 92)"


def test_no_scripts_no_styles_and_no_way_out(full, account, admin_site, visit):
    """Everything on a page comes from the admin site, and no link leaves it."""
    page = visit("/")
    find(page, admin_site, account.email)
    for path in OPEN + [f"/keys/{full['key']}", f"/reports/{full['reports'][1]}", "/missing"]:
        page.goto(admin_site.url + path)
        source = page.content()
        assert page.locator("script, style, [style], iframe, img, object, embed").count() == 0, path
        assert page.evaluate("[...document.querySelectorAll('*')].flatMap(x => x.getAttributeNames())"
                             ".filter(name => name.startsWith('on')).length") == 0, path
        for address in re.findall(r"<[a-z][^<>]*\s(?:href|src|action)=\"([^\"]*)\"", source):
            assert re.fullmatch(r"#main|/[\w./?=&;-]*", address) and not address.startswith("//"), (path, address)
        assert page.locator("meta[name=format-detection]").get_attribute("content").startswith("telephone=no")
        assert "noindex" in page.locator("meta[name=robots]").get_attribute("content")


def test_templates_have_a_token_in_every_form_and_never_switch_escaping_off():
    """Static check."""
    forms = 0
    for path in (ADMIN / "templates").glob("*.html"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"\|\s*safe\b|autoescape|<script|\sstyle=|<style|https?://|javascript:", text), path.name
        for form in re.findall(r"<form\b.*?</form>", text, re.S):
            forms += 1
            assert 'method="post"' in form and "csrf_token" in form, path.name
        assert PRODUCT_NAME not in text, path.name
    assert forms >= 13


def test_styles_and_files_are_our_own():
    styles = (ADMIN / "static/css/admin.css").read_text(encoding="utf-8")
    assert "@import" not in styles
    for address in re.findall(r"url\(['\"]?([^'\")]+)", styles):
        assert (ADMIN / address.lstrip("/")).is_file(), address
    assert "SIL OPEN FONT LICENSE" in (
        ADMIN / "static/fonts/LICENSE-schibsted-grotesk.txt").read_text(encoding="utf-8").upper()


# --- Keyboard ----------------------------------------------------------------

def test_keyboard_reaches_every_control(full, account, admin_site, visit):
    page = visit("/")
    find(page, admin_site, account.email)
    for path in OPEN + [f"/keys/{full['key']}", f"/reports/{full['reports'][0]}"]:
        page.goto(admin_site.url + path)
        controls = page.evaluate("""() => [...document.querySelectorAll('a, button, input, select, textarea')]
            .filter(node => node.checkVisibility() && node.type !== 'hidden' && node.tabIndex >= 0).length""")
        seen = set()
        for number in range(controls):
            page.keyboard.press("Tab")
            place, outline = page.evaluate("""() => {
                const node = document.activeElement, style = getComputedStyle(node);
                return [[...document.querySelectorAll('*')].indexOf(node), `${style.outlineStyle} ${style.outlineWidth}`]}""")
            assert outline == "solid 3px", path
            if number == 0:
                assert page.evaluate("document.activeElement.getAttribute('href')") == "#main"
            seen.add(place)
        assert len(seen) == controls, path


def test_focus_is_seen_on_the_dark_header(visit):
    page = visit("/")
    colours = set()
    for _ in range(4):
        page.keyboard.press("Tab")
        colours.add(page.evaluate("getComputedStyle(document.activeElement).outlineColor"))
    assert colours == {"rgb(255, 179, 26)"}


def test_sign_in_by_keyboard_only(admin_site, visit):
    page = visit("/sign-in", signed_in=False)
    page.focus("#name")
    page.keyboard.type(admin_site.name)
    page.keyboard.press("Tab")
    page.keyboard.type(admin_site.admin.password)
    page.keyboard.press("Tab")
    page.keyboard.type(admin_site.code())
    with page.expect_navigation():
        page.keyboard.press("Enter")
    assert page.url == admin_site.url + "/"
    assert admin_site.name in page.inner_text(".who")
    with page.expect_navigation():
        page.click("text=Sign out")
    assert "/sign-in" in page.url and page.inner_text(".done") == "You're signed out."


# --- Mistakes ----------------------------------------------------------------

def assert_marked(page, fields):
    """The fields are marked, each has its error, and the first has the focus."""
    assert page.locator("[aria-invalid=true]").evaluate_all("all => all.map(x => x.id)") == fields
    for name in fields:
        assert f"{name}-error" in page.get_attribute(f"#{name}", "aria-describedby").split()
        assert page.inner_text(f"#{name}-error")
    assert page.evaluate("document.activeElement.id") == fields[0]


def test_failed_sign_in_is_general_and_keeps_only_the_name(visit):
    page = visit("/sign-in", signed_in=False)
    page.fill("#name", "nobody")
    page.fill("#password", "a wrong long password here")
    page.fill("#code", "000000")
    press(page, "Sign in")
    assert page.get_attribute("#form-error", "role") == "alert"
    assert page.evaluate("document.activeElement.id") == "form-error"
    assert [page.input_value(name) for name in ("#name", "#password", "#code")] == ["nobody", "", ""]
    assert page.locator("[aria-invalid=true]").count() == 0


@pytest.mark.parametrize("width", [375, 1280])
def test_mistakes_are_shown_beside_the_fields(full, account, admin_site, visit, width):
    page = visit("/users", width=width)
    press(page, "Find account")
    assert_marked(page, ["search-email", "search-reason"])
    assert page.evaluate(LAYOUT) == []
    find(page, admin_site, account.email)
    for button, fields in (("Pause account", ["pause-reason"]), ("Sign out everywhere", ["signout-reason"]),
                           ("Turn off token", ["token-token", "token-reason"])):
        press(page, button)
        assert_marked(page, fields)
        assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    page.fill("#limit-checks-per-minute", "many")
    page.fill("#limit-reason", REASON)
    page.fill("#limit-code", "123456")
    press(page, "Save limit")
    assert page.get_attribute("#limit-checks-per-minute", "aria-invalid") == "true"
    assert page.input_value("#limit-checks-per-minute") == "many"
    assert page.input_value("#limit-reason") == REASON and page.input_value("#limit-code") == ""
    press(page, "Delete account")
    assert "delete-reason" in page.locator("[aria-invalid=true]").evaluate_all("all => all.map(x => x.id)")
    page.goto(admin_site.url + f"/reports/{full['reports'][0]}")
    press(page, "Remove report")
    assert_marked(page, ["remove-reason"])
    page.goto(f"{admin_site.url}/keys/{full['key']}")
    press(page, "Turn off key")
    assert_marked(page, ["off-reason"])
    assert count_rows("users") == 1 and count_rows("phishing_reports") == 3


# --- What is done ------------------------------------------------------------

def test_pause_and_end_of_the_pause(account, admin_site, visit):
    page = visit("/")
    find(page, admin_site, account.email)
    page.fill("#pause-reason", REASON)
    press(page, "Pause account")
    assert page.inner_text(".done") == "The account is paused."
    assert run_sql("SELECT paused_at IS NOT NULL AS paused FROM users") == [{"paused": True}]
    assert page.locator("#pause-reason").count() == 0
    page.fill("#unpause-reason", REASON)
    press(page, "End the pause")
    assert page.inner_text(".done") == "The account is active again."
    page.goto(admin_site.url + "/log")
    assert REASON in page.inner_text("table") and f"Account {account.id}" in page.inner_text("table")
    assert account.email not in page.content()


def test_new_key_is_shown_once(admin_site, visit):
    page = visit("/keys", width=375)
    page.fill("#new-name", "Example School")
    page.fill("#new-reason", REASON)
    page.fill("#new-code", admin_site.code())
    press(page, "Make key")
    key = page.input_value("#new-key-value")
    assert len(key) >= 43 and "Copy it now. It is shown only this once." in page.inner_text(".new-key")
    assert page.locator(".new-key").evaluate("node => node === document.activeElement")
    assert page.evaluate(LAYOUT) == []
    assert page.evaluate("(x => x.scrollHeight <= x.clientHeight + 1)(document.getElementById('new-key-value'))")
    page.click(".new-key a")
    assert "Example School" in page.inner_text("main") and key not in page.content()
    page.goto(admin_site.url + "/keys")
    assert key not in page.content()


@pytest.mark.parametrize("width", [320, 1280])
def test_new_invitation_is_shown_once(admin_site, visit, width):
    page = visit("/invitations", width=width)
    page.fill("#new-reason", REASON)
    page.fill("#new-code", admin_site.code())
    press(page, "Make invitation")
    link = page.input_value("#new-link-value")
    assert re.fullmatch(r"http://localhost/sign-up#[\w-]{43}", link)
    assert page.locator(".new-key").evaluate("node => node === document.activeElement")
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    page.click(".new-key a")
    assert "Open" in page.inner_text(".facts") and link not in page.content()
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    press(page, "Cancel invitation")
    assert_marked(page, ["cancel-reason", "cancel-code"])
    page.fill("#cancel-reason", REASON)
    page.fill("#cancel-code", admin_site.code())
    press(page, "Cancel invitation")
    assert page.inner_text(".done") == "The invitation was cancelled."
    page.goto(admin_site.url + "/invitations")
    assert link not in page.content() and "Cancelled" in page.inner_text("table")
    assert page.evaluate(LAYOUT) == []


def test_pages_say_what_an_action_does(full, account, admin_site, visit):
    page = visit("/")
    text = page.inner_text("main")
    assert "Deleted scans are not counted" in text and "UTC" in text
    assert page.locator(".numbers").first.locator("thead th").all_inner_texts() == ["Day", "All", "Low", "Medium", "High"]
    find(page, admin_site, account.email)
    text = page.inner_text("main")
    for part in ("Leave it empty for the standard of 100.", "today's count starts again from zero", "goes into the log with your name",
                 "This can't be undone.", "The person gets an email", "don't name the person", "wait for the next one",
                 "Deleted scans are not counted", "their tokens stop working"):
        assert part in text, part
    page.goto(admin_site.url + "/keys")
    assert "Leave it empty for the standard of 100." in page.inner_text("main")


# --- Text from outside -------------------------------------------------------

@pytest.mark.parametrize("width", [375, 1280])
def test_harmful_text_is_only_text(account, admin_site, visit, width):
    token = EVIL[:90]
    account.new_token(token)
    key = add_key(EVIL, TURNED)
    long, evil = add_report(LONG), add_report("site.example/" + EVIL.replace("<script>", ""))
    javascript = add_report("javascript:alert(1)")
    page = visit("/", width=width)
    find(page, admin_site, account.email)
    seen = page.inner_text("main")
    assert token in seen
    for path, wanted in (("/keys", EVIL), (f"/keys/{key}", EVIL), (f"/keys/{key}", READABLE),
                         ("/reports", "a" * 150), (f"/reports/{long}", LONG), (f"/reports/{evil}", "onerror=window.hacked=1"),
                         (f"/reports/{javascript}", "")):
        page.goto(admin_site.url + path)
        assert wanted in page.inner_text("main"), path
        assert page.evaluate("window.hacked") is None
        assert page.locator("main img, main script").count() == 0
        assert page.evaluate(LAYOUT) == [], path
        assert "\u202e" not in page.content()
        links = page.locator("a").evaluate_all("all => all.map(x => x.getAttribute('href') + x.title)")
        assert not any(re.search(r"site\.example|javascript|onerror|\.exe", link) for link in links), path
    assert page.locator(".address a, .outside a").count() == 0


def test_reported_address_cannot_be_clicked(admin_site, visit):
    number = add_report("news.example/login")
    page = visit("/reports")
    page.click(".address")
    assert page.url == admin_site.url + "/reports"
    page.goto(f"{admin_site.url}/reports/{number}")
    page.click(".address")
    assert page.url == f"{admin_site.url}/reports/{number}"


# --- Reports and corrections -------------------------------------------------

@pytest.mark.parametrize("width", [320, 1280])
def test_report_is_reviewed_and_corrected_and_the_correction_ended(admin_site, visit, width):
    number = add_report("news.example/login")
    page = visit("/reports", width=width)
    assert "New" not in page.inner_text(".list tbody")
    page.click(f"text=Open {number}")
    page.fill("#reviewed-reason", REASON)
    press(page, "Mark as reviewed")
    assert page.inner_text(".done") == "The report is marked as reviewed."
    assert "nobody answered since" in page.inner_text("main") and page.locator("#reviewed-reason").count() == 0
    with page.expect_navigation():
        page.click("a:text-is('Make a correction')")
    assert page.input_value("#new-address") == "news.example/login"
    press(page, "Make correction")
    assert_marked(page, ["new-kind", "new-reason", "new-code"])
    assert page.input_value("#new-address") == "news.example/login"
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    page.select_option("#new-kind", "phishing")
    page.fill("#new-reason", REASON)
    page.fill("#new-code", admin_site.code())
    press(page, "Make correction")
    assert "The correction was made." in page.inner_text(".done")
    row = page.inner_text(".list tbody tr")
    assert "news.example/login" in row and "Known phishing" in row and "Active" in row
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    page.click(".list tbody a")
    page.fill("#end-reason", REASON)
    page.fill("#end-code", admin_site.code())
    press(page, "End correction")
    assert "The correction has ended." in page.inner_text(".done")
    assert "Ended by an admin" in page.inner_text(".facts") and page.locator("#end-reason").count() == 0
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    page.goto(admin_site.url + "/log")
    text = page.inner_text("main")
    assert "Made a correction" in text and "Ended a correction" in text and "news.example" not in text


def test_daily_limits(account, admin_site, visit):
    key = add_key("Library")
    page = visit("/")
    find(page, admin_site, account.email)
    for place, field in ((None, "#day-checks-per-day"), (f"/keys/{key}", "#day-day-limit")):
        if place:
            page.goto(admin_site.url + place)
        assert "today's count starts again from zero" in page.inner_text("main")
        assert "100 (standard)" in page.inner_text(".facts >> nth=0")
        page.fill(field, "250")
        page.fill("#day-reason", REASON)
        page.fill("#day-code", admin_site.code())
        press(page, "Save daily limit")
        assert page.inner_text(".done") == "The daily limit was saved."
        assert "250 (set" in page.inner_text(".facts >> nth=0")


# --- The public pages --------------------------------------------------------

def public_text(client, path):
    text = re.sub(r"<[^>]+>|\s+", " ", client.get(path).get_data(as_text=True))
    return html.unescape(re.sub(r"\s+", " ", text))


def test_privacy_page_says_what_admins_can_do(client):
    text = public_text(client, "/privacy")
    for fact in ("There is no list of accounts", "type the whole email address and a reason", "pause it and end the pause",
                 "sign it out on every device", "turn off one of its tokens", "You get an email about it",
                 "mark a report as reviewed or remove it", "make and end corrections", "An admin can't sign in as you or set a password for you",
                 "the number of the account instead of its email address", "in their own words", "Nobody can change or delete these entries",
                 "they stay after an account is deleted", "the date the pause began", "contact note",
                 "how often a limit stopped a request, for each day and kind", "don't say who it was",
                 "The person who runs the server can still read the database itself", "because the account is paused"):
        assert fact in text, fact


@pytest.mark.parametrize("width", [375, 1280])
def test_privacy_page_layout(open_page, width):
    page = open_page("/privacy", width=width)
    assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []


def test_public_site_never_tells_where_the_admin_site_is(account):
    for path in ("/", "/privacy", "/sign-in", "/check", "/account", "/account/delete"):
        source = account.client.get(path).get_data(as_text=True)
        assert "5002" not in source and "/admin" not in source, path
    for path in (PROJECT_ROOT / "frontend").rglob("*.*"):
        if path.suffix in (".html", ".js", ".css"):
            assert not re.search(r"5002|/admin|ADMIN_", path.read_text(encoding="utf-8")), path.name


def pause(account):
    run_sql("UPDATE users SET paused_at = now() WHERE id = :id", id=account.id)


@pytest.mark.parametrize("width", [375, 1280])
def test_paused_account_is_told_so(account, open_page, width):
    account.new_token("Home script")
    pause(account)
    for path in ("/check", "/account"):
        page = open_page(path, account=account, width=width)
        text = page.inner_text("#paused")
        assert "Your account is paused." in text and "You can't check links, report them or create tokens" in text
        assert "You can still see your scans, delete them or your account" in text
        assert "change your password and email address" in text
        assert page.evaluate(LAYOUT) == [] and page.evaluate(CONTRAST) == []
    assert "Your tokens keep working" not in page.inner_text("main")
    assert page.locator("form[action='/account/tokens']").count() == 0
    assert "You can't create a token while your account is paused" in page.inner_text("#tokens")
    assert page.locator("form[action$='/turn-off']").count() == 1
    assert page.locator("form[action='/account/password']").count() == 1


def test_account_without_a_pause_sees_nothing_of_it(account, open_page):
    for path in ("/check", "/account"):
        assert "paused" not in open_page(path, account=account).inner_text("main")
    assert account.client.get("/account").get_data(as_text=True).count('action="/account/tokens"') == 1


def test_refused_check_and_report_show_the_reason(app, account, open_page):
    attach_models(app, FakeUrlModel(0.95))
    page = open_page("/check", account=account)
    scan_link(page, "https://news.example/")
    pause(account)                                          # while the page is open
    page.get_by_label("It's phishing").check()
    page.click("#feedback-send")
    page.wait_for_selector("text=Your answer wasn't saved. Your account is paused")
    page.fill("#url-input", "https://other.example/")
    page.click("#scan-submit")
    page.wait_for_selector("#verdict-text:has-text('Your account is paused, so you can\\'t check links')")
    assert count_rows("scan_records") == 1 and count_rows("phishing_reports") == 0


def test_token_form_that_was_open_before_the_pause(account, open_page):
    page = open_page("/account", account=account)
    page.fill("#token-name", "Late")
    page.fill("#token-password", GOOD_PASSWORD)
    pause(account)
    press(page, "Create token")
    assert "paused" in page.inner_text("#form-error")
    assert count_rows("api_consumers") == 0
