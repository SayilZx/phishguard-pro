"""What an admin may correct, which links it holds for, and what people see then."""

import re
import threading

import pytest

from tests.admin_help import REASON, entries
from tests.conftest import FakeUrlModel, attach_models, count_rows, run_sql

SITE = "news.example"


def refusal(kind, address):
    """What is wrong with it, or None."""
    from backend.corrections import Wrong, check, read_address

    try:
        check(kind, read_address(address))
    except Wrong as wrong:
        return str(wrong)
    return None


def make(kind, address):
    from backend.community_db.db_connector import get_db
    from backend.corrections import make as make_one, read_address

    with get_db() as session:
        return make_one(session, kind, read_address(address)).id


def level(account, url, **body):
    found = account.scan(url=url, **body).get_json()
    return found["verdict"], (found["correction"] or {}).get("kind")


@pytest.fixture
def fast(account):
    """An account that may make many checks."""
    run_sql("UPDATE users SET checks_per_minute = 100, checks_per_day = 1000")
    return account


# --- Reading an address ----------------------------------------------------------------------------

@pytest.mark.parametrize("typed, stored", [
    ("News.Example", "news.example"), (" news.example. ", "news.example"), ("news.example/", "news.example"),
    ("news.example/Login/", "news.example/Login"), ("news.example//a/./b/../c", "news.example/a/c"),
    ("news.example/%6cogin", "news.example/login"), ("news.example/%256cogin", "news.example/login"),
    ("news.example/a%20b", "news.example/a%20b"), ("news.example/stra%C3%9Fe", "news.example/stra%C3%9Fe"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example"), ("news.example/@ada", "news.example/@ada"),
    ("203.0.113.9/x", "203.0.113.9/x"), ("[2001:DB8::1]/x", "[2001:db8::1]/x"), ("news.example:8443/x", "news.example/x")])
def test_addresses_are_stored_in_one_spelling(typed, stored):
    from backend.corrections import read_address

    assert read_address(typed).text == stored
    assert read_address(stored).text == stored


@pytest.mark.parametrize("typed", [
    "", " ", "https://news.example", "http:news.example", "HTTPS:/news.example", "//news.example", "ftp://news.example", "javascript:/x",
    "news.example/?x", "news.example?x", "news.example#x", "news.example/a%3Fb", "news.example/a%23b", "news.example/a%253Fb",
    "ada@news.example", "paypal.com%40news.example", "paypal.com\\@news.example", "news.example\\x", "news.example/a%5Cb",
    "bücher.example", "nеws.example", "news.example/straße", "news\u200b.example", "news.exa mple", "news.example/a b", "news.example/a%00b",
    "news.example/\nx", "news..example", ".example", "news", "localhost", "127.0.0.1", "192.168.0.1", "[::1]", "printer.local",
    "3221226219", "0xCB.0.113.9", "co.uk", "github.io", "news.example:99999", "news.example:0", "news.example:x", "a" * 1001, "example.com/" + "a" * 1000])
@pytest.mark.parametrize("kind", ["phishing", "reviewed"])
def test_addresses_that_nobody_may_correct(typed, kind):
    assert refusal(kind, typed)


# --- Where anyone can put up a page --------------------------------------------------------------------

def test_every_listed_place_is_refused_as_reviewed():
    from backend.link_rules.places import SHORT_LINKS, _PLACES
    from backend.message_checks.user_pages import _LISTS
    from backend.url_extractor.link_signals import _PLATFORM_KIND, _RESOLD_ENDINGS

    listed = {*_PLACES, *SHORT_LINKS, *_PLATFORM_KIND, *_RESOLD_ENDINGS, *_LISTS["hosts"], *_LISTS["user_paths"],
              *_LISTS["official_paths"], *_LISTS["request_paths"], *_LISTS["official_names"]}
    assert len(listed) > 400
    assert [name for name in sorted(listed) for host in (name, f"www.{name}", f"ada.{name}") if not refusal("reviewed", host)] == []


@pytest.mark.parametrize("host", ["ada.github.io", "ada.blogspot.com", "ada.s3.amazonaws.com", "x.translate.goog", "bit.ly", "aka.ms",
                                  "ada.page.link", "maps.app.goo.gl", "youtu.be", "203.0.113.9", "[2001:db8::1]", "paypal.com",
                                  "www.paypal.com", "mail.google.com", "ada.sharepoint.com", "news.example:443", "news.example/login"])
def test_more_that_is_never_reviewed(host):
    assert refusal("reviewed", host)


@pytest.mark.parametrize("host", [SITE, "www.news.example", "bbc.co.uk", "xn--bcher-kva.example"])
def test_an_ordinary_site_can_be_reviewed(host):
    assert refusal("reviewed", host) is None


@pytest.mark.parametrize("address", [
    "sites.google.com", "sites.google.com/view", "sites.google.com/view/", "sites.google.com/VIEW", "sites.google.com/%76iew",
    "sites.google.com/view/x/..", "docs.google.com/document", "docs.google.com/document/d", "docs.google.com/forms/d/e",
    "drive.google.com/drive/u/0/folders", "drive.google.com/file/d", "paypal.com", "paypal.com/paypalme", "paypal.com/us/paypalme",
    "paypal.com/invoice", "facebook.com", "www.facebook.com", "facebook.com/login", "facebook.com/help/x", "de-de.facebook.com/login.php",
    "github.com/settings", "dropbox.com/s", "dropbox.com/scl/fi", "bit.ly", "github.io", "herokuapp.com", "google.com", "microsoft.com",
    "linkedin.com/in", "linkedin.com/company", "reddit.com/r", "medium.com", "medium.com/about"])
def test_phishing_needs_the_page_where_many_people_have_one(address):
    assert refusal("phishing", address)


@pytest.mark.parametrize("address", [
    SITE, "news.example/login", "ada.github.io", "ada.weebly.com", "sites.google.com/view/evil-page", "docs.google.com/forms/d/e/1FAIp",
    "drive.google.com/file/d/1aBcD", "paypal.com/paypalme/evil", "facebook.com/evilpage", "bit.ly/3xAmple", "dropbox.com/scl/fi/abc1",
    "medium.com/@evil", "203.0.113.9", "[2001:db8::1]"])
def test_phishing_that_can_be_entered(address):
    assert refusal("phishing", address) is None


@pytest.mark.parametrize("address", [
    "forms.office.com/Pages/ResponsePage.aspx", "forms.cloud.microsoft/pages/responsepage.aspx", "youtube.com/watch", "www.google.com/url",
    "google.com/search", "translate.google.com/translate", "facebook.com/profile.php", "facebook.com/permalink.php", "l.facebook.com/l.php"])
def test_pages_that_only_their_values_tell_apart(address):
    """A correction would hold for every page there."""
    assert "what follows the ?" in refusal("phishing", address)


@pytest.mark.parametrize("address", [
    "lookerstudio.google.com/reporting", "script.google.com/macros/s", "firebasestorage.googleapis.com/v0/b", "ipfs.io/ipfs", "trello.com/b",
    "smartsheet.com/b/form", "t.me/joinchat", "github.com/orgs", "instagram.com/reel", "paypal.com/ncp/payment", "reddit.com/r/all/comments",
    "login.microsoftonline.com/common", "accounts.google.com/o/oauth2", "form.jotform.com", "form.jotform.com/form", "app.box.com", "app.box.com/s",
    "f004.backblazeb2.com", "f004.backblazeb2.com/file", "s3.wasabisys.com", "s3.us-west-1.wasabisys.com", "gateway.ipfs.io", "app.smartsheet.com",
    "forms.zohopublic.com", "docs.google.com/gview", "amazon.com/gp/product", "cdn.discordapp.com/attachments", "groups.google.com/g",
    "login.live.com/oauth20_authorize.srf", "steamcommunity.com/linkfilter", "wikipedia.org/w/index.php", "mail.google.com/mail", "1drv.ms/w/c",
    "s3-website-us-east-1.amazonaws.com", "blob.core.windows.net", "www.weebly.com", "open.substack.com", "link.medium.com", "at.tumblr.com", "iad1.qualtrics.com", "survey.qualtrics.com",
    "s3-accelerate.amazonaws.com", "lh3.googleusercontent.com", "script.googleusercontent.com/macros/echo", "nyc3.digitaloceanspaces.com", "oss-cn-hangzhou.aliyuncs.com", "en.wikipedia.org", "codepen.io"])
def test_a_shared_service_is_not_taken_for_one_customer(address):
    assert refusal("phishing", address)


@pytest.mark.parametrize("address", [
    "form.jotform.com/2412", "app.box.com/s/abcd", "ipfs.io/ipfs/Qm12", "trello.com/b/abc", "instagram.com/reel/C1x", "ada.netlify.app",
    "bucket.s3.amazonaws.com/x.html", "news.example/login.php", "t.me/joinchat/AbC",
    # Every name in front is a customer there, also one that sounds like the service
    "secure-login-24.netlify.app", "secure-login-24.netlify.app/login.php", "paypal-login-2.vercel.app", "login.weebly.com", "m.github.io",
    "web.vercel.app", "admin.duckdns.org", "evil.typeform.com", "evil.fandom.com", "evil.substack.com", "evil.s3.amazonaws.com/login",
    "evil.z13.web.core.windows.net", "evil.s3-website-us-east-1.amazonaws.com", "evil.nyc3.digitaloceanspaces.com"])
def test_one_page_or_customer_there_can_be_entered(address):
    assert refusal("phishing", address) is None


@pytest.mark.parametrize("host", ["xn--pypal-4ve.com", "paypa1.com", "paypall.com", "paypal-login.com", "paypal.com.evil.example"])
def test_an_imitation_is_never_reviewed(host, fast):
    assert "PayPal" in refusal("reviewed", host)
    run_sql("INSERT INTO site_corrections (kind, host) VALUES ('reviewed', :host)", host=host)
    assert level(fast, f"https://{host}/") == ("HIGH_RISK", None)


@pytest.mark.parametrize("host", ["wikipedia.org", "de.wikipedia.org", "stackoverflow.com", "imgur.com", "codepen.io", "vk.com"])
def test_places_that_only_corrections_know(host):
    assert refusal("reviewed", host)


# --- Which links it holds for ----------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://news.example/login", "http://NEWS.example/login", "news.example/login/", "https://news.example./login?x=1#y",
    "https://news.example:8443/login/step/2", "https://news.example/LOGIN", "https://news.example//login", "https://news.example/x/../login",
    "https://news.example/./login", "https://news.example/%6c%6Fgin", "https://news.example/%256cogin", "https://news.example/x/%2e%2e/login",
    "https://news.example/x%2f..%2flogin", "https://news.example\\login", "https:\\\\news.example\\login", "https://news.example/login%3Fx",
    "https://ada@news.example/login", "https://paypal.com@news.example/login", "https://paypal.com%40news.example/login",
    "https://paypal.com\\@news.example/login", "https://ne\tws.example/lo\ngin", "https://news.example/login%2Fx", "https://ｎews.example/login"])
def test_phishing_matches_every_spelling(fast, app, url):
    attach_models(app, FakeUrlModel(0.05))
    make("phishing", "news.example/login")
    assert level(fast, url) == ("HIGH_RISK", "phishing")


@pytest.mark.parametrize("url", [
    "https://news.example/", "https://news.example/login2", "https://news.example/loginx/y", "https://news.example/a/login",
    "https://www.news.example/login", "https://news.example.org/login", "https://other.example/news.example/login",
    "https://other.example/?u=https://news.example/login", "https://news.example@other.example/login", "https://news.example/login/../x"])
def test_phishing_leaves_other_pages_alone(fast, app, url):
    attach_models(app, FakeUrlModel(0.05))
    make("phishing", "news.example/login")
    assert level(fast, url)[1] is None


def test_phishing_for_a_whole_site_and_with_a_message(fast, app):
    attach_models(app, FakeUrlModel(0.05))
    make("phishing", SITE)
    for url in ("news.example", "https://news.example/a/b", "https://news.example:99/"):
        assert level(fast, url) == ("HIGH_RISK", "phishing")
    assert level(fast, "news.example", message="Hello there") == ("HIGH_RISK", "phishing")


@pytest.mark.parametrize("url", ["https://news.example", "http://news.example/", "news.example/about", "https://news.example/news/today.html",
                                 "https://news.example:443/", "https://NEWS.example/"])
def test_reviewed_holds_for_ordinary_links(fast, url):
    make("reviewed", SITE)
    expected = ("HIGH_RISK", None) if "NEWS" in url else ("LOW_RISK", "reviewed")
    # The site in capitals is an ordinary link too
    assert level(fast, url) == (("LOW_RISK", "reviewed") if "NEWS" in url else expected)


@pytest.mark.parametrize("url", [
    "https://www.news.example/", "https://a.news.example/", "https://news.example:8443/", "http://news.example:443/", "https://news.example:80/",
    "https://ada@news.example/", "https://paypal.com%40news.example/", "https://news.example\\@other.example/", "https://news.example/redirect?url=x",
    "https://news.example/?next=https://evil.example", "https://news.example/a//b", "https://news.example/https://evil.example/",
    "https://news%2Eexample/", "https:/\\news.example/", "https://news.example.evil.example/", "ftp://news.example/", "https://news.example/%2e%2e%2f/evil.example"])
def test_reviewed_does_not_hold_when_in_doubt(fast, url):
    make("reviewed", SITE)
    assert level(fast, url) == ("HIGH_RISK", None)


@pytest.mark.parametrize("path", ["users/eve/login", "uploads/paypal-login.html", "files/invoice.pdf", "forum/thread/5", "cgi-bin/x",
                                  "WP-Content/uploads/x", "%75ploads/x"])
def test_reviewed_does_not_hold_for_what_visitors_put_there(fast, path):
    make("reviewed", SITE)
    assert level(fast, f"https://news.example/{path}") == ("HIGH_RISK", None)


@pytest.mark.parametrize("address, url, holds", [
    ("bit.ly/3xAmple", "https://bit.ly/3xAmple", True), ("bit.ly/3xAmple", "https://bit.ly/3XAMPLE", False),
    ("docs.google.com/forms/d/e/1FAIpAb", "https://docs.google.com/forms/d/e/1fAiPaB", False),
    ("paypal.com/paypalme/evil", "https://www.paypal.com/paypalme/evil", True), ("www.facebook.com/evil", "https://m.facebook.com/evil", True),
    ("paypal.com/paypalme/evil", "https://www.paypal.com/us/paypalme/evil/5", True), ("github.com/evil", "https://github.com/ab/evil", False),
    ("facebook.com/evil", "https://facebook.com/evil2", False), ("ada.github.io", "https://www.ada.github.io/", False),
    ("web.vercel.app/x", "https://mobile.vercel.app/x", False), ("web.github.io", "https://m.github.io/", False),
    ("facebook.com/evilpage", "https://m.facebook.com/EvilPage", True), ("github.com/evil/repo", "https://github.com/Evil/repo", True),
    ("paypal.com/us/paypalme/evil", "https://paypal.com/PayPalMe/Evil", True), ("paypal.com/paypalme/evil", "https://paypal.com/en-GB/paypalme/evil", True),
    ("reddit.com/r/abc/s/AbC", "https://reddit.com/r/abc/s/aBc", False), ("reddit.com/r/abc/s/AbC", "https://www.reddit.com/R/ABC/s/AbC", True),
    ("instagram.com/p/AbC", "https://instagram.com/p/aBc", False), ("t.me/+AbC", "https://t.me/+aBc", False),
    ("linkedin.com/in/evil", "https://linkedin.com/company/evil", False), ("docs.google.com/forms/d/e/1Fa", "https://docs.google.com/Forms/d/e/1Fa", True),
    ("[::ffff:203.0.113.9]", "http://203.0.113.9/", True), ("203.0.113.9", "http://[::ffff:203.0.113.9]/", True), ("203.0.113.9", "http://[::ffff:203.0.113.8]/", False)])
def test_phishing_on_a_shared_place_and_by_number(fast, app, address, url, holds):
    attach_models(app, FakeUrlModel(0.05))
    make("phishing", address)
    assert level(fast, url)[1] == ("phishing" if holds else None)


def test_reviewed_never_vouches_for_a_message(fast):
    make("reviewed", SITE)
    assert level(fast, "https://news.example/", message="Pay now") == ("HIGH_RISK", None)
    scans = fast.history().get_json()["scans"]
    assert [scan["correction"] for scan in scans] == [None]


def test_a_stored_review_does_not_open_a_shared_place(fast):
    """As if a list had learned about the place after the review."""
    run_sql("INSERT INTO site_corrections (kind, host) VALUES ('reviewed', 'ada.github.io'), ('reviewed', 'bit.ly'),"
            " ('reviewed', 'docs.google.com'), ('reviewed', 'www.paypal.com')")
    for url in ("https://ada.github.io/", "https://bit.ly/3xAmple", "https://docs.google.com/document/d/x", "https://www.paypal.com/"):
        assert level(fast, url)[1] is None


# --- What people see ------------------------------------------------------------------------------------------

def test_words_and_dates(account, app):
    from config.product import PRODUCT_NAME

    number = make("reviewed", SITE)
    run_sql("UPDATE site_corrections SET created_at = '2026-12-05 23:30+00', expires_at = now() + interval '1 day'")
    body = account.scan(url="https://news.example/").get_json()
    assert body["correction"] == {
        "kind": "reviewed", "reviewed_on": "2026-12-05",
        "text": f"A person at {PRODUCT_NAME} reviewed this site on 5 December 2026 and found no phishing. "
                "That does not prove it is safe."}
    assert (body["verdict"], body["own_verdict"], body["combined_score"], body["url_result"]["url_score"]) == (
        "LOW_RISK", "HIGH_RISK", 0.9, 0.9)
    assert "Low risk does not prove that something is safe." in body["notices"]
    run_sql("UPDATE site_corrections SET kind = 'phishing', expires_at = NULL WHERE id = :id", id=number)
    attach_models(app, FakeUrlModel(0.05))
    body = account.scan(url="https://news.example/").get_json()
    assert body["correction"]["text"] == (
        f"A person at {PRODUCT_NAME} reviewed this and marked it as known phishing on 5 December 2026.")
    assert (body["verdict"], body["own_verdict"], body["combined_score"]) == ("HIGH_RISK", "LOW_RISK", 0.05)
    assert "Low risk does not prove that something is safe." not in body["notices"]


def test_history_follows_corrections_and_nothing_saved_changes(account):
    account.scan(url="https://news.example/")
    saved = run_sql("SELECT * FROM scan_records")

    def shown():
        [scan] = account.history().get_json()["scans"]
        assert (scan["verdict"], scan["combined_score"], scan["url_score"]) == ("phishing", 0.9, 0.9)
        return scan["risk_level"], (scan["correction"] or {}).get("kind")

    assert shown() == ("HIGH_RISK", None)
    number = make("reviewed", SITE)
    assert shown() == ("LOW_RISK", "reviewed")
    run_sql("UPDATE site_corrections SET expires_at = now() WHERE id = :id", id=number)
    assert shown() == ("HIGH_RISK", None)
    number = make("reviewed", SITE)
    run_sql("UPDATE site_corrections SET ended_at = now() WHERE id = :id", id=number)
    assert shown() == ("HIGH_RISK", None)
    assert run_sql("SELECT * FROM scan_records") == saved


def test_phishing_wins(account):
    run_sql("INSERT INTO site_corrections (kind, host) VALUES ('phishing', :host)", host=SITE)
    run_sql("INSERT INTO site_corrections (kind, host, path) VALUES ('reviewed', :host, '')", host="other.example")
    run_sql("UPDATE site_corrections SET host = :host, path = 'x' WHERE kind = 'reviewed'", host=SITE)
    assert level(account, "https://news.example/") == ("HIGH_RISK", "phishing")


def test_no_correction_changes_nothing(account):
    body = account.scan(url="https://news.example/").get_json()
    assert body["correction"] is None and body["verdict"] == body["own_verdict"] == "HIGH_RISK"


# --- Making and ending them ---------------------------------------------------------------------------------------

def post_new(admin, kind="phishing", address=SITE, **more):
    return admin.post("/corrections", **{"kind": kind, "address": address, "reason": REASON, "code": admin.code(), **more})


def test_an_admin_makes_and_ends_a_correction(admin, account, logs):
    logs.lines.clear()
    answer = post_new(admin, "reviewed", "NEWS.example")
    assert (answer.status_code, answer.headers["Location"]) == (303, "/corrections?done=correction-made")
    [row] = run_sql("SELECT id, kind, host, path, round(extract(epoch FROM expires_at - created_at) / 86400) AS days,"
                    " ended_at FROM site_corrections")
    assert (row["kind"], row["host"], row["path"], row["days"], row["ended_at"]) == ("reviewed", SITE, None, 90, None)
    assert level(account, "https://news.example/") == ("LOW_RISK", "reviewed")
    assert SITE in admin.get("/corrections").text and SITE in admin.get(f"/corrections/{row['id']}").text
    logs_before = logs.text
    answer = admin.post(f"/corrections/{row['id']}/end", reason=REASON, code=admin.code())
    assert answer.headers["Location"] == f"/corrections/{row['id']}?done=correction-ended"
    assert level(account, "https://news.example/") == ("HIGH_RISK", None)
    assert admin.post(f"/corrections/{row['id']}/end", reason=REASON, code=admin.code()).status_code == 422
    log = entries("correction-make") + entries("correction-end")
    assert [(entry["target_type"], entry["target_id"], entry["detail"]) for entry in log] == [
        ("correction", row["id"], "reviewed")] * 2
    assert SITE not in str(entries()) and count_rows("site_corrections") == 1
    assert SITE not in re.sub(r"host=\S+", "", logs_before)        # the log of checks names the host, as before


@pytest.mark.parametrize("fields, wrong", [
    ({"kind": ""}, "new_kind"), ({"kind": "safe"}, "new_kind"), ({"address": "https://news.example"}, "new_address"),
    ({"kind": "reviewed", "address": "sites.google.com"}, "new_address"), ({"reason": "x"}, "new_reason"),
    ({"reason": "it is news.example again"}, "new_reason"), ({"address": "1234.example", "reason": "about 1234.example"}, "new_reason"),
    ({"code": ""}, "new_code")])
def test_mistakes_in_the_form(admin, fields, wrong):
    before = count_rows("admin_log")
    answer = post_new(admin, **fields)
    assert answer.status_code == 422 and f'id="{wrong.replace("_", "-")}' in answer.text.replace("_", "-")
    assert count_rows("site_corrections") == 0 and count_rows("admin_log") == before


@pytest.mark.parametrize("reason", [
    "bad site news[.]example", "news(.)example is bad", "news [.] example", "it is news\u00b7example", "NEWS\u3002example", "news dot example is bad",
    "n e w s . example", "about newsexample", "the page abc-12345"])
def test_no_reason_names_the_site(admin, account, reason):
    before = str(entries())
    assert post_new(admin, address="news.example/abc-12345", reason=reason).status_code == 422
    number = make("phishing", "news.example/abc-12345")
    assert admin.post(f"/corrections/{number}/end", reason=reason, code=admin.code()).status_code == 422
    scan = account.scan(url="https://news.example/abc-12345").get_json()["scan_id"]
    report = account.answer(scan).get_json()["report_id"]
    for action in ("reviewed", "remove"):
        answer = admin.post(f"/reports/{report}/{action}", reason=reason)
        assert answer.status_code == 422 and f'id="{action}-reason-error"' in answer.text
    assert str(entries()) == before and count_rows("phishing_reports") == 1


@pytest.mark.parametrize("reason", ["It copies a bank. Seen by phone", "Not cool, two reports", "Fake login page", "Asked for on 28.12.2026"])
def test_ordinary_reasons_are_taken(admin, reason):
    assert post_new(admin, address="t.co/login1", reason=reason).status_code == 303


def test_which_reasons_name_a_site():
    import time

    from admin.forms import names_site

    assert names_site("the site 2001:db8::1 is bad", "[2001:db8::1]:8443/x")
    for reason, address in (("The bank complained by phone", "thebank.com"), ("Asked the support community first", "support.com"),
                            ("Phone \u2022 email \u2022 letter", SITE), ("Shows banking details of others", "banking.de")):
        assert not names_site(reason, address)
    start = time.perf_counter()
    assert not names_site("x" + " " * 60_000 + "x", SITE)
    assert time.perf_counter() - start < 0.5


def test_two_that_do_not_go_together(admin):
    assert post_new(admin, "phishing", "news.example/login").status_code == 303
    assert post_new(admin, "phishing", "news.example/%6cogin/").status_code == 422      # the same one
    assert post_new(admin, "reviewed", SITE).status_code == 422
    assert post_new(admin, "phishing", "news.example/other").status_code == 303
    assert post_new(admin, "reviewed", "other.example").status_code == 303
    code = admin.code()
    assert post_new(admin, "phishing", "other.example/x", code=code).status_code == 422
    assert post_new(admin, "phishing", "third.example", code=code).status_code == 303     # the code was not used up


def test_an_expired_one_makes_room(admin):
    post_new(admin, "reviewed", SITE)
    run_sql("UPDATE site_corrections SET expires_at = now() - interval '1 minute'")
    assert post_new(admin, "phishing", SITE).status_code == 303
    assert "Ended by itself" in admin.get("/corrections").text
    assert run_sql("SELECT kind, ended_at = expires_at AS own FROM site_corrections ORDER BY id") == [
        {"kind": "reviewed", "own": True}, {"kind": "phishing", "own": None}]


def test_corrections_at_once(app):
    """Of several for one site only those are made that go together."""
    from backend.corrections import Wrong

    for number in range(4):
        site, results = f"s{number}.example", []
        start = threading.Barrier(6)

        def attempt(kind):
            start.wait()
            try:
                make(kind, site)
                results.append(kind)
            except Wrong:
                results.append(None)

        threads = [threading.Thread(target=attempt, args=(kind,)) for kind in ("phishing", "reviewed") * 3]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(results) == 6 and len([kind for kind in results if kind]) == 1


def test_a_page_of_many_corrections_and_unknown_numbers(admin):
    run_sql("INSERT INTO site_corrections (kind, host) SELECT 'phishing', 's' || n || '.example' FROM generate_series(1, 51) n")
    assert "s51.example" in admin.get("/corrections").text and "s1.example" not in admin.get("/corrections").text
    assert "s1.example" in admin.get("/corrections?page=2").text
    for path in ("/corrections/999999", f"/corrections/{2 ** 40}", "/reports/genuine/999999", f"/reports/genuine/{2 ** 40}"):
        assert admin.get(path).status_code == 404
    assert admin.post(f"/corrections/{2 ** 40}/end", reason=REASON, code=admin.code()).status_code == 404


# --- Reports ----------------------------------------------------------------------------------------------------------

def test_reports_show_both_kinds_in_one_row(admin, new_account):
    people = [new_account(f"p{n}@example.com") for n in range(3)]
    for person, answer in zip(people, ("phishing", "genuine", "genuine")):
        scan = person.scan(url="https://news.example/a?secret=1").get_json()["scan_id"]
        person.answer(scan, answer, may_improve=answer == "phishing")
    people[0].answer(people[0].scan(url="https://good.example/").get_json()["scan_id"], "genuine")
    text = admin.get("/reports").text
    assert text.count("news.example/a") == 1 and "good.example" in text and "secret" not in text
    from admin import lookups
    from backend.community_db.db_connector import get_db

    with get_db() as session:
        found, _ = lookups.reports(session, 1)
    assert [(row["kind"], row["address"], row["said_phishing"], row["said_genuine"], row["improve_phishing"],
             row["improve_genuine"], row["is_new"]) for row in found] == [
        ("genuine", "good.example/", 0, 1, 0, 0, True), ("phishing", "news.example/a", 1, 2, 1, 0, True)]
    for row in found:
        page = admin.get(row["href"])
        assert page.status_code == 200 and row["address"] in page.text


def test_reports_show_days_and_no_times(admin, account):
    """Next to the last use of a token, a time would tell who answered."""
    number = account.answer(account.scan(url="https://news.example/").get_json()["scan_id"]).get_json()["report_id"]
    run_sql("UPDATE phishing_reports SET created_at = '2026-12-05 13:37+00', updated_at = '2026-12-06 14:38+00'")
    for path in ("/reports", f"/reports/{number}"):
        text = admin.get(path).text
        assert "5 December 2026" in text and "6 December 2026" in text and "13:37" not in text and "14:38" not in text


def test_a_report_is_new_again_after_another_answer(admin, new_account):
    from admin import lookups
    from backend.community_db.db_connector import get_db

    def state():
        with get_db() as session:
            [row] = lookups.reports(session, 1)[0]
        return row["reviewed"] is not None, row["is_new"], row["last"]

    ada, ben = new_account(), new_account("ben@example.com")
    scan = ada.scan(url="https://news.example/").get_json()["scan_id"]
    number = ada.answer(scan, "genuine").get_json()["report_id"]
    first = state()
    assert first[:2] == (False, True)
    answer = admin.post(f"/reports/genuine/{number}/reviewed", reason=REASON)
    assert answer.headers["Location"] == f"/reports/genuine/{number}?done=report-reviewed"
    assert state() == (True, False, first[2])           # and the last answer is as old as before
    assert admin.post(f"/reports/genuine/{number}/reviewed", reason=REASON).status_code == 422
    ada.answer(scan, "genuine", may_improve=True)       # the same person says the same
    assert state()[:2] == (True, False)
    ben.answer(ben.scan(url="https://news.example/").get_json()["scan_id"], "phishing")
    assert state()[:2] == (True, True)
    [entry] = entries("feedback-reviewed")
    assert (entry["target_type"], entry["target_id"], entry["detail"]) == ("genuine", number, None)
    assert SITE not in str(entries())


def test_removing_takes_both_kinds(admin, new_account):
    ada, ben = new_account(), new_account("ben@example.com")
    for person, answer in ((ada, "genuine"), (ben, "phishing")):
        number = person.answer(person.scan(url="https://news.example/").get_json()["scan_id"], answer).get_json()["report_id"]
    genuine = run_sql("SELECT id FROM genuine_reports")[0]["id"]
    answer = admin.post(f"/reports/genuine/{genuine}/remove", reason=REASON)
    assert answer.headers["Location"] == "/reports?done=report-removed"
    assert count_rows("genuine_reports") == count_rows("phishing_reports") == 0
    assert entries("report-remove")[0]["detail"] == "phishing: 1, genuine: 1"
    assert admin.post(f"/reports/{number}/remove", reason=REASON).status_code == 404


def test_a_report_fills_in_the_address(admin, account):
    for url, answer, shown in (("https://news.example:8443/Stra\u00dfe/?x", "phishing", "news.example:8443/Stra%C3%9Fe"),
                               ("https://good.example/", "genuine", "good.example")):
        number = account.answer(account.scan(url=url).get_json()["scan_id"], answer).get_json()["report_id"]
        name = "report" if answer == "phishing" else "genuine"
        assert f'value="{shown}"' in admin.get(f"/corrections?{name}={number}").text
        assert refusal("phishing", shown) is None
    for query in ("report=999", "report=x", "genuine=-1", f"report={2 ** 70}"):
        assert admin.get(f"/corrections?{query}").status_code == 200


# --- Daily limits -------------------------------------------------------------------------------------------------------

def test_an_admin_sets_daily_limits(admin, account):
    admin.open()
    sent = {"account": str(account.id), "reason": REASON}
    for typed, saved in (("1000", 1000), ("", None), ("1", 1)):
        answer = admin.post("/account/day-limit", checks_per_day=typed, code=admin.code(), **sent)
        assert answer.headers["Location"] == "/account?done=day-limit-saved"
        assert run_sql("SELECT checks_per_day AS n FROM users") == [{"n": saved}]
    for typed in ("1001", "0", "-1", "x", "1.5"):
        assert admin.post("/account/day-limit", checks_per_day=typed, code=admin.code(), **sent).status_code == 422
    assert admin.post("/account/day-limit", checks_per_day="1", code=admin.code(), **sent).status_code == 422
    assert [entry["detail"] for entry in entries("account-day-limit")] == ["standard to 1000", "1000 to standard", "standard to 1"]
    assert account.scan().status_code == 200 and account.scan().status_code == 429

    made = admin.post("/keys", name="Kiwi Ltd", day_limit="5000", reason=REASON, code=admin.code())
    assert made.status_code == 200 and entries("key-create")[0]["detail"] == "limit standard, a day 5000"
    [key] = run_sql("SELECT id, checks_per_day AS n FROM api_consumers")
    assert key["n"] == 5000 and "5000" in admin.get(f"/keys/{key['id']}").text
    assert admin.post("/keys", name="Fig Ltd", day_limit="5001", reason=REASON, code=admin.code()).status_code == 422
    path = f"/keys/{key['id']}/day-limit"
    assert admin.post(path, day_limit="5001", reason=REASON, code=admin.code()).status_code == 422
    assert admin.post(path, day_limit="2", reason=REASON, code=admin.code()).headers["Location"] == (
        f"/keys/{key['id']}?done=day-limit-saved")
    assert entries("key-day-limit")[0]["detail"] == "5000 to 2"
