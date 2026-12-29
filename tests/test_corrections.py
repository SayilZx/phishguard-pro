"""What an admin may correct, which links it holds for, and what people see then."""

import base64
import hashlib
import random
import re
import threading
import time
import uuid
from types import SimpleNamespace
from urllib.parse import quote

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
    "https://m.news.example/login", "https://news.example.org/login", "https://other.example/news.example/login",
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


# --- What may follow the ? in a link to a reviewed site ------------------------------------------------------

def reviewed(address, host=SITE):
    """Does a review of this site hold for the link?  Without the database, because there are many."""
    from backend.corrections import _is_reviewed

    url = f"https://{host}{address}" if address.startswith("/") else address
    return _is_reviewed(SimpleNamespace(kind="reviewed", host=host, path=None), url)


def coded(text, how):
    """The text as a code of letters, numbers, - and _"""
    data = text.encode()
    return {"base64": lambda: base64.urlsafe_b64encode(data), "base32": lambda: base64.b32encode(data),
            "hex": lambda: data.hex().encode()}[how]().decode().rstrip("=")


@pytest.mark.parametrize("address", [
    "/?email=ada@example.org", "/?email=ada%40example.org", "/?e-mail=ada.lovelace%2Bnews@mail.example.org", "/?user_email=ada",
    "/?mail=", "/?login_email=ada_l@example.org&page=2",
    "/login?next=/account", "/login?next=%2Faccount%2Forders", "/login?return=https://news.example/account", "/login?next=/",
    "/login?redirect=https%3A%2F%2Fnews.example%2Faccount", "/login?return_url=https://news.example", "/login?go=/news/today.html",
    "/login?next=/orders?page=2", "/login?next=%2Forders%3Fpage%3D2%26sort%3Ddate", "/login?next=/user/settings",
    "/?ref=newsletter", "/?from=home", "/stores?location=New+York", "/stores?location=a+bc,def+g", "/?code=welcome", "/?code=SPRING25", "/?code=ab12",
    "/?token=abc123", "/?token=welcome", "/?sid=", "/?session_id=8f14e45fceea167a5a36dedd4bea2543", "/?csrf_token=Zk3-x_9QpL2vT7",
    "/?token=3f2b8c1e-5d47-4a9b-8e6f-1c2d3e4f5a6b", f"/?sig={hashlib.sha256(b'ada').hexdigest()}",
    f"/?token={base64.urlsafe_b64encode(hashlib.sha256(b'ben').digest()).decode().rstrip('=')}",
    "/?utm_source=mail&utm_campaign=spring-sale&gclid=EAIaIQobChMI7d2V9rTq-gIVhYxoCR0q7wJtEAAYASAAEgKq3PD_BwE",
    "/user/settings", "/user/settings/", "/users/login", "/users/logout", "/account/orders", "/profile/preferences",
    "/users/register", "/user/password", "/profile/notifications", "/user/settings?token=abc123",
    "/shop?size=12&color=red", "/?a=1&b=1", "/news?a=1&&b=2"])
def test_a_review_reaches_ordinary_links(address):
    assert reviewed(address)


OUTSIDE = ["https://evil.example/", "http://evil.example", "//evil.example", "evil.example", "/\\evil.example", "\\\\evil.example",
           "/%5Cevil.example", "https:/evil.example", "https:evil.example", "https:///evil.example", "https:\\evil.example",
           "https://news.example@evil.example/", "https://news.example:443@evil.example", "https://news.example.evil.example/",
           "https://evil.example/news.example", "https://news.example\\@evil.example", "https://evil.example#news.example",
           "203.0.113.9", "3405803785", "0xCB007109", "0xCB.0.113.9", "031300070411", "cb007109", "CB007109", "[2001:db8::1]",
           "https://[2001:db8::1]/", "//[::ffff:203.0.113.9]", "2001:db8::1", "203-0-113-9", "localhost", "evil%2Eexample", "%2F%2Fevil.example",
           "/%2Fevil.example", "/%09/evil.example", "/\t/evil.example", "/\n/evil.example", " //evil.example", "javascript:alert", "data:text/html,x",
           "ftp://news.example/", "evil\u3002example", "\uff0f\uff0fevil.example", "//\u0435vil.example", "evil.example/", "e vil.example",
           "a;next=//evil.example", "//news.example/", "/account/../..//evil.example", "/a//evil.example", "/./evil.example", "@evil.example"]


@pytest.mark.parametrize("name", ["next", "return_url", "url", "to", "login_redirect", "code", "ref", "from", "location", "token", "sid",
                                  "csrf_token", "gclid", "email", "q", "utm_source", "state", "key"])
def test_a_review_holds_for_no_address_after_the_question_mark(name):
    # Words and short numbers stay possible where the name says nothing about another page
    words = ("203-0-113-9", "localhost", *(["CB007109", "cb007109", "031300070411"] if name == "utm_source" else []))
    outside = [address for address in OUTSIDE if name not in ("q", "email", "utm_source", "state", "key") or address not in words]
    for spell in (str, quote, lambda text: quote(text, safe=""), lambda text: quote(quote(text, safe=""), safe="")):
        assert [address for address in outside if reviewed(f"/a?{name}={spell(address)}")] == []


@pytest.mark.parametrize("address", [
    # Not exactly this site
    "/?next=http://news.example/", "/?next=https://news.example:443/", "/?next=https://news.example./", "/?next=https://ada@news.example/",
    "/?next=https://www.news.example/", "/?next=https://NEWS.example/", "/?next=HTTPS://news.example/", "/?next=https://news.example?x=1",
    "/?next=https://news.example//evil", "/?next=https://news.example/redirect",
    # A bare word, or nothing
    "/?next=account", "/?url=evil", "/?host=evil", "/?next=", "/?next", "/?next=..", "/?next=1",
    # Inside it: visitors' pages, another address, dots, a fragment, codes
    "/?next=/uploads/x", "/?next=/user/ada", "/?next=/redirect", "/?next=/a/../b", "/?next=/./a", "/?next=/a%23b", "/?next=/%252Fevil",
    "/?next=/%2561ccount", "/?next=/a?next=/b", "/?next=/a?url=evil", "/?next=/a%3Fnext%3D%2F%2Fevil.example",
    "/?next=/a%3Furl%3Dhttps://evil.example", "/?next=/a%3Fx%3D1%26x%3D2", "/?next=/a%3Ftoken%3Dabc123", "/?next=/+/evil", "/?next=/%20/evil",
    "/?next=/a?b?c", "/?next=/evil.example", "/?next=/a;b", "/?next=/@evil", "/?next=/~ada", "/?next=%2Fa%0D%0Ax", "/?next=/" + "a" * 400])
def test_only_an_address_of_this_very_site_may_follow_next(address):
    assert not reviewed(address)


@pytest.mark.parametrize("query", [
    "a=1&a=2", "a=1&A=2", "a=1&%61=2", "next=/a&next=/b", "user-id=1&user_id=2", "userid=1&user_id=2", "email=a@example.org&e-mail=b@example.org",
    "a[]=1", "a%5B%5D=1", "a[x]=1", "a=1;b=2", "a=1;next=//evil.example", "a;b=1", "=x", "=", "%20=1", "+next=evil", "%20next=evil",
    "next%00=evil", "ne%09xt=evil", "n%65xt=evil", "a.b=1", "amp;next=/a&x=1", "%26next=evil", "q=a%26next=evil", "n\u0435xt=evil"])
def test_names_that_are_given_twice_or_unclear(query):
    assert not reviewed(f"/a?{query}")


@pytest.mark.parametrize("query", [
    "email=ada@evil", "email=ada@203.0.113.9", "email=ada@example.org/x", "email=ada@example.org@evil.example", "email=//ada@example.org",
    "email=ada@example.org,ben@example.org", "email=ada@example.org%0A", "email=ada%2540example.org", "email=ada:x@example.org",
    "email=ada@example.org.", "email=ada@.example.org", "email=.ada@example.org", "email=%22ada%22@example.org", "email=mailto:ada@example.org",
    "email=ada@ex%C3%A4mple.org", "email=" + "a" * 65 + "@example.org", "email=a@" + "b." * 130 + "org", "email=example.org",
    "x=ada@example.org", "next=ada@example.org", "token=ada@example.org",
    "x=12345678", "price=12.50", "v=1.2.3", "code=12345678", "code=SPRING-25-%2F", "code=0x7f000001", "code=7f000001", "code=7F000001",
    "ref=evil.example", "from=/account", "ref=a1b2c3", "location=//evil", "token=a.b", "token=a/b", "token=a+b", "token=abc%3D", "token=~a",
    "token=" + "ab1" * 22, "gclid=" + "ab1" * 67, "token=12345678", "token=0x7f", "token=20261229-1", "token=1-2-3-4",
    "state=abc123xyz", "key=abc123xyz", "id=abc123xyz", "access_token=abc123"])
def test_values_that_a_review_does_not_reach(query):
    assert not reviewed(f"/a?{query}")


@pytest.mark.parametrize("how", ["base64", "base32", "hex"])
@pytest.mark.parametrize("name", ["token", "gclid", "sig", "code"])
def test_no_address_hides_in_a_code(name, how):
    for text in ("https://evil.example", "//evil.example/x", "evil.example", "e.com", "203.0.113.9", "%2F%2Fevil", "localhost", "localhost:80",
                 "{\"u\":\"evil\"}", "3405803785", "/\\evil.example", "elpmaxe.live", "b\u00fccher.example"):
        code = coded(text, how)
        for spelled in (code, code[::-1], "a" + code, "ab-" + code, "x7_" + code, code + "x", code.lower() if how != "base64" else code,
                        code.upper() if how != "base64" else code, coded(code, "base64"), coded(code, "hex"),
                        coded(code[::-1], "base32"), coded(coded(code, "base64"), "base64")):
            assert not reviewed(f"/a?{name}={spelled}"), (text, spelled)
    if how == "base64":
        for padded in ("=", "%3D", "=="):
            assert not reviewed(f"/a?{name}={coded('evil.example', how)}{padded}")


@pytest.mark.parametrize("code", [
    "68747470733a2f2f6576696c2e6578616d706c65", "68-74-74-70-73-3a-2f-2f-65-76-69-6c-2e-65", "6576696c-2e65-7861-6d70-6c6500000000",
    "aAB0AHQAcABzADoALwAvAGUAdgBpAGwALgBlAHgAYQBtAHAAbABlAA", "0065002e0063006f006d", "NB2HI4dTHIXS6ZLWnFWC4ZLYmFWXA3DF",
    "x9_mUxgg33nf4", "aHR0cHM6WzIwMDE6ZGI4OjoxXQ-9Fjfkb", "aHR0cHM6WzIwMDE6ZGI4OjoxXQ", "D1IN6P1T74NMIPR5EHNM2T35DLM6A", "HEXAMPLElocalhost",
    "cb-00-71-09", "203-0-113-9", "203_0_113_9", "2f2f652e636f6d", "bW9jLmUvLzpzcHR0aA", "CAESFGh0dHBzOi8vZXZpbC5leGFtcGxlGAE"])
def test_more_ways_to_hide_an_address(code):
    """The site in small and capital letters, by two bytes a letter, with - between, from behind, and among other bytes."""
    assert not reviewed(f"/a?token={code}") and not reviewed(f"/a?gclid={code}")


@pytest.mark.parametrize("code", [
    "https-3A__evil-2Eexample_", "https-3A-2F-2Fevil-2Eexample", "https_3A_2F_2Fevil_2Eexample", "_2F_2Fevil_2Eexample", "evil-2Eexample",
    "evil_2eexample", "evilx2Eexample", "evil2Eexample", "evil2ecom", "t-2Eco", "203-2E0-2E113-2E9", "elpmaxeE2-live", "2F2Fevil", "3A2F2Fevil",
    "x68x74x74x70x73x3ax2fx2fx65x76", "u0068u0074u0074u0070", "0x680x740x740x700x3a", "_x65_x2e_x63_x6f_x6d", "65-2e-63-6f-6d", "65_2E_63_6F_6D",
    "x104x116x116x112x58x47", "x101x46x99x111x109",
    "https-evil-example", "http---evil-example", "https__evil_example", "httpsevilexample", "elpmaxe-live-sptth", "www-evil-example", "wwwevilexample",
    "elpmaxe-live-www", "evil-dot-example", "EVIL_DOT_EXAMPLE", "evilDOTexample", "evildotcom", "slash-slash-evil", "evil-example", "evil-example-com",
    "Evil-Example-Com", "evil_com_login", "moc-live", "evildotru", "evilDotxyz", "evil-point-ru", "evil-punkt-de", "evil2exyz", "evil252Eru", "evil-u002E-io", "evil-252Eio", "evil--ru",
    "evil-bank-co-uk", "203dot0dot113dot9", "203-punkt-0-punkt-113-punkt-9", "2032E02E1132E9", "203--0--113--9", "slashslashevil", "xn--vil-9ia", "x-xn--vil-9ia",
    "ip-203-0-113-9", "x203-0-113-9", "203-0-113-9-sslip-io", "xcb007109", "a0xCB007109", "id-cb007109", "x3405803785", "ip-3405803785", "CB-0-71-9",
    "0xCB-0-0x71-9", "0313-0-0161-011", "203-28937", "203-0-28937", "2001-db8--1",
    "evil-com-Ab1", "login-evil-com-3xYz", "Zq9evil-com", "evil-example-Ab1", "Evil-example-3xYz", "evil_Com_3xYz", "bit-ly-3xYz", "evil--ru-9A",
    # Each of these is found by one test only
    "a1-_2F_2Fevil-2Eru_2F3xYz", "evil-shop_2Fx1", "evil-dot-Ru-B2x", "bitDOTly_-B2x"])
def test_no_address_stands_there_almost_readable(code):
    names = ["token", "sid", "gclid", "csrf_token"]
    if not re.search(r"\d|moc", code):
        names += ["ref", "from", "location", "code"]
    for name in names:
        assert not reviewed(f"/a?{name}={code}"), name
        assert not reviewed(f"/login?next=/a?{name}={code}"), name
    for name in ("ref", "code"):
        assert not reviewed(f"/a?{name}={code.replace('-', '%20').replace('_', '+')}") or re.search(r"\d|moc", code), name


@pytest.mark.parametrize("text", ["t.co", "t.co/", "t.co/x", "x.co/ab", "x.co:80", "a.b.co", "/x.co", "@x.co", "x.co#", " x.co", "x.co\n", "a.io?x", "1.1.1",
                                  "8.8.99", "::1", "2a::1", "//x", "x.ai/z"])
def test_short_addresses_in_codes(text):
    for how in ("base64", "base32", "hex"):
        code = coded(text, how)
        for spelled in (code, code[::-1], coded(code, "base64"), coded(code, "hex")):
            assert not reviewed(f"/a?token={spelled}"), (how, spelled)


@pytest.mark.parametrize("before", [
    *(coded(text, how) for text in ("https://evil.example", "//evil.example", "evil.example") for how in ("base64", "base32", "hex")),
    coded("//evil.example", "base32").lower(), coded("e.com", "base32").lower(), "PEXHIZLTOQ", "orxhiytepbrgultdn4", "www.evil.example", "evil.example", "evil.com.login", "evil-dot-com",
    "evil.dot.ru", "evildotru", "evil-2Eru", "https-3A-2F-2Fevil", "0xCB.0.113.9", "203-0-113-9", "203.0.28937", "EVIL.EXAMPLE",
    "evil.com", "203.0.113.9", "3405803785", "0xCB007109", "cb007109", "localhost", "https", "xn--vil-9ia", "ada+www.evil.example", "x+203.0.113.9"])
def test_no_address_before_the_at_of_an_email(before):
    assert not reviewed(f"/?email={quote(before)}@example.org") and not reviewed(f"/a?next=/a?email={quote(before)}@example.org")


@pytest.mark.parametrize("query", [
    "email=ada.lovelace@example.org", "email=ada%2Bnews@example.org", "email=ada1990@example.org", "email=ada_l-1990@example.org", "email=a.b.lovelace@example.org",
    "ref=summer-sale", "from=2026-12-29", "location=paris-fr", "ref=opt-in", "ref=top-ten", "code=WELCOME-BACK", "token=welcome-back", "ref=mail+footer",
    "username=ada", "user_name=ada.schmidt@example.org", "PHPSESSID=8f14e45fceea167a5a36dedd4bea2543", "gbraid=0AAAAAo4mICE3xYz-Qk9_b",
    "wbraid=CjgKCAjwq3PD_BwE", "token=1234567", "sid=a1b2c3d4e5", "token=e4d909c290d0fb1ca068ffaddf22cbd0", "token=3F2B8C1E-5D47-4A9B-8E6F-1C2D3E4F5A6B"])
def test_ordinary_values_that_must_stay_possible(query):
    assert reviewed(f"/a?{query}")


@pytest.mark.parametrize("before", [
    "ada.schmidt", "ada.green", "ada.schwarz", "ada.ferrari", "ada.khan", "a.young", "b.hill", "felixhill", "fatima.young", "max.mustermann",
    "monica.harlemite", "Ada.Schmidt", "ADA.SCHMIDT", "ada.de", "tod.smith", "ada_schmidt", "ada-green", "ada.green99", "adagreen1990", "christian71",
    "max77.green", "ada.green+news"])
def test_ordinary_people_have_ordinary_addresses(before):
    """Many surnames are endings of sites too."""
    assert reviewed(f"/?email={quote(before)}@example.org") and reviewed(f"/a?next=/a?email={quote(before)}@example.org")


def test_a_value_without_an_at_keeps_the_stricter_rule():
    assert not reviewed("/?email=www+evil") and not reviewed("/?email=evil-com") and not reviewed("/?email=evil--ru")


@pytest.mark.parametrize("inner", ["base64", "base32", "hex"])
@pytest.mark.parametrize("outer", ["base64", "base32"])
def test_no_address_in_a_code_in_a_code_with_letters_around_it(inner, outer):
    code = coded(coded("https://evil.example", inner), outer)
    for spelled in (f"9sQ-{code}", f"{code}-9sQ", f"OxfoB8Vey-{code}", f"{code}-9sQgn"):
        assert not reviewed(f"/a?gclid={spelled}"), spelled


def test_random_codes_are_rarely_taken_for_an_address():
    chance = random.Random(5)
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    makers = {"token": [lambda: base64.urlsafe_b64encode(chance.randbytes(32)).decode().rstrip("="),
                        lambda: chance.randbytes(32).hex(), lambda: chance.randbytes(16).hex(),
                        lambda: str(uuid.UUID(bytes=chance.randbytes(16), version=4)),
                        lambda: "".join(chance.choices(letters, k=20))],
              "gclid": [lambda: base64.urlsafe_b64encode(chance.randbytes(70)).decode().rstrip("=")]}
    for name, kinds in makers.items():
        for number, kind in enumerate(kinds):
            refused = sum(not reviewed(f"/a?{name}={kind()}") for _ in range(400))
            assert refused <= 8, (name, number, refused)


@pytest.mark.parametrize("path", [
    "/user/ada", "/users/ada/settings", "/user/settings/ada", "/user", "/users/", "/files/settings", "/uploads/login", "/x/user/settings",
    "/user//settings", "/user/settings.html", "/user/x/../settings", "/User/Settings", "/user/%73ettings", "/profile/ada", "/u/settings",
    "/users/evil", "/user\\settings"])
def test_what_visitors_made_stays_out(path):
    assert not reviewed(path)


@pytest.mark.parametrize("url", [
    "https://redirect.news.example/?a=1", "https://go.news.example/", "https://click.news.example/?token=abc123"])
def test_a_name_in_front_that_sends_on_stays_out(url):
    assert not reviewed(url, url.split("/")[2])


def test_long_links_are_read_quickly():
    code = base64.urlsafe_b64encode(random.Random(1).randbytes(150)).decode()
    slow = "aB3-x9_Qz7" * 3 + "abcdefghijk234567ABCDEFGHIJK" * 6
    assert reviewed(f"/a?gclid={slow}")             # so that every test there is runs
    links = ["/a?" + "&".join(f"{letter}_next=/a?gclid={slow}" for letter in "abcdefghi"),
             "/a?" + "&".join(f"a{'b' * (number % 20)}c={number}" for number in range(200)), "/a?token=" + "a" * 1990,
             "/a?email=" + "a." * 990 + "@b", "/a?next=/" + "a/" * 990, "/a?next=" + "%25" * 660,
             "/a?" + "&".join(f"{name}={code[:200]}" for name in ("gclid", "fbclid", "msclkid"))
             + "".join(f"&{name}={code[:64]}" for name in ("token", "sid", "session", "csrf", "nonce", "sig", "hash", "signature"))]
    for link in links:
        reviewed(link)
        start = time.perf_counter()
        for _ in range(10):
            reviewed(link)
        assert (time.perf_counter() - start) / 10 < 0.05, link[:40]


def test_people_see_a_review_for_these_links(fast):
    make("reviewed", SITE)
    for path in ("?email=ada@example.org", "login?next=/account", "?token=abc123", "user/settings"):
        assert level(fast, f"https://news.example/{path}") == ("LOW_RISK", "reviewed")
    for path in ("login?next=//evil.example", f"?token={coded('https://evil.example', 'base64')}", "user/ada"):
        assert level(fast, f"https://news.example/{path}") == ("HIGH_RISK", None)


# --- With and without www ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("site", ["evil.example", "example.com", "example.co.uk", "shop.example.com", "xn--bcher-kva.example"])
def test_www_is_the_same_site_for_phishing(fast, app, site):
    attach_models(app, FakeUrlModel(0.05))
    for entered, other in ((site, f"www.{site}"), (f"www.{site}", site)):
        run_sql("DELETE FROM site_corrections")
        make("phishing", entered)
        for host in (entered, other, f"{other}:8443", f"ada@{other}"):
            assert level(fast, f"https://{host}/a") == ("HIGH_RISK", "phishing"), (entered, host)
        for host in (f"m.{site}", f"shop.{site}", f"www.shop.{site}", f"www.www.{site}", f"www2.{site}", f"www-{site}", f"www{site}"):
            assert level(fast, f"https://{host}/a")[1] is None, (entered, host)


def test_www_with_a_path(fast, app):
    attach_models(app, FakeUrlModel(0.05))
    make("phishing", "www.evil.example/login")
    assert level(fast, "https://evil.example/LOGIN/2") == ("HIGH_RISK", "phishing")
    assert level(fast, "https://evil.example/")[1] is None
    make("phishing", "example.com/a")
    assert level(fast, "https://www.example.com/x/../a") == ("HIGH_RISK", "phishing")
    assert level(fast, "https://www.example.com/b")[1] is None


@pytest.mark.parametrize("address, other", [
    ("ada.github.io", "www.ada.github.io"), ("www.ada.github.io", "ada.github.io"), ("ada.netlify.app", "www.ada.netlify.app"),
    ("evil.weebly.com", "www.evil.weebly.com"), ("evil.fandom.com", "www.evil.fandom.com"), ("evil.s3.amazonaws.com", "www.evil.s3.amazonaws.com"),
    ("www.co.uk", "co.uk"), ("www.com", "com"), ("www.www.example.com", "www.example.com"),
    ("www.www.example.com", "example.com"), ("mail.paypal.com/invoice/x1", "www.mail.paypal.com/invoice/x1"), ("203.0.113.9", "www.203.0.113.9")])
def test_names_that_www_does_not_join(address, other):
    from backend.corrections import _with_and_without_www

    host = address.partition("/")[0]
    assert _with_and_without_www(host) == {host}
    assert host not in _with_and_without_www(other)


def test_a_company_keeps_its_names(fast, app):
    attach_models(app, FakeUrlModel(0.05))
    make("phishing", "paypal.com/paypalme/evil")
    assert level(fast, "https://www.paypal.com/paypalme/evil")[1] == "phishing"
    assert level(fast, "https://www.paypal.com/paypalme/other")[1] is None


def test_a_review_is_for_exactly_the_entered_name(fast):
    make("reviewed", "www.news.example")
    assert level(fast, "https://news.example/")[1] is None
    assert level(fast, "https://www.news.example/")[1] == "reviewed"
    make("reviewed", SITE)                  # both names can have one
    assert level(fast, "https://news.example/")[1] == "reviewed"


@pytest.mark.parametrize("first, second", [(SITE, f"www.{SITE}"), (f"www.{SITE}", SITE)])
def test_room_for_both_names(app, first, second):
    from backend.corrections import Wrong

    make("phishing", first)
    make("phishing", f"{first}/login")
    for kind, address in (("phishing", second), ("phishing", f"{second}/login"), ("reviewed", second), ("reviewed", first)):
        with pytest.raises(Wrong):
            make(kind, address)
    make("phishing", f"{second}/other")
    run_sql("DELETE FROM site_corrections")
    make("reviewed", first)
    with pytest.raises(Wrong):
        make("phishing", f"{second}/login")
    run_sql("UPDATE site_corrections SET expires_at = now() - interval '1 minute'")
    make("phishing", second)
    with pytest.raises(Wrong):
        make("reviewed", first)


def test_old_rows_for_both_names(fast, app):
    """Phishing wins, then the newest.  They can stand there from the time when the two names were apart."""
    run_sql("INSERT INTO site_corrections (kind, host, created_at) VALUES ('phishing', 'www.news.example', '2026-12-03 12:00+00'),"
            " ('phishing', 'news.example', '2026-12-04 12:00+00'), ('reviewed', 'www.example.com', '2026-12-05 12:00+00'),"
            " ('phishing', 'example.com', '2026-12-02 12:00+00'), ('phishing', 'www.other.example', '2026-12-07 12:00+00'),"
            " ('phishing', 'other.example', '2026-12-06 12:00+00')")
    run_sql("UPDATE site_corrections SET id = id + 100 WHERE host = 'www.other.example'")
    for site, day in ((SITE, "2026-12-04"), ("example.com", "2026-12-02"), ("other.example", "2026-12-07")):
        for host in (site, f"www.{site}"):
            found = fast.scan(url=f"https://{host}/").get_json()
            assert (found["verdict"], found["correction"]["reviewed_on"]) == ("HIGH_RISK", day), host


def test_both_names_at_the_same_moment(app):
    from backend.corrections import Wrong

    for number, kinds in enumerate((("phishing", "phishing"), ("phishing", "reviewed"), ("reviewed", "phishing"), ("reviewed", "reviewed")) * 2):
        results, start = [], threading.Barrier(6)

        def attempt(kind, site):
            start.wait()
            try:
                make(kind, site)
                results.append(site)
            except Wrong:
                results.append(None)

        sites = (f"s{number}.example", f"www.s{number}.example")
        threads = [threading.Thread(target=attempt, args=pair) for pair in list(zip(kinds, sites)) * 3]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        made = [site for site in results if site]
        # A review holds for one name only, so there can be one for each
        assert len(results) == 6 and (sorted(made) == sorted(sites) if set(kinds) == {"reviewed"} else len(made) == 1), kinds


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


@pytest.mark.parametrize("entered, reason", [
    ("www.evil.example", "evil dot example copies a bank"), ("evil.example", "www dot evil dot example copies a bank")])
def test_no_reason_names_the_site_by_its_other_name(admin, entered, reason):
    before = str(entries())
    assert post_new(admin, address=entered, reason=reason).status_code == 422
    number = make("phishing", entered)
    assert admin.post(f"/corrections/{number}/end", reason=reason, code=admin.code()).status_code == 422
    assert str(entries()) == before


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
    # With and without www it is the same site
    for address in ("evil.example", "www.evil.example", "www.evil.example/login"):
        for reason in ("evil dot example copies a bank", "www dot evil dot example is bad", "about wwwevilexample", "evil example is bad", "evil[.]example"):
            assert names_site(reason, address), (reason, address)
    assert not names_site("The com address is bad", "www.com") and not names_site("A bank called evil", "www.evil.example")
    start = time.perf_counter()
    assert not names_site("x" + " " * 60_000 + "x", SITE)
    assert time.perf_counter() - start < 0.5


def test_the_page_says_what_a_correction_reaches(admin):
    text = admin.get("/corrections?done=correction-made").text
    for words in ("A review does not reach every link of the site", "with and without www", "together with a message",
                  "/uploads/", "more than 7 digits", "stands twice"):
        assert words in text


def test_what_the_page_says_about_links_is_true(admin):
    """Every example there does what the page says."""
    text = admin.get("/corrections").text
    left_out = {
        "/files/": "/files/plan.pdf", "/uploads/": "/uploads/plan.pdf", "/forum/": "/forum/news", "/user/ada": "/user/ada", "/checkout": "/checkout",
        "/invoice/": "/invoice/12", "next=other.example": "/?next=other.example", "a path with redirect in it": "/redirect/news",
        "after the ? that have more than 7 digits": "/?page=12345678", "numbers with a dot": "/?price=12.50",
        "only if it has 8 to 10 digits": "/article/12345678", "token=evil-dot-example": "/?token=evil-dot-example", "coupon=SAVE10": "/?coupon=SAVE10",
        "key=abc123": "/?key=abc123", "state=abc123": "/?state=abc123", "stands twice after the ?": "/?page=1&page=2",
        "an @ in front of the site": f"https://ada@{SITE}/", "an unusual port": f"https://{SITE}:8443/", "with and without www": f"https://www.{SITE}/"}
    reached = {"token=abc123": "/?token=abc123", "an email address": "/?email=ada@example.org", "a next page on the same site": "/?next=/account",
               "In the path and in utm_ values": "/article/12345678901?utm_id=12345678901"}
    for words, address in (*left_out.items(), *reached.items()):
        assert words in text and reviewed(address) == (words in reached), words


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
