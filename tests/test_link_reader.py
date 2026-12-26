"""
The link reader of the pages, run in a real browser and compared with the
backend.  The links are text only; nothing here opens or looks up any of them.
"""

import json
import re

import pytest

from backend.url_extractor import feature_extractor
from backend.utils.helpers import extract_hostname
from tests.conftest import PROJECT_ROOT

READ = "links => links.map(link => PhishLink.readLink(link))"


def backend_site(url):
    """Registered domain or IP address, as the backend finds it."""
    host = extract_hostname(url)
    if feature_extractor._is_ip_address(host):
        return host.strip("[]")
    _, domain, suffix = feature_extractor._split_host(host)
    return f"{domain}.{suffix}" if domain and suffix else host


# Link -> real site, written by hand, so that both sides cannot be wrong together
KNOWN = {
    # an @ in the address
    "https://bank.example@verify-account.example/login": "verify-account.example",
    "https://user:secret@login.evil.com/": "evil.com",
    "https://a@b@evil.com/": "evil.com",
    "https://google.com:80@evil.com/x": "evil.com",
    "https://news.example/@author": "news.example",
    "https://news.example?next=a@evil.com": "news.example",
    "https://news.example#a@evil.com": "news.example",
    "https://good.com%2F@evil.com/": "evil.com",
    # ports
    "https://shop.example.com:8443/pay": "example.com",
    "http://example.com:80/": "example.com",
    # IP addresses, in every spelling a browser accepts
    "http://203.0.113.7/login": "203.0.113.7",
    "http://203.0.113.7:8080/": "203.0.113.7",
    "http://3405803783/": "203.0.113.7",
    "http://0xCB007107/": "203.0.113.7",
    "http://0313.0.0161.7/": "203.0.113.7",
    "http://[2001:db8::7]/a": "2001:db8::7",
    "http://[2001:db8::7]:8080/a": "2001:db8::7",
    # www and other names in front
    "https://www.example.com/": "example.com",
    "https://www.bank.example.secure-check.example/": "secure-check.example",
    "https://com.evil.net/": "evil.net",
    # suffixes with two parts
    "https://www.gtbank.com.ng/": "gtbank.com.ng",
    "https://pay.shop.co.uk/x": "shop.co.uk",
    "https://evil.uk/co.uk": "evil.uk",
    # free hosting: the backend counts github.io itself as the site
    "https://someone.github.io/login": "github.io",
    "https://github.io/": "github.io",
    # backslashes
    "https://evil.com\\@google.com": "evil.com",
    "https:\\\\evil.com\\a": "evil.com",
    # international names
    "https://bücher.example/": "xn--bcher-kva.example",
    "https://www.xn--bcher-kva.example/": "xn--bcher-kva.example",
    "https://аpple.com/": "xn--pple-43d.com",
    "https://例え.jp/": "xn--r8jz45g.jp",
    # without a scheme, and in capitals
    "example.com/login": "example.com",
    "www.example.co.uk": "example.co.uk",
    "bank.example@evil.com": "evil.com",
    "EXAMPLE.COM/A": "example.com",
    "HTTPS://WWW.Example.Com/": "example.com",
    # small oddities
    "https:///evil.com/": "evil.com",
    "https://evil.com./": "evil.com",
    "  https://evil.com/  ": "evil.com",
}


@pytest.fixture
def reader(open_page):
    page = open_page("/")
    return lambda links: page.evaluate(READ, list(links))


def test_real_site_is_right_in_the_browser_and_the_backend(reader):
    shown = dict(zip(KNOWN, (link and link["site"] for link in reader(KNOWN))))
    assert shown == KNOWN
    assert {url: backend_site(url) for url in KNOWN} == KNOWN


@pytest.mark.parametrize("text", ["", "   ", "hello", "hello world", "https://", "http://localhost/",
                                  "javascript:alert(1)", "data:text/html,x", "https://exa mple.com/", "mailto:bob@mail.example",
                                  'https://news.example"', "https://evil..example/", "https://a{b}.example/"])
def test_text_that_is_not_a_link_is_refused(reader, text):
    assert reader([text]) == [None]


def suffix_samples():
    """One name below every rule of the list that the backend uses."""
    rules = feature_extractor._SUFFIXES.tlds
    assert len(rules) > 5000
    names = []
    for rule in rules:
        rule = rule.lstrip("!").replace("*", "wild")
        names += [f"shop.name.{rule}", f"name.{rule}", rule]
    return names


def test_both_suffix_lists_give_the_same_site(open_page):
    """Every rule of the Public Suffix List, not only the well-known ones."""
    names = suffix_samples()
    page = open_page("/")
    options = "{extractHostname: false, validateHostname: false, detectIp: false}"
    browser = page.evaluate(f"names => names.map(name => tldts.getDomain(name, {options}))", names)
    different = {}
    for name, found in zip(names, browser):
        _, domain, suffix = feature_extractor._split_host(name)
        expected = f"{domain}.{suffix}" if domain and suffix else None
        if found != expected:
            different[name] = (found, expected)
    assert not different, f"{len(different)} names differ: {dict(list(different.items())[:20])}"


def test_word_lists_match_the_backend():
    code = (PROJECT_ROOT / "frontend/static/js/link.js").read_text(encoding="utf-8")
    for name, expected in (("LINK_KEYWORDS", feature_extractor._SUSPICIOUS_KEYWORDS),
                           ("LINK_SHORTENERS", feature_extractor._URL_SHORTENERS),
                           ("LINK_FREE_HOSTS", feature_extractor._FREE_HOSTING_PLATFORMS)):
        body = re.search(rf"const {name} = \[(.*?)\];", code, re.S).group(1)
        assert set(re.findall(r"'([^']+)'", body)) == set(expected), name


def read_on_page(page, link):
    page.fill("#reader-input", link)
    page.click("text=Read this link")
    return page.inner_text("#reading-text")


def test_reader_explains_each_kind_of_link(open_page):
    page = open_page("/")
    for link, text in {
        "https://bank.example@verify-account.example/": "The name before the @ is bait. This link really goes to verify-account.example.",
        "https://google.com:80@evil.com/": "The name before the @ is bait. This link really goes to evil.com.",
        "https://bob.smith@evil.com/": "Browsers ignore everything before the @. This link really goes to evil.com.",
        "bob.smith@mail.example": "This looks like an email address at mail.example, not a link.",
        "https://bob@evil.com/": "Browsers ignore everything before the @. This link really goes to evil.com.",
        "https://bank.example.secure-check.example/": "The real site is secure-check.example. Whoever owns it can put any words they like in front.",
        "http://203.0.113.7/": "This link goes to a number, 203.0.113.7, instead of a named site. Ordinary websites rarely do that.",
        "https://bank.github.io/": "The real site is github.io, where anyone can put up a page. The words in front were picked by whoever made it.",
        "https://www.news.example/": "This link goes to news.example. Is that the site you expected?",
        "hello": "That doesn't look like a link. Paste the whole address, such as https://news.example.",
    }.items():
        assert read_on_page(page, link) == text


def test_only_whole_words_are_named(open_page):
    notes = open_page("/").evaluate("link => PhishLink.noticeInLink(link)", "https://www.burbank.example/accessories/login")
    assert notes == ["It uses the word login. Fake sign-in pages often do.", "HTTPS is on, but that doesn't make a site safe."]


def test_reader_makes_no_request_and_keeps_nothing(open_page):
    page = open_page("/")
    page.wait_for_load_state("networkidle")
    before = list(page.requested)
    for link in ("https://bank.example@evil.example/a?b=c", "http://203.0.113.7/x.png", "not a link"):
        read_on_page(page, link)
    for sample in page.locator("[data-link]").all():
        sample.click()
    page.keyboard.press("Tab")
    page.wait_for_timeout(300)
    assert page.requested == before
    assert page.url.endswith("/")
    assert page.evaluate("localStorage.length + sessionStorage.length") == 0
    assert page.locator("a[href*='evil'], a[href*='bank'], link[href*='evil'], [src*='evil']").count() == 0


HOSTILE = [
    "https://evil.example/<img src=x onerror=window.hacked=1>",
    "https://<script>window.hacked=1</script>@evil.example/",
    "https://\"><svg onload=window.hacked=1>@evil.example/",
    "https://evil.example/\u202egnp.exe",
    "https://good.example\u202e@evil.example/",
    "https://" + "a." * 300 + "example/",
    "https://" + "bank.example." * 40 + "@evil.example/" + "x" * 3000,
]


@pytest.mark.parametrize("link", HOSTILE)
def test_hostile_links_stay_text(open_page, link):
    page = open_page("/", width=320)
    read_on_page(page, link)
    area = page.locator("#reading")
    assert area.locator("*:not(p, span, strong)").count() == 0
    assert "\u202e" not in area.text_content()
    assert page.evaluate("window.hacked") is None
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def test_real_site_is_always_shown_in_full(reader):
    name = "a" * 63 + ".example"
    link, = reader(["https://" + "b" * 200 + "@" + "c." * 30 + name + "/" + "d" * 500])
    assert link["site"] == name
    assert max(len(link[part]) for part in ("bait", "sub", "path")) <= 45, json.dumps(link)
