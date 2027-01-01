"""
Link rules 1.1: text before an @ in the site part of a link.  Every link is invented, and
nothing here opens or looks up any of them.
"""

import json
import random
import time

import pytest

from backend.api.schemas import ScanRequest
from backend.link_rules import before_at
from backend.link_rules.approval import preview_rules
from backend.link_rules.rules import BEFORE_AT_SCORE, NAME_BEFORE_AT_SCORE, judge, read_facts
from backend.message_checks.links import read_message
from backend.message_checks.run import check_contents
from backend.url_extractor.link_notes import BACKSLASH_AT, CODED_AT, NAME_BEFORE_AT, REFUSED_AT, link_note
from backend.url_extractor.url_risk import RiskCutoffs
from backend.utils.helpers import extract_hostname
from tests.conftest import FakeClassifier, FakeUrlModel, attach_models

ZERO_WIDTH, WIDE_AT, SMALL_AT, WIDE_DOT = "\u200b", "\uff20", "\ufe6b", "\u3002"

# Link -> (form, where programs go that read the @, what a browser opens)
NAMES = {
    "paypal.com@example.net/login": ("plain", "example.net", "example.net"),
    "bit.ly@evil.example/a": ("plain", "evil.example", "evil.example"),
    "https://www.my-bank.co.uk@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://203.0.113.9@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://[2001:db8::7]@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypal@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypal-login@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://mypaypalinfo@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://applesupport@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://pay-pal@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypa1@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypal.com-secure@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypal.com.secure.login@evil.example/": ("plain", "evil.example", "evil.example"),
    # a password part
    "https://user:paypal.com@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://user:paypal@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypal.com:443@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://login.microsoftonline.com:x@evil.example:8443/": ("plain", "evil.example", "evil.example"),
    # several @
    "https://john@gmail.com@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypal.com@a@evil.example/": ("plain", "evil.example", "evil.example"),
    # codes, foreign letters and invisible characters in the text
    "https://paypal%2Ecom@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://%70%61%79%70%61%6c@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypal.com%2Flogin@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://\u0440\u0430\u0443\u0440\u0430l@evil.example/": ("plain", "evil.example", "evil.example"),
    f"https://pay{ZERO_WIDTH}pal@evil.example/": ("plain", "evil.example", "evil.example"),
    f"https://mybank{WIDE_DOT}com@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://\uff50\uff41\uff59\uff50\uff41\uff4c@evil.example/": ("plain", "evil.example", "evil.example"),
    # The app could not read these two at all
    "https://paypal.com\uff0flogin@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://paypal.com\uff1a443@evil.example/": ("plain", "evil.example", "evil.example"),
    f"{ZERO_WIDTH}https://paypal.com@evil.example/": ("plain", "evil.example", "evil.example"),
    "https\uff1a//paypal.com@evil.example/": ("plain", "evil.example", "evil.example"),
    # names that the rule for site names leaves out or reads more strictly
    "https://disney@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://linkedln@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://wells%20fargo@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://p.a.y.p.a.l@evil.example/": ("plain", "evil.example", "evil.example"),
    # a disguised @
    "https://paypal.com:443%40example.net/login": ("coded", "example.net", None),
    "https://paypal:login%40example.net:8443/": ("coded", "example.net", None),
    "https://paypal:login%40example.net/": ("coded", "example.net", None),
    "https://bob@paypal.com:x%40example.net/": ("coded", "example.net", None),
    "https://paypal.com%40example.net/login": ("coded", "example.net", None),
    "https://paypal.com%2540example.net/login": ("coded", "example.net", None),
    "https://paypal.com%25252540example.net/login": ("coded", "example.net", None),
    f"https://paypal.com{WIDE_AT}example.net/login": ("coded", "example.net", None),
    f"https://paypal.com{SMALL_AT}example.net/login": ("coded", "example.net", None),
    "https://paypal.com%EF%BC%A0example.net/login": ("coded", "example.net", None),
    "https://paypal.com%40203.0.113.7:8080/login": ("coded", "203.0.113.7", None),
    "https://paypal.com%40evil.example%2Flogin": ("coded", "evil.example", None),
    "https%3A%2F%2Fpaypal.com%40evil.example%2Flogin": ("coded", "evil.example", None),
    "paypal.com%40example.net": ("coded", "example.net", None),
    # a backslash
    "https://paypal.com\\@example.net/login": ("backslash", "example.net", "paypal.com"),
    "paypal.com\\@example.net": ("backslash", "example.net", "paypal.com"),
    "https:\\\\paypal.com\\@example.net\\login": ("backslash", "example.net", "paypal.com"),
    "https://paypal.com\\login@example.net/": ("backslash", "example.net", "paypal.com"),
    "https://paypal.com\\%40example.net/": ("backslash", "example.net", "paypal.com"),
    "https://a@paypal.com\\@example.net/": ("backslash", "example.net", "paypal.com"),
    # ... with characters behind it that the app cannot read in a site part
    f"https://paypal.com\\{WIDE_AT}evil.example/x": ("backslash", "evil.example", "paypal.com"),
    f"paypal.com\\{WIDE_AT}evil.example": ("backslash", "evil.example", "paypal.com"),
    f"https://paypal.com\\{SMALL_AT}evil.example": ("backslash", "evil.example", "paypal.com"),
    f"https://paypal.com\\login{WIDE_AT}evil.example/x": ("backslash", "evil.example", "paypal.com"),
    f"https://a@paypal.com\\{WIDE_AT}evil.example/": ("backslash", "evil.example", "paypal.com"),
    "https://paypal.com\\\uff0f@evil.example/": ("backslash", "evil.example", "paypal.com"),
    "https://paypal.com\\\uff1ax@evil.example/": ("backslash", "evil.example", "paypal.com"),
    "https://paypal.com\\@evil.example\uff1a443/": ("backslash", "evil.example", "paypal.com"),
    "https://paypal.com\\[x]@evil.example/": ("backslash", "evil.example", "paypal.com"),
    # names that only names_before_at.json has
    "https://twitch@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://lloyds-login@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://tw1tch@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://\u5fae\u8f6f@evil.example/": ("plain", "evil.example", "evil.example"),
}
OTHER_TEXT = {
    "https://user:pw@example.net/": ("plain", "example.net", "example.net"),
    "https://bob.smith@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://a@b@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://:@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://:pw@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://sunflower@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://customer-service@evil.example/": ("plain", "evil.example", "evil.example"),
    "bob@mail.example": ("plain", "mail.example", "mail.example"),
    "https://bob@www.paypal.com/": ("plain", "www.paypal.com", "www.paypal.com"),
    "https://bob%40evil.example/": ("coded", "evil.example", None),
    "https://bob@evil.example\\login": ("plain", "evil.example", "evil.example"),
    # nobody can see the text
    f"https://{ZERO_WIDTH}@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://\u3164@evil.example/": ("plain", "evil.example", "evil.example"),
    "https://%E2%80%8B@evil.example/": ("plain", "evil.example", "evil.example"),
    f"https://{ZERO_WIDTH}%40evil.example/": ("coded", "evil.example", None),
    "https://%E2%80%8B%40evil.example/": ("coded", "evil.example", None),
}
TRICKS = {**NAMES, **OTHER_TEXT}

NO_TRICK = [
    "https://www.tiktok.com/@name", "https://medium.com/@name/a-story-1a2b", "https://www.youtube.com/@name?si=1", "tiktok.com/@name",
    "https://tiktok.com/%40name", "https://news.example/users/bob@mail.example/edit", "https://news.example/?mail=bob@mail.example",
    "https://news.example/?mail=bob%40mail.example", "https://example.com?x=a@b.com", "https://example.com#a@b.com",
    "https://example.com?@evil.example", "https://example.com#@evil.example", "https://paypal.com/\\@evil.example",
    "https://@example.net/", f"{ZERO_WIDTH}https://@example.net/", "mailto:bob@mail.example", "https://example.com/", "example.com", "https://203.0.113.7/@a",
    "https://tiktok.com\\@name",        # what follows is no site name
    "https://cdn.example/npm/lodash@4.17.21/lodash.js", "https://maps.example/@51.5,-0.1,12z",
]


@pytest.mark.parametrize("link", TRICKS)
def test_form_and_site_of_every_trick(link):
    found = before_at.find(link)
    assert (found.form, found.site, found.opens) == TRICKS[link]
    assert found.is_name is (link in NAMES)
    # The rest of the app reads the same site
    assert extract_hostname(before_at.readable(link)) == (found.opens or found.site)
    assert before_at.find(before_at.readable(link)).is_name is found.is_name


def test_the_app_accepts_every_trick():
    """If a trick is found in a link that is fine otherwise, no part of the app refuses it."""
    draw = random.Random(11)
    pieces = ["paypal.com", "bob", "a", ":", ":443", "@", "%40", "%2540", WIDE_AT, SMALL_AT, "\\", "\uff0f", "\uff1a", "\uff1f", "[", "]",
              "[x]", ZERO_WIDTH, "\u3164", "\u0440", "%5C", "%", " ", ".", "\u2100", "evil.example", "example.net", "203.0.113.7", "[2001:db8::7]", "x"]
    found = 0
    for _ in range(20_000):
        link = draw.choice(["https://", "", "http:/"]) + "".join(draw.choices(pieces, k=draw.randint(1, 6))) + draw.choice(
            ["evil.example/x", "evil.example", "example.net:8443/?a=b"])
        trick = before_at.find(link)
        if trick:
            found += 1
            ScanRequest(url=link)
            assert extract_hostname(before_at.readable(link)) == (trick.opens or trick.site), ascii(link)
    assert found > 3_000


def test_odd_characters_never_raise():
    for link in ("https://a\ud800@evil.example/", "https://paypal.com%40evil.example/\ud800", "\udfff@\ud800", "\ud800%40evil.example"):
        before_at.find(link)
        judge([link], [0.1])


@pytest.mark.parametrize("link", ["https://bob@evil.example:99999/", "https://paypal.com@evil.example:99999/",
                                  "https://git@github.com:name/project", "https://paypal.com:99999\\@evil.example/"])
def test_an_address_that_browsers_refuse_leads_nowhere_in_them(link):
    found = before_at.find(link)
    assert found.opens is None and found.reason == (
        "Everything before the @ is ignored. It is not the site: browsers refuse this address, but other programs may go "
        f"to {found.site}.")
    assert link_note(link, "HIGH_RISK", True) == REFUSED_AT.format(site=found.site)
    assert judge([link], [0.1])[0].verdict == ("HIGH_RISK" if found.is_name else "MEDIUM_RISK")


def test_the_longer_list_of_names_counts_before_an_at_only():
    from backend.link_rules.names import NAMES

    names = json.loads(before_at.MORE_NAMES_PATH.read_text(encoding="utf-8"))["names"]
    for name in (name for group in names.values() for name in group):
        assert before_at.is_name(name) and name == name.lower() and not set(" -.") & set(name), name
    assert not {"twitch", "lloyds"} & NAMES.strong.keys()
    assert judge(["https://lloyds-login.example/"], [0.1])[0].score == 0.1


def test_another_program_opens_what_a_browser_refuses():
    """The part behind the colon is no port, but git and others read the site in front of it."""
    found = before_at.find("https://git@github.com:name/project")
    assert (found.form, found.site, found.is_name) == ("plain", "github.com", False)


@pytest.mark.parametrize("link", TRICKS)
@pytest.mark.parametrize("score", [0.0, 0.3, 0.5, 0.69, 0.8, 0.99])
def test_a_trick_has_its_level_whatever_the_model_says(link, score):
    [judged] = judge([link], [score])
    floor = NAME_BEFORE_AT_SCORE if link in NAMES else BEFORE_AT_SCORE
    assert judged.score == max(score, floor)
    assert judged.verdict == "HIGH_RISK" if link in NAMES else judged.verdict != "LOW_RISK"
    assert ("words_before_at" in judged.rules) is (score < floor)
    assert before_at.find(link).reason in judged.why and before_at.find(link).reason in judged.facts.signs


@pytest.mark.parametrize("link", NO_TRICK)
def test_an_at_sign_anywhere_else_is_no_trick(link):
    assert before_at.find(link) is None and before_at.readable(link) is link
    [judged] = judge([link], [0.2])
    assert (judged.score, judged.rules, judged.facts.before_at) == (0.2, (), None)


@pytest.mark.parametrize("link", ["https://paypal.com@a..com/", "https://", "http://user@/", "https://paypal.com%40/",
                                  "https://paypal.com%40localhost/", "https://medium.com%2F%40name",
                                  "https%3A%2F%2Fexample.com%2F%40first.last", "https://exa mple.com/"])
def test_what_is_invalid_for_another_reason_is_still_refused(link):
    assert before_at.find(link) is None
    with pytest.raises(ValueError):
        extract_hostname(before_at.readable(link))


@pytest.mark.parametrize("link, before", [
    ("https://paypal.com@bit.ly/x", "short_link"),                     # a short link behind the @
    ("https://paypal.com@micros0ft.com/", "lookalike"),
    ("https://paypal.com@example.github.io/", "shared_place"),
])
def test_no_other_rule_takes_the_level_away(link, before):
    limits = RiskCutoffs(0.2, 0.5)
    for score in (0.05, 0.3, 0.6, 0.95):
        [judged] = judge([link], [score], limits=limits)
        assert judged.score >= NAME_BEFORE_AT_SCORE
        if score < 0.5:
            assert judged.rules[-1] == "words_before_at"
    rules = {rule for score in (0.05, 0.3, 0.6) for rule in judge([link], [score], limits=limits)[0].rules}
    assert before in rules


def test_a_companys_own_site_behind_the_at_is_not_vouched_for():
    [judged] = judge(["https://paypal.com@www.paypal.com/signin"], [0.95])
    assert judged.score == 0.95 and judged.facts.company is None


def test_without_the_rules_only_the_facts_are_new():
    for link in TRICKS:
        [judged] = judge([link], [0.1], apply=False)
        assert (judged.score, judged.rules) == (0.1, ()) and before_at.find(link).reason in judged.facts.signs


def test_an_odd_link_keeps_the_level_of_the_trick(monkeypatch):
    def broken(url):
        raise RuntimeError("odd")

    monkeypatch.setattr("backend.link_rules.rules.read_facts", broken)
    trick, other = judge(["https://paypal.com@evil.example/", "https://news.example/"], [0.1, 0.1])
    assert trick.score == NAME_BEFORE_AT_SCORE and other.score == 0.1 and other.facts is None


@pytest.mark.parametrize("text", [
    "a-" * 1000, "paypa-" * 330, "a." * 1000, "%40" * 600, "secure" * 330, "@" * 2000, "a@b." * 500, "%25" * 600 + "40",
    "x1y2" * 500, "paymentsaccounts" * 120, "login-" * 330 + "x", "\\@" * 900, "\u0440" * 900, "{%d}" * 500, "1:" * 900, "https:\uff0c@" * 280, "https://a\uff0c@b.c/" * 120, f"{ZERO_WIDTH}@" * 1000])
def test_a_hostile_text_is_read_quickly(text):
    before_at.find.cache_clear()
    start = time.perf_counter()
    for link in (f"https://{text}@evil.example/", f"https://a\\{text}", f"https://{text}%40evil.example/"):
        judge([link], [0.1])
    read_message(text * 4)
    assert time.perf_counter() - start < 1.5


@pytest.mark.parametrize("unit", [
    f"({ZERO_WIDTH}%40a.", f"{ZERO_WIDTH}@a.", "https:\uff0c@", "https:\u56fd 443\uff20", "\u56fdxmpp:/;\uff20ftp:", "https://\u3002%2540",
    "@\u3164\u56fd\uff0c\uff20", "https://a.com\u3002b@", "firm.com[",
    # another address each time
    "firm.com{n}@a.b/.com ", "https:\uff0cx@{n}@a.b/", "https:\uff0cx@{n}\uff20@", "\u3002{n}@a.b/@"])
def test_the_longest_message_of_such_signs_is_read_quickly(unit):
    text = "".join(unit.replace("{n}", f"q{n:x}") for n in range(10_000))[:10_000]
    before_at.find.cache_clear()
    before_at.is_name.cache_clear()
    start = time.perf_counter()
    read_message(text)
    assert time.perf_counter() - start < 0.8


def test_ordinary_user_names_are_no_company():
    for text in ("user", "admin", "bob", "john.smith", "maria", "info", "support", "sales", "guest", "root", "anonymous", "ftp",
                 "12345", "jane-doe", "newsletter", "student", "login", "account", "x7Kq9", "webmaster", "guest:guest", "a:b", "claude.martin", "jean-claude", "zara.smith"):
        assert not before_at.is_name(text), text


def test_the_name_is_found_anywhere_in_a_long_text():
    for place in (0, 1000, 1990):
        text = ("x-" * 1000)[:place] + "-paypal.com-" + ("y-" * 1000)[place:]
        assert before_at.is_name(text), place


# --- What people are told ----------------------------------------------------------

def test_each_form_has_a_sentence_that_is_true_for_it():
    said = {form: before_at.find(link).reason for form, link in {
        "plain": "https://bob@evil.example/", "name": "https://paypal.com@evil.example/",
        "coded": "https://paypal.com%40evil.example/", "backslash": "https://paypal.com\\@evil.example/"}.items()}
    assert said == {
        "plain": "Everything before the @ is ignored. It is not the site: this link really goes to evil.example.",
        "name": "Everything before the @ is ignored. It is not the site: this link really goes to evil.example.",
        "coded": "The @ in the site address is disguised as a code or a similar character. Programs that read it as an @ "
                 "ignore everything before it and go to evil.example.",
        "backslash": "There is a backslash and an @ in the site address. Browsers open paypal.com, but other programs may "
                     "ignore everything before the @ and open evil.example."}


def test_the_older_sentence_is_not_said_as_well():
    for link in TRICKS:
        assert " ".join(read_facts(link).signs).count("before the @") + " ".join(read_facts(link).signs).count("before it") <= 1, link


def test_the_note_fits_the_form():
    for link, note in {
        "https://paypal.com@evil.example/": NAME_BEFORE_AT.format(site="evil.example"),
        "https://paypal.com%40evil.example/": CODED_AT.format(site="evil.example"),
        "https://paypal.com\\@evil.example/": BACKSLASH_AT.format(opens="paypal.com", site="evil.example"),
    }.items():
        assert link_note(link, "HIGH_RISK", True) == note


# --- In a message ------------------------------------------------------------------

LINK_IN_MESSAGE = {
    "Go to paypal.com@example.net/login now": ("paypal.com@example.net/login", "HIGH_RISK"),
    "Go to (paypal.com@evil.example/login).": ("paypal.com@evil.example/login", "HIGH_RISK"),
    "Go to user@example.net/login now": ("user@example.net/login", "MEDIUM_RISK"),
    "paypal.com:443@example.net": ("paypal.com:443@example.net", "HIGH_RISK"),
    "paypal.com:secret@example.net/x": ("paypal.com:secret@example.net/x", "HIGH_RISK"),
    "paypal.com\\@example.net": ("paypal.com\\@example.net", "HIGH_RISK"),
    "paypal.com%40example.net": ("paypal.com%40example.net", "HIGH_RISK"),
    f"paypal.com{WIDE_AT}example.net/login": (f"paypal.com{WIDE_AT}example.net/login", "HIGH_RISK"),
    "john@gmail.com@example.net": ("john@gmail.com@example.net", "HIGH_RISK"),
    f"See https://paypal.com{WIDE_AT}example.net/a.": (f"https://paypal.com{WIDE_AT}example.net/a", "HIGH_RISK"),
    f"\u8bf7\u8bbf\u95eehttps://paypal.com{WIDE_AT}example.net\u8bf7\u70b9\u51fb": (f"https://paypal.com{WIDE_AT}example.net", "HIGH_RISK"),
    "See https://paypal.com%40evil.example/a.": ("https://paypal.com%40evil.example/a", "HIGH_RISK"),
    "See https://\u0440\u0430\u0443\u0440\u0430l.com@example.net/a": ("https://\u0440\u0430\u0443\u0440\u0430l.com@example.net/a", "HIGH_RISK"),
    "hxxps://paypal[.]com@evil[.]com/a": ("https://paypal.com@evil.com/a", "HIGH_RISK"),
    '<a href="https://paypal.com%40evil.example/a">Open</a>': ("https://paypal.com%40evil.example/a", "HIGH_RISK"),
    '<a href="https://paypal.com&#64;evil.example/a">Open</a>': ("https://paypal.com@evil.example/a", "HIGH_RISK"),
    '<a href="https://paypal.com\\@evil.example/a">Open</a>': ("https://paypal.com\\@evil.example/a", "HIGH_RISK"),
    '<a href="paypal.com@evil.example/a">Open</a>': ("paypal.com@evil.example/a", "HIGH_RISK"),
    "[Open](https://paypal.com%40evil.example/a)": ("https://paypal.com%40evil.example/a", "HIGH_RISK"),
    "[Open](paypal.com@example.net/a)": ("paypal.com@example.net/a", "HIGH_RISK"),
    "https://l.facebook.com/l.php?u=https%3A%2F%2Fpaypal.com%2540evil.example%2Fx": ("https://paypal.com%40evil.example/x", "HIGH_RISK"),
    # too few slashes: browsers open that too
    "Please open https:/paypal.com@evil.com/x now": ("https:/paypal.com@evil.com/x", "HIGH_RISK"),
    "http:/bit.ly@evil.com": ("http:/bit.ly@evil.com", "HIGH_RISK"),
    "Link:https:paypal.com@evil.example/x": ("https:paypal.com@evil.example/x", "HIGH_RISK"),
    "https:/bob@firm.com": ("https:/bob@firm.com", "MEDIUM_RISK"),
    # an @ in the path does not turn it into email addresses
    "paypal.com@evil.com/@x": ("paypal.com@evil.com/@x", "HIGH_RISK"),
    "www.paypal.com:443@evil.com/@login": ("www.paypal.com:443@evil.com/@login", "HIGH_RISK"),
    "paypal.com:80@evil.com/@x": ("paypal.com:80@evil.com/@x", "HIGH_RISK"),
    "paypal.com@evil.com/login@home": ("paypal.com@evil.com/login@home", "HIGH_RISK"),
    "paypal.com@evil.com/bob@mail.com": ("paypal.com@evil.com/bob@mail.com", "HIGH_RISK"),
    "paypal.com%40evil.com/@x": ("paypal.com%40evil.com/@x", "HIGH_RISK"),
    # what else an @ is used for is no way out for a website before it, or for https://
    "paypal.com@evil.com:x/y": ("paypal.com@evil.com:x/y", "HIGH_RISK"),
    "xmpp:paypal.com@evil.com/home": ("xmpp:paypal.com@evil.com/home", "HIGH_RISK"),
    "paypal.com@evil.com?subject=x": ("paypal.com@evil.com?subject=x", "HIGH_RISK"),
    "\\\\paypal.com\\login@evil.com": ("\\\\paypal.com\\login@evil.com", "HIGH_RISK"),
    "https://bob@firm.com?subject=hello": ("https://bob@firm.com?subject=hello", "MEDIUM_RISK"),
    "user:pw@site.com/x": ("user:pw@site.com/x", "MEDIUM_RISK"),
    "bob@site.com:8080/x": ("bob@site.com:8080/x", "MEDIUM_RISK"),
    f"https://paypal.com\\{WIDE_AT}evil.example/x": (f"https://paypal.com\\{WIDE_AT}evil.example/x", "HIGH_RISK"),
    f"https://{ZERO_WIDTH}@evil.example/": ("https://%E2%80%8B@evil.example/", "MEDIUM_RISK"),
    # wide punctuation before the @: the site part goes on
    **{f"https://paypal.com{sign}@evil.example/x": (f"https://paypal.com{sign}@evil.example/x", "HIGH_RISK")
       for sign in ("\uff1a443", "\uff0cx", "\u3002", "\uff1fx", "\uff01", "\uff09", "\u201d")},
    "https://paypal.com\u3002x@evil.example/x": ("https://paypal.com.x@evil.example/x", "HIGH_RISK"),
    "https://paypal.com\uff1a443@evil.com": ("https://paypal.com\uff1a443@evil.com", "HIGH_RISK"),
    "https://paypal.com\uff1a443%40evil.example/x": ("https://paypal.com\uff1a443%40evil.example/x", "HIGH_RISK"),
    "https://paypal.com\uff0cx@evil.example:8443": ("https://paypal.com\uff0cx@evil.example:8443", "HIGH_RISK"),
    "https://paypal.com\uff0cx@evil.example/x\u3002\u8c22\u8c22": ("https://paypal.com\uff0cx@evil.example/x", "HIGH_RISK"),
    "https://bob\uff0cx@evil.example/x": ("https://bob\uff0cx@evil.example/x", "MEDIUM_RISK"),
    "https://paypal\u3002com@evil.com": ("https://paypal.com@evil.com", "HIGH_RISK"),
    "https://paypal.com\u3002cn@evil.com": ("https://paypal.com.cn@evil.com", "HIGH_RISK"),
    "https://paypal.com\uff0cx\\@evil.com/x": ("https://paypal.com\uff0cx\\@evil.com/x", "HIGH_RISK"),
    f"https://paypal.com\uff0c{'x' * 4000}@evil.com/x": (f"https://paypal.com\uff0c{'x' * 4000}@evil.com/x", "HIGH_RISK"),
    # an address that is marked off is no sentence
    "[a](https://paypal.com\u3002login@evil.com)": ("https://paypal.com.login@evil.com", "HIGH_RISK"),
    "[a]( https://paypal.com\u3002login@evil.com )": ("https://paypal.com.login@evil.com", "HIGH_RISK"),
    "<https://paypal.com\u3002login@evil.com>": ("https://paypal.com.login@evil.com", "HIGH_RISK"),
    "&lt;https://paypal.com\u3002login@evil.com&gt;": ("https://paypal.com.login@evil.com", "HIGH_RISK"),
    '<a href="https://paypal.com\u3002login@evil.com">Open</a>': ("https://paypal.com\u3002login@evil.com", "HIGH_RISK"),
    # only invisible text before the @
    f"https://{ZERO_WIDTH}%40evil.example/x": ("https://%E2%80%8B%40evil.example/x", "MEDIUM_RISK"),
    f"{ZERO_WIDTH}@evil.example/x": ("%E2%80%8B@evil.example/x", "MEDIUM_RISK"),
    f"https{ZERO_WIDTH}://{ZERO_WIDTH}@evil.example/x": ("https://%E2%80%8B@evil.example/x", "MEDIUM_RISK"),
    f"hxxps://{ZERO_WIDTH}@evil[.]com/x": ("https://%E2%80%8B@evil.com/x", "MEDIUM_RISK"),
    "\u3164@evil.example/x": ("\u3164@evil.example/x", "MEDIUM_RISK"),
    # A wrapper does not hide the trick in its own address
    "https://paypal.com@l.facebook.com/l.php?u=https://news.example": (
        "https://paypal.com@l.facebook.com/l.php?u=https://news.example", "HIGH_RISK"),
}


def readable_only(links):
    """A link model that refuses what the real one refuses."""
    return [0.1 if extract_hostname(link) else None for link in links]


@pytest.mark.parametrize("text", LINK_IN_MESSAGE)
def test_a_trick_in_a_message_is_found_whole(text):
    findings = check_contents(text, readable_only, True)
    [link] = findings.links["links"]
    assert (link["url"], link["verdict"]) == LINK_IN_MESSAGE[text]
    reason = before_at.find(link["url"]).reason
    assert link["reasons"].count(reason) == 1 and reason in findings.checks["message_links"]["reasons"][0]
    assert findings.links["not_checked"] == 0


@pytest.mark.parametrize("text, links", [
    ("Write to bob@mail.com or E-Mail:info@firma.de", []),
    ("Write to amazon.de@seller.com please", []),
    (f"info{WIDE_AT}firma.de", ["firma.de"]),                             # as before
    ("@name@mastodon.social", []),
    ("bob%40example.com", []),
    ("bob@a.com,ann@b.com;x@c.com", []),
    ('<a href="mailto:paypal.com@evil.example">Write</a>', []),
    ("info@firm.com/sales@firm.com", ["firm.com/sales@firm.com"]),       # two addresses, read as before
    ("tiktok.com/@name", ["tiktok.com/@name"]),
    # sentences without a space
    ("https://firm.com\uff0c\u90ae\u7bb1bob@firm.com", ["https://firm.com"]),
    ("https://firm.com\u3002bob@firm.com", ["https://firm.com"]),
    ("https://firm.com\u3002info@firm.com", ["https://firm.com"]),
    ("https://firm.com\uff1abob@firm.com", ["https://firm.com"]),
    ("https://firm.com\uff0c@anna.me", ["https://firm.com"]),
    ("https://firm.com\uff0cbob@firm.com?subject=a", ["https://firm.com", "firm.com?subject=a"]),
    ("https://firm.com\uff0cbob@firm.com/ann@firm.com", ["https://firm.com", "firm.com/ann@firm.com"]),
    ("https://firm.com/a\uff0cx@evil.example/x", ["https://firm.com/a"]),
    # a mention between the invisible marks that chat programs write
    ("\u2068@anna.me\u2069 is here", []),
    # git and scp, a shared folder, a chat address, an email with a subject: as before
    ("git clone git@github.com:name/repo.git", []),
    ("scp x root@203.0.113.7:/tmp", []),
    ("\\\\server.firm.com\\share@x.com", []),
    ("bob@firm.com\\ann@firm.com", []),
    ("xmpp:bob@firm.com/home", ["firm.com/home"]),
    ("bob@firm.com?subject=hello", ["firm.com?subject=hello"]),
    ("www.example.com?mail=bob%40gmail.com", ["www.example.com?mail=bob%40gmail.com"]),
])
def test_email_addresses_and_other_at_signs_in_a_message(text, links):
    message = read_message(text)
    assert [link.url for link in message.links] == links
    assert all(judge([link], [0.1])[0].score == 0.1 for link in links)


def test_the_same_site_with_and_without_the_trick_are_two_links():
    links = read_message("https://example.net/login and https://paypal.com@example.net/login").links
    assert [link.url for link in links] == ["https://example.net/login", "https://paypal.com@example.net/login"]


# --- API and pages -----------------------------------------------------------------

FORMS = {"plain": "https://bob@evil.example/login", "name": "https://paypal.com@evil.example/login",
         "coded": "https://paypal.com%40evil.example/login", "backslash": "https://paypal.com\\@evil.example/login"}


@pytest.mark.parametrize("form", FORMS)
def test_scan_and_history_say_the_same(app, user, form):
    attach_models(app, FakeUrlModel(0.1))
    app.config["LINK_RULES_IN_USE"] = preview_rules()
    response = user.scan(url=FORMS[form], include_features=True)
    body, [saved] = response.get_json(), user.history().get_json()["scans"]
    reason = before_at.find(FORMS[form]).reason
    assert response.status_code == 200 and body["verdict"] == ("MEDIUM_RISK" if form == "plain" else "HIGH_RISK")
    assert body["link_rules"] == ["words_before_at"] and body["checks"]["url"]["reasons"] == [reason]
    assert body["reasons"][0] == saved["reasons"][0] == reason
    assert body["reasons"].count(reason) == 1 and body["link_note"] == saved["link_note"] is not None
    assert saved["url_scanned"] == FORMS[form] and saved["url_score"] == body["combined_score"]


def test_a_disguised_at_gets_an_answer_without_the_rules_too(app, user):
    attach_models(app, FakeUrlModel(0.1))
    app.config["LINK_RULES_IN_USE"] = None
    body = user.scan(url=FORMS["coded"]).get_json()
    assert body["verdict"] == "LOW_RISK" and body["link_rules"] == []
    assert before_at.find(FORMS["coded"]).reason in body["reasons"]


def test_a_message_with_a_disguised_at_is_checked(app, user):
    attach_models(app, FakeUrlModel(0.1), FakeClassifier(0.1))
    app.config["LINK_RULES_IN_USE"] = preview_rules()
    body = user.scan(message=f"See {FORMS['coded']} today").get_json()
    assert body["verdict"] == "HIGH_RISK" and body["message_links"]["not_checked"] == 0
    assert before_at.find(FORMS["coded"]).reason in " ".join(body["reasons"])


def test_the_link_reader_finds_what_the_backend_finds(open_page):
    page = open_page("/")
    links = [*TRICKS, *NO_TRICK]
    read = page.evaluate("links => links.map(link => PhishLink.readLink(link))", links)
    different = {}
    for link, seen in zip(links, read):
        if link.startswith("mailto:"):
            assert seen is None
            continue
        found = before_at.find(link)
        form = seen and ("backslash" if seen["otherSite"] else "coded" if seen["isCoded"] else "plain" if seen["bait"] else None)
        expected = found and (found.form, found.opens or found.site)
        if (form and (form, seen["host"])) != expected:
            different[link] = (seen, expected)
        elif form == "backslash":
            assert seen["otherSite"] == found.site
    assert not different, json.dumps(different, default=str, indent=1)


def test_the_link_reader_uses_the_same_sentences(open_page):
    page = open_page("/")
    for form in FORMS:
        said = page.evaluate("link => PhishLink.explainLink(PhishLink.readLink(link))", FORMS[form])
        assert said == before_at.find(FORMS[form]).reason


@pytest.mark.parametrize("width", [375, 1280])
@pytest.mark.parametrize("form, title, text", [
    ("plain", "Be careful with this link", "The highlighted part is the real site. Make sure it is the one you expected."),
    ("name", "This link doesn't go where it says it does", "The name before the @ is bait. The highlighted part is the real site."),
    ("coded", "This link hides where it goes",
     "The @ in it is disguised. Programs that read it as an @ go to the highlighted part."),
    ("backslash", "This link hides where it goes",
     "Browsers open the highlighted part. Other programs may open evil.example."),
])
def test_the_page_shows_a_result_for_every_form(app, account, open_page, width, form, title, text):
    attach_models(app, FakeUrlModel(0.1))
    app.config["LINK_RULES_IN_USE"] = preview_rules()
    page = open_page("/check", account=account, width=width)
    page.fill("#url-input", FORMS[form])
    page.click("#scan-submit")
    page.wait_for_selector("#noticed:not([hidden])")
    assert (page.inner_text("#verdict-title"), page.inner_text("#verdict-text")) == (title, text)
    assert page.inner_text("#verdict-link strong") == ("paypal.com" if form == "backslash" else "evil.example")
    assert page.inner_text("#verdict .badge") == ("Medium risk" if form == "plain" else "High risk")
    assert before_at.find(FORMS[form]).reason in page.inner_text("#noticed")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
