"""
The rules for everyday links: short links, lookalike names, company sites and shared
places, and the approval without which they change no score.  Every address is invented
or is the start page of a well-known site.  Nothing is opened or looked up.
"""

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

import pytest

from backend.link_rules import approval, names, places
from backend.link_rules.rules import CANNOT_TELL, SHORT_LINK_SCORE, judge, read_facts
from backend.url_extractor.link_signals import read_link
from backend.url_extractor.link_notes import SITE_OF, link_note
from backend.url_extractor.url_risk import RiskCutoffs
from tests.conftest import PROJECT_ROOT, FakeClassifier, FakeUrlModel, attach_models

SCORES = (0.0, 0.05, 0.39999, 0.4, 0.55, 0.7, 0.70001, 0.95, 1.0)


def one(link, score=0.1, **options):
    return judge([link], [score], **options)[0]


# --- Short links ---------------------------------------------------------------------

@pytest.mark.parametrize("link", [
    "https://bit.ly/3example", "http://bit.ly/3example?x=1", "bit.ly/3example", "https://www.tinyurl.com/example",
    "https://t.co/example", "https://BIT.LY/3example",
    "https://example.page.link/abc", "https://amzn.to/3example", "https://aka.ms/example",
    "https://a.co/d/3xAmPle", "https://a.co/3xAmPle", "https://bitly.com/3xAmPle", "https://bitly.com/abcdefg", "https://bitly.com/3xAmPle+", "https://www.bitly.com/my-brand_1"])
def test_a_short_link_is_always_medium(link):
    for score in SCORES:
        judged = one(link, score)
        assert (judged.score, judged.verdict, judged.rules) == (SHORT_LINK_SCORE, "MEDIUM_RISK", ("short_link",))
        assert judged.model_score == score and judged.facts.destination_hidden
        assert CANNOT_TELL in judged.facts.signs


@pytest.mark.parametrize("link", [
    "https://bitly.com/pricing", "https://bitly.com/case-studies", "https://bitly.com/pages/Example1", "https://bit.ly/", "https://bit.ly", "https://www.example.com/bit.ly/x", "https://bit.ly.example.com/x",
    "https://notbit.ly/x", "https://bit.ly@www.example.com/x"])
def test_not_a_short_link(link):
    judged = one(link, 0.95)
    assert not judged.facts.destination_hidden and "short_link" not in judged.rules


@pytest.mark.parametrize("link, is_imitation", [
    ("https://paypal.com@bit.ly/3example", False), ("https://paypal-login.page.link/x", True)])
def test_another_reason_than_being_short_keeps_a_high_score(link, is_imitation):
    high, low = one(link, 0.95), one(link, 0.1)
    assert (high.score, high.rules) == (0.95, ()) and (low.score, low.rules) == (
        (SHORT_LINK_SCORE, ("short_link",)) if is_imitation else (0.85, ("short_link", "words_before_at")))
    assert high.facts.destination_hidden and CANNOT_TELL in high.facts.signs
    assert bool(high.facts.lookalike) == is_imitation


# --- Lookalike names -----------------------------------------------------------------

@pytest.mark.parametrize("link", [
    "https://micros0ft.com/", "https://www.micros0ft.com/login", "https://paypa1.com", "https://p\u0430ypal.com/",
    "https://xn--pypal-4ve.com/", "https://arnazon.com/", "https://faceboook.com/", "https://netfilx.com",
    "https://paypal.com.example.net/", "https://paypal-login.github.io/", "https://paypal-secure.example.com/"])
def test_a_clear_imitation_is_at_least_medium(link):
    for score in SCORES:
        judged = one(link, score)
        assert judged.score >= max(0.4, score) and judged.verdict != "LOW_RISK"
        assert ("lookalike" in judged.rules) == (score < 0.4)
        assert judged.facts.lookalike


@pytest.mark.parametrize("name", [
    "applebees.com", "pineapple.com", "purchase.com", "chaseontario.com", "stripes.com", "visage.com", "upstate.edu",
    "metadata.com", "wiseman.com", "snapple.com", "amazonia.org", "applegate.com", "chasewater.org", "wellsfargo.com",
    "visalia.com", "steamboat.com", "zoominfo.com", "slacker.com", "dhlottery.com", "microsoft.com", "paypal.com",
    "amazon.co.uk", "google.com.ng", "upsala.example", "orange.com", "discover.com", "square-enix.com"])
def test_genuine_names_are_not_raised(name):
    for link in (f"https://{name}/", f"https://www.{name}/about"):
        assert one(link).rules == (), link


@pytest.mark.parametrize("link, company", [
    # An accent is no excuse, a hyphen neither
    ("https://payp\u00e1l.com/", "PayPal"), ("https://f\u00e1cebook.com/", "Facebook"),
    ("https://am\u00e1zon.com/", "Amazon"),
    ("https://wells-fargo-login.com/", "Wells Fargo"), ("https://pay-pal-login.com/", "PayPal"),
    ("https://royal-mail-redelivery.com/", "Royal Mail"), ("https://bar" + "days.com/", "Barclays"),
    ("https://dlscord.com/", "Discord"), ("https://ebaay.com/", "eBay"), ("https://bookiing.com/", "Booking.com"),
    ("https://linkedln-login.com/", "LinkedIn"), ("https://appleid-support.com/", "Apple"),
    ("https://coincase-login.com/", "Coinbase"), ("https://mtn-reward.com/", "MTN"), ("https://cbn-gov-ng.com/", "Central Bank of Nigeria"),
    # Known as companies although they are words, and a whole address in front whatever the name
    ("https://apple-support.com/", "Apple"), ("https://outlook-support.com/", "Microsoft"),
    ("https://gmail-payment.com/", "Google"), ("https://amazon-nigeria-verify.com/", "Amazon"),
    ("https://telegram-ng-login.com/", "Telegram"), ("https://outlook.secure-login.xyz/", "Microsoft"),
    ("https://telegram.com.verify-user.xyz/", "Telegram"), ("https://chase.com.verify-user.xyz/", "Chase"),
    ("https://gm\u00e1il.com/", "Google"), ("https://skyp\u00e9.com/", "Microsoft"), ("https://z\u00f6om.us/", "Zoom"),
    ("https://\u0262oogle.com/", "Google"),
    ("https://paypal.secure-login.xyz/", "PayPal"), ("https://paypal.vercel.app/", "PayPal")])
def test_the_imitated_company_is_named(link, company):
    judged = one(link)
    assert judged.verdict == "MEDIUM_RISK" and judged.facts.lookalike.company.startswith(company)
    assert company in " ".join(judged.facts.signs)


@pytest.mark.parametrize("link", [
    "https://xn--ita-hoa.com/", "https://capital-one.com/", "https://amazone.de/", "https://spotifly.com/",
    "https://airtell.com/", "https://potify.com/", "https://nextflix.com/", "https://coincase.com/",
    "https://chase-support.com/", "https://target-support.com/", "https://wise-support.com/", "https://vis\u00e0.com/",
    "https://www.sncf-connect.com/", "https://amazon-river-tours.com/",
    "https://fidelitybankonline.com/", "https://apple.vercel.app/", "https://target.netlify.app/"])
def test_names_that_are_not_clear_are_left_alone(link):
    assert one(link).rules == ()


@pytest.mark.parametrize("company, label, how", [
    ("Nigeria Customs Service", "customs", None), ("South African Post Office", "postoffice", None),
    ("Tesco", "etesco", None), ("MediaMarkt", "mediaworld", None), ("Airtel", "airtelbusiness", "whole"),
    ("Hang Seng Bank", "hangseng", "start")])
def test_an_address_is_a_name_only_if_it_agrees_with_a_spoken_one(company, label, how):
    assert names._agrees(label, [names._plain(company)]) == how
    if how is None:
        assert label not in names.NAMES.strong and label not in names.NAMES.ordinary


@pytest.mark.parametrize("link", [
    "https://customs-support.example.com/", "https://my-postoffice-account.com/", "https://telekom-support.com/"])
def test_an_address_that_is_an_ordinary_word_is_no_company_name(link):
    assert one(link).facts.lookalike is None


# --- Shared places -------------------------------------------------------------------

@pytest.mark.parametrize("link, name, run_by", [
    ("https://chat.whatsapp.com/Example", "WhatsApp", "Meta"), ("https://t.me/example", "Telegram", "Telegram FZ-LLC"),
    ("https://drive.google.com/file/d/example/view", "Google Drive", "Google"),
    ("https://selar.co/example", "Selar", "Selar"), ("https://example.vercel.app/", "Vercel", "Vercel Inc."),
    ("https://example.netlify.app", "Netlify", "Netlify"), ("https://example.github.io/x", "GitHub Pages", "GitHub"),
    ("https://www.facebook.com/groups/example", "Facebook", "Meta")])
def test_a_shared_place_is_named_and_never_vouched_for(link, name, run_by):
    judged = one(link, 0.1)
    assert (judged.facts.service.name, judged.facts.service.run_by) == (name, run_by)
    text = " ".join([*judged.why, *judged.facts.signs])
    assert "Anyone can" in text and "cannot vouch" in text and name in text and "safe" not in text.lower()
    assert judged.facts.company is None


def test_limits_for_shared_places_keep_the_order_of_scores():
    limits = RiskCutoffs(0.6, 0.9)
    results = [judge(["https://example.github.io/"], [score], limits=limits)[0] for score in SCORES]
    assert [result.score for result in results] == sorted(result.score for result in results)
    verdicts = dict(zip(SCORES, (result.verdict for result in results)))
    assert (verdicts[0.55], verdicts[0.7], verdicts[0.95]) == ("LOW_RISK", "MEDIUM_RISK", "HIGH_RISK")
    assert results[4].rules == ("shared_place",)
    # They are for shared places only
    assert judge(["https://news.example/"], [0.55], limits=limits)[0].score == 0.55
    # A lookalike keeps its floor there
    judged = judge(["https://paypal-login.github.io/"], [0.55], limits=limits)[0]
    assert judged.verdict == "MEDIUM_RISK" and judged.score == 0.55
    assert judge(["https://paypal-login.github.io/"], [0.3], limits=limits)[0].rules[-1] == "lookalike"


@pytest.mark.parametrize("link", ["https://paypal-login.github.io/", "https://paypal.com@example.github.io/"])
def test_limits_for_shared_places_never_lower_an_imitation_or_a_name_before_an_at(link):
    assert judge([link], [0.85], limits=RiskCutoffs(0.6, 0.9))[0].score == 0.85


def test_a_domain_of_the_suffix_list_without_an_entry_has_no_invented_owner(monkeypatch):
    monkeypatch.setattr(places, "_PLACES", {})
    service = read_facts("https://example.vercel.app/").service
    assert service and service.run_by is None


def test_every_listed_place_is_recognised_even_if_its_company_is_listed_too():
    listed = json.loads((PROJECT_ROOT / "backend/link_rules/shared_places.json").read_text(encoding="utf-8"))["places"]
    for place in listed:
        link = f"https://{place['host']}/{(place.get('paths') or ['x7example'])[0]}/y"
        facts = read_facts(link)
        assert facts.service or facts.destination_hidden, link
        assert facts.company is None and facts.lookalike is None, link


@pytest.mark.parametrize("link, name", [
    ("https://drive.google.com/?id=example", "Google Drive"), ("https://chat.whatsapp.com/?code=example", "WhatsApp"),
    ("https://wa.me/?text=example", "WhatsApp"), ("https://www.paypal.com/ng/paypalme/example", "PayPal"),
    ("https://x.com/example", "X"), ("https://es-la.facebook.com/example", "Facebook")])
def test_a_page_of_a_user_behind_a_query_or_a_country(link, name):
    facts = read_facts(link)
    assert facts.service.name == name and facts.company is None


@pytest.mark.parametrize("link", [
    "https://x.com/login", "https://x.com/", "https://www.facebook.com/login", "https://github.com/pricing",
    "https://drive.google.com/"])
def test_the_own_pages_of_a_service_are_no_shared_place(link):
    facts = read_facts(link)
    assert facts.service is None and facts.company


# --- A company's own site and its tricks -----------------------------------------------

@pytest.mark.parametrize("link", [
    "https://www.paypal.com/", "https://www.paypal.com/signin?country=NG&verify=account-update",
    "https://www.microsoft.com/en-us/security", "https://www.gtbank.com/personal-banking/accounts.html",
    "https://www.amazon.com/Some-Book-Title/dp/B08N5WRWNQ", "https://www.google.com/search?q=cheap+flights",
    "https://www.apple.com/shop/buy-iphone?utm_source=news&utm_campaign=spring-sale-2026",
    "https://www.paypal.com:443/x"])
def test_a_proven_site_is_not_high_for_how_it_is_written(link):
    judged = one(link, 0.95)
    assert (judged.score, judged.verdict, judged.rules) == (0.7, "MEDIUM_RISK", ("company_site",))
    assert one(link, 0.1).score == 0.1 and judged.facts.site_of is None


@pytest.mark.parametrize("link, company", [
    ("https://api.whatsapp.com/send", "WhatsApp"), ("https://call.whatsapp.com/video/example", "WhatsApp"),
    ("https://documentcloud.adobe.com/link/review", "Adobe"), ("https://colab.research.google.com/drive/example", "Google"),
    ("https://www.paypal.com/make/example", "PayPal"), ("https://www.paypal.com/site/example", "PayPal"),
    ("https://www.paypal.com/slides/example", "PayPal"), ("https://zoom.us/rec/play/example", "Zoom"),
    ("https://linktree.com/example", "Linktree"), ("https://business.facebook.com/example", "Facebook"),
    ("https://outlook.office365.com/owa/calendar/example/bookings/", "Microsoft"),
    ("https://web.whatsapp.com/send", "WhatsApp"),
    ("https://www.paypal.com/cgi-bin/webscr?cmd=_s-xclick&hosted_button_id=EXAMPLE", "PayPal"),
    ("https://www.paypal.com/x?host=evil&tld=com", "PayPal"),
    ("https://apps.facebook.com/example", "Facebook"), ("https://www.linkedin.com/slink", "LinkedIn"),
    ("https://www.linkedin.com/emailclick/example", "LinkedIn"), ("https://www.paypal.com/ng/pay/example", "PayPal"),
    ("https://www.paypal.com/@example", "PayPal"), ("https://www.paypal.com/x?next=https://evil.example/a", "PayPal")])
def test_a_page_that_the_company_may_not_have_made_is_not_vouched_for(link, company, monkeypatch):
    listed = one(link, 0.95)
    assert listed.facts.company is None and "company_site" not in listed.rules
    # Even if shared_places.json does not name the service
    host = read_link(link).host
    monkeypatch.setattr(places, "_PLACES", {
        place: entries for place, entries in places._PLACES.items()
        if entries[0].get("official_paths") or place == "linktr.ee" or not (host == place or host.endswith("." + place))})
    judged = one(link, 0.95)
    assert (judged.score, judged.rules, judged.facts.company) == (0.95, (), None)
    assert judged.facts.site_of[0] == company
    assert "belongs to" not in " ".join([*judged.why, *judged.facts.signs])
    # The advice does not send the reader to the site that the link is on already
    for verdict in ("MEDIUM_RISK", "HIGH_RISK"):
        assert link_note(link, verdict, has_rules=True) == SITE_OF.format(company=company)
    assert link_note(link, "LOW_RISK", has_rules=True) is None


def test_a_public_body_has_the_name_in_front_of_gov_uk():
    assert read_facts("https://www.example.gov.uk/bins").company[0] == "GOV.UK"
    assert read_facts("https://unknown.example.gov.uk/bins").company is None


@pytest.mark.parametrize("link", [
    "https://www.paypal.com@evil.example/x", "https://user@www.paypal.com/x", "https://@www.paypal.com/x",
    "https://www.paypal.com/x?next=https://evil.example/a", "https://www.paypal.com/x?next=https%3A%2F%2Fevil.example",
    "https://www.paypal.com/x?next=https%253A%252F%252Fevil.example", "https://www.paypal.com/x?next=//evil.example",
    "https://www.paypal.com/x?next=%2F%2Fevil.example", "https://www.paypal.com/x?next=/\\evil.example",
    "https://www.paypal.com/x?next=https:evil.example", "https://www.paypal.com/x?next=evil-site.com",
    "https://www.paypal.com/x#https://evil.example", "https://www.google.com/amp/s/evil-site.com/x",
    "https://www.paypal.com/x?next=javascript:alert(1)", "https://www.google.com/url?u=aHR0cHM6Ly9ldmlsLmV4YW1wbGUvYWJj",
    "https://www.google.com/url?q=https://sites.google.com/view/x", "https://www.google.com/url?q=https://bit.ly/x",
    "https://www.google.com/url?q=https://paypal.com@evil.example/", "https://www.paypal.com:8443/x",
    "https://www.paypal.com.evil.example/x", "https://paypal.com-login.example/x", "https:\\\\www.paypal.com/x",
    "https:///www.paypal.com/x", "https://p%61ypal.com/x", "https://www.paypal.com/invoice/p/1",
    "https://www.paypal.com/x?utm_source=a&next=https://evil.example",
    "https://www.paypal.com/x?utm_redirect=//evil.example", "https://www.paypal.com/x?utm_x=1;u=https://evil.example",
    "https://www.linkedin.com/slink?code=abc", "https://links.paypal.com/ls/click?upn=abc",
    "https://s.click.aliexpress.com/e/x", "https://www.paypal.com/signin?returnUri=https%3A%2F%2Fwww.paypal.com%2Fx"])
def test_a_trick_ends_the_protection(link):
    judged = one(link, 0.95)
    assert judged.verdict == "HIGH_RISK" and judged.score == 0.95
    assert judged.facts is None or judged.facts.company is None


def _coded(text):
    data = text.encode()
    return [base64.b64encode(data).decode(), "a1" + base64.urlsafe_b64encode(data).decode(),
            base64.b64encode(base64.b64encode(data)).decode(), base64.b32encode(data).decode(), data.hex()]


ELSEWHERE = [
    *_coded("https://evil.example/a"), *_coded("//evil.example"), *_coded("evil.com"),
    "203.0.113.7", "0xcb007107", "0x7f.1", "3405803783", "evil.com", "EVIL.COM", "evil.com.", "%20evil.com", "@evil.com",
    "(evil.com", "%22evil.com", "*evil.com", "~evil.com", "$evil.com", "!evil.com", "[evil.com]", "moc.live",
    "evil%E3%80%82com", "evil%EF%BC%8Ecom", "%D0%B5%D0%B2%D0%B8%D0%BB.%D1%80%D1%84", "%u0065vil.com", "%u0068ttps",
    "ht%09tps:evil.com", "evil%00.com", "%252F%252Fevil.com"]


@pytest.mark.parametrize("place", ["/x?q=", "/x?utm_source=", "/x/", "/x#", "/x?", "/x?a=1;u=", "/x?utm_redirect="])
def test_nothing_that_could_be_another_address_keeps_the_protection(place):
    for value in ELSEWHERE:
        assert read_facts("https://www.paypal.com" + place + value).company is None, value


@pytest.mark.parametrize("path", ["/a" * 8000, "/" * 16000, "a." * 8000, "%2f" * 5000, "a-" * 8000, "?" + "a=//b&" * 2700])
def test_a_long_link_takes_no_longer_than_its_length(path):
    start = time.perf_counter()
    one("https://www.paypal.com/" + path)
    assert time.perf_counter() - start < 0.5


# --- All together --------------------------------------------------------------------

ODD = ["", " ", "https://", "http://[::1", "https://[::1]/x", "\x00", "a" * 5000, "https://" + "a." * 900 + "com/",
       "https://\ud800.example/", "https://xn--a.example/", "https://%%%/x", "https://192.168.0.1/", "ftp://x",
       "https://www.google.com/" + "%25" * 600 + "2f", "https://www.google.com/?u=" + "A" * 20000, "://", "@", "https://@"]


@pytest.mark.parametrize("link", ODD)
def test_odd_input_never_stops_a_scan(link):
    judged = one(link, 0.3)
    assert judged.score == 0.3 or judged.rules
    assert one(link, None).score is None


@pytest.mark.parametrize("link", ["https://bit.ly/x", "https://micros0ft.com", "https://example.github.io",
                                  "https://www.paypal.com/x", "https://news.example/"])
def test_without_the_rules_no_score_changes_but_the_facts_are_the_same(link):
    for score in SCORES:
        off, on = one(link, score, apply=False), one(link, score)
        assert (off.score, off.rules, off.facts) == (score, (), on.facts)


def test_one_result_for_each_link_in_order():
    links = ["https://bit.ly/x", "https://news.example/", "https://micros0ft.com/"]
    assert [result.score for result in judge(links, [0.1, None, 0.1])] == [SHORT_LINK_SCORE, None, 0.4]
    assert judge([], []) == []
    with pytest.raises(ValueError):
        judge(links, [0.1])


def test_the_entry_point_needs_neither_flask_nor_a_model():
    code = ("import sys; from backend.link_rules.rules import judge\n"
            "print(judge(['https://bit.ly/x'], [0.9])[0].verdict, 'flask' in sys.modules, 'torch' in sys.modules)")
    done = subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60)
    assert done.stdout.splitlines()[-1].split() == ["MEDIUM_RISK", "False", "False"], done.stderr


def test_a_name_that_ends_in_a_full_stop_gets_no_second_one():
    text = " ".join(read_facts("https://example.vercel.app/").signs)
    assert "Vercel Inc. Anyone" in text and ".." not in text


def test_every_shared_place_can_be_described():
    from backend.link_rules.rules import _DOINGS

    listed = json.loads((PROJECT_ROOT / "backend/link_rules/shared_places.json").read_text(encoding="utf-8"))["places"]
    assert listed and all(place["service"] and place["what"] in _DOINGS for place in listed)


# --- Approval ----------------------------------------------------------------------

@pytest.fixture
def record(tmp_path, monkeypatch):
    """An approval of a copy of the code, both of which a test may change."""
    root = tmp_path / "code"
    for name in approval.CODE_FILES:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        source = PROJECT_ROOT / name
        (root / name).write_bytes(source.read_bytes() if source.exists() else b"{}\n")
    checksums = approval.code_checksums
    monkeypatch.setattr(approval, "code_checksums", lambda: checksums(root))
    path = tmp_path / "approval.json"
    monkeypatch.setattr(approval, "APPROVAL_RECORD", path)
    path.write_text(json.dumps(approval.make_record(True)))
    return path


def load(app, monkeypatch, choice="auto"):
    from backend.app import _load_link_rules
    from config.settings import settings

    monkeypatch.setattr(settings, "LINK_RULES", choice)
    _load_link_rules(app)
    return app.config["LINK_RULES_IN_USE"]


def in_use(client):
    body = client.get("/api/v1/health").get_json()
    return body["link_rules_version"], body["link_rules_failed"]


def with_model(app, version, score=0.95):
    from types import SimpleNamespace

    attach_models(app, FakeUrlModel(score))
    app.config["LINK_MODEL_V3"] = SimpleNamespace(version=version, scores=lambda urls: [score] * len(urls))


def test_approved_rules_are_used_with_their_model_only(app, client, user, record, monkeypatch):
    version = json.loads(record.read_text())["link_model"]
    with_model(app, version)
    assert load(app, monkeypatch).version == "1.1" and in_use(client) == ("1.1", False)
    body = user.scan(url="https://bit.ly/3example").get_json()
    assert (body["verdict"], body["link_rules"], body["link_model_score"]) == ("MEDIUM_RISK", ["short_link"], 0.95)
    assert body["model_versions"]["link_rules"] == "1.1"
    app.config["LINK_MODEL_V3"] = None                      # version 2.1 has to step in
    app.config["MODEL_VERSIONS"] = {"url": "2.1", "message": None, "attack_stories": None}
    assert in_use(client) == (None, False)
    body = user.scan(url="https://bit.ly/3example").get_json()
    assert (body["verdict"], body["link_rules"], body["destination_hidden"]) == ("HIGH_RISK", [], True)


@pytest.mark.parametrize("name", [name for name in approval.CODE_FILES if "link_rules" in name])
def test_an_edit_after_the_approval_turns_them_off(app, client, record, monkeypatch, logs, name):
    copy = record.parent / "code" / name
    copy.write_bytes(copy.read_bytes() + b"\n")
    assert load(app, monkeypatch) is None and in_use(client) == (None, True)
    assert f"Changed since the approval: {name}" in logs.text


@pytest.mark.parametrize("change, failed", [
    ({"approved": False}, False), ({"approved": "true"}, False), ({"version": "0.9"}, True),
    ({"link_model": "3.0"}, True), ({"link_model_files_sha256": {}}, True), ({"code_sha256": {}}, True)])
def test_a_record_that_does_not_match(app, client, record, monkeypatch, change, failed):
    record.write_text(json.dumps({**json.loads(record.read_text()), **change}))
    assert load(app, monkeypatch) is None and in_use(client) == (None, failed)


@pytest.mark.parametrize("text, failed", [(None, False), ("{", True), ("[]", True)])
def test_no_record_or_a_damaged_one(app, client, record, monkeypatch, text, failed):
    record.unlink() if text is None else record.write_text(text)
    assert load(app, monkeypatch) is None and in_use(client) == (None, failed)


def test_off_and_preview(app, client, record, monkeypatch, logs):
    assert load(app, monkeypatch, "off") is None
    record.unlink()
    attach_models(app, FakeUrlModel(0.95))
    assert load(app, monkeypatch, "preview").is_preview
    assert in_use(client) == ("1.1 (preview, not approved)", False) and "[WARNING]" in logs.text


def test_every_file_of_the_package_is_covered():
    folder = PROJECT_ROOT / "backend/link_rules"
    found = {f"backend/link_rules/{path.name}" for path in folder.iterdir() if path.suffix in (".py", ".json")}
    # The gate itself decides no score
    assert found - {"backend/link_rules/__init__.py", "backend/link_rules/approval.py"} <= set(approval.CODE_FILES)


@pytest.fixture
def tested(record, tmp_path, monkeypatch):
    """A made-up lock and result for the copy of the code.  ``write(...)`` changes them."""
    from scripts import approve_link_rules

    monkeypatch.setattr(approve_link_rules, "PROCESSED", tmp_path)
    monkeypatch.setattr(approve_link_rules, "require_committed", lambda paths: None)
    lock_name, result_name, answer = approve_link_rules.TESTS["1.1"]

    def write(passed=True, lock_sha256=None, **changed):
        now = approval.make_record()
        lock = {part: now[part] for part in ("code_sha256", "link_model", "link_model_files_sha256")} | changed
        (tmp_path / lock_name).write_text(json.dumps(lock))
        checksum = lock_sha256 or hashlib.sha256((tmp_path / lock_name).read_bytes()).hexdigest()
        (tmp_path / result_name).write_text(json.dumps({"decision": {answer: passed}, "lock": {"sha256": checksum}}))

    return write


def test_the_script_approves_only_what_passed(record, tested, tmp_path, monkeypatch):
    from scripts import approve_link_rules

    def refuses(match):
        with pytest.raises(SystemExit, match=match):
            approve_link_rules.main(["--record", str(record), "--approve", "--replace"])
        assert record.read_text() == before

    before = record.read_text()
    refuses("has not been tested")
    for changes, match in (({"passed": False}, "did not pass"), ({"passed": "yes"}, "did not pass"), ({"lock_sha256": "0"}, "another lock"),
                           ({"code_sha256": {}}, "code_sha256"), ({"link_model": "3.2"}, "link_model")):
        tested(**changes)
        refuses(match)
    tested()
    monkeypatch.setattr(approve_link_rules, "TESTS", {})
    refuses("No test of version")


def test_the_script_is_light():
    code = "import sys, scripts.approve_link_rules; print({'pandas', 'xgboost', 'pyarrow', 'sklearn', 'torch'} & set(sys.modules))"
    done = subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60)
    assert done.stdout.splitlines()[-1] == "set()", done.stderr


def test_the_answer_is_the_one_that_the_test_writes():
    from scripts import approve_link_rules, evaluate_link_rules_1_1 as evaluation

    lock_name, result_name, answer = approve_link_rules.TESTS["1.1"]
    assert (evaluation.LOCK.name, evaluation.RESULTS.name) == (lock_name, result_name)
    assert f'"{answer}": all(' in Path(evaluation.__file__).read_text(encoding="utf-8")


def test_the_script_approves_only_when_told_to(record, tested):
    from scripts import approve_link_rules

    tested()
    record.unlink()
    approve_link_rules.main(["--record", str(record)])
    assert json.loads(record.read_text())["approved"] is False
    with pytest.raises(SystemExit, match="--replace"):
        approve_link_rules.main(["--record", str(record), "--approve"])
    approve_link_rules.main(["--record", str(record), "--approve", "--replace"])
    assert json.loads(record.read_text())["approved"] is True


def test_setting_is_checked(monkeypatch):
    from config.settings import ConfigurationError, Settings

    monkeypatch.setenv("LINK_RULES", "on")
    with pytest.raises(ConfigurationError, match="LINK_RULES"):
        Settings().validate()


# --- In the answers -----------------------------------------------------------------

def test_links_in_a_message_follow_the_same_rules(app, user):
    attach_models(app, FakeUrlModel(0.95), FakeClassifier(0.1))
    text = "See https://bit.ly/3example and https://example.github.io/x"
    for rules, verdict in ((None, "HIGH_RISK"), (approval.preview_rules(), "MEDIUM_RISK")):
        app.config["LINK_RULES_IN_USE"] = rules
        body = user.scan(message=text).get_json()
        links = {link["site"]: link for link in body["message_links"]["links"]}
        assert links["bit.ly"]["verdict"] == verdict and links["bit.ly"]["destination_hidden"] is True
        assert any(link["service"] and link["service"]["name"] == "GitHub Pages" for link in links.values())
        assert body["destination_hidden"] is None and body["link_service"] is None
        assert "We can't tell where it goes." in " ".join(body["reasons"])


def test_history_reads_the_facts_again(app, user):
    attach_models(app, FakeUrlModel(0.5), FakeClassifier(0.1))
    user.scan(url="https://bit.ly/3example")
    user.scan(message="Hello")
    message, link = user.history().get_json()["scans"]
    assert link["destination_hidden"] is True and CANNOT_TELL in link["reasons"]
    assert message["destination_hidden"] is None and message["link_service"] is None


@pytest.mark.parametrize("name", ["dangotelimited.com", "vodafone-limited.com", "gtbanklimited.com", "jumialimited.com",
                                  "flutterwavelimited.com", "nnpclimited.com"])
def test_limited_is_the_end_of_a_company_name(name):
    assert judge([f"https://{name}/"], [0.1])[0].verdict == "LOW_RISK"


@pytest.mark.parametrize("name", ["paypal-account-limited.com", "paypal-limited-login.com", "paypa1-limited.com",
                                  "micros0ftlimited.com", "limited-paypal.com", "paypalaccountlimited.com"])
def test_limited_beside_another_sign_is_still_noticed(name):
    assert judge([f"https://{name}/"], [0.1])[0].verdict == "MEDIUM_RISK"


def test_the_committed_approval_is_for_what_passed_the_test():
    from scripts.approve_link_rules import require_passed_test

    record = json.loads((PROJECT_ROOT / "data/processed/link_rules_approval.json").read_text(encoding="utf-8"))
    assert record["approved"] is True and record["version"] == "1.1"
    require_passed_test(record)
    assert record["code_sha256"] == approval.code_checksums()
