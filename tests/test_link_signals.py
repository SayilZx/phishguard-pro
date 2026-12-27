"""
The signals of link model 3: lookalike names, pages anyone can make, hidden
destinations and misleading addresses.  Links are text only; none is opened.
"""

import json

import numpy as np
import pandas as pd
import pytest

from backend.message_checks.companies import COMPANIES_PATH
from backend.url_extractor import link_signals as signals
from backend.url_extractor import link_text_model as text_model
from backend.url_extractor.link_model import (
    ALL_INPUT_NAMES, INPUT_NAMES, Mix, link_inputs, load_link_model,
)


def copy_of(url):
    found = signals.lookalike(signals.read_link(url))
    return (found.kind, found.company) if found else None


# --- Lookalike names -------------------------------------------------------

@pytest.mark.parametrize("url, kind, company", [
    ("https://micros0ft.com", "swap", "Microsoft"),
    ("https://paypa1.com/login", "swap", "PayPal"),
    ("https://rnicrosoft.com", "swap", "Microsoft"),
    ("https://arnazon.com", "swap", "Amazon"),
    ("https://lnstagram.com", "swap", "Instagram"),
    ("https://app1e.com", "swap", "Apple"),
    ("https://paypa1-login.example.org", "swap", "PayPal"),
    ("https://facebok.com", "typo", "Facebook"),
    ("https://faecbook.com", "typo", "Facebook"),
    ("https://telegrram-web.com", "typo", "Telegram"),
    ("https://paypal-secure-login.com", "pressed", "PayPal"),
    ("https://paypallogin.com", "pressed", "PayPal"),
    ("https://apple-id-login.com", "pressed", "Apple"),
    ("https://usps-redelivery.com", "pressed", "USPS"),
    ("https://paypal-login.weebly.com", "pressed", "PayPal"),
    ("https://netflix-billing.netlify.app", "pressed", "Netflix"),
    ("https://facebookmarketing.com", "added", "Facebook"),
    ("https://paypal.com.evil.example/x", "front", "PayPal"),
    ("https://chase.com.verify.top", "front", "Chase"),
    ("https://www.paypal.com-login.example", "front", "PayPal"),
    ("https://paypal.evil.org", "subdomain", "PayPal"),
    ("https://evil.org/paypal/index.html", "path", "PayPal"),
    ("https://google.xyz", "exact", "Google"),
    ("https://\u0440\u0430ypal.com", "foreign", "PayPal"),               # Cyrillic r and a
    ("https://xn--pypal-4ve.com", "foreign", "PayPal"),
    ("https://\u0440\u0430\u0443\u0440\u0430l.com", "foreign", "PayPal"),
])
def test_an_imitated_company_is_found(url, kind, company):
    assert copy_of(url) == (kind, company)


@pytest.mark.parametrize("url", [
    # words and names that contain a company name
    "https://purchase.com", "https://pineapple.com", "https://applebees.com", "https://appleton.edu",
    "https://grapple-shop.com", "https://chasewater.org", "https://steamboat.com", "https://visage.com",
    "https://amazonas.com", "https://groups.com", "https://likewise.org", "https://otherwise-online.com",
    "https://shipping.com", "https://bingo-club.com", "https://nabble.com", "https://wise-owl.com",
    "https://visa-application.example.gov", "https://uberlingen.example", "https://zoomcar.com",
    "https://slackline.com", "https://stripes.com", "https://santander-turismo.com",
    # one letter from a company name, but a word or another firm
    "https://goggle.com", "https://tweeter.com", "https://shopify.com", "https://paypay.ne.jp",
    "https://linked.com", "https://revolt.com", "https://haystack.com", "https://papal.org",
    "https://cooking-online.com", "https://ubank.com.au", "https://www.ntt-west.co.jp", "https://netbank.example",
    # newspapers, local savings banks
    "https://www.star-telegram.com", "https://columbustelegram.com", "https://www.sparkasse-koeln.de",
    # genuine foreign letters
    "https://m\u00fcnchen.de", "https://ita\u00fa.com.br", "https://\u30c6\u30b9\u30c8.jp",
    "https://\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444",
    # no name at all
    "https://203.0.113.7/paypal", "http://localhost/paypal",
])
def test_ordinary_names_are_left_alone(url):
    assert copy_of(url) is None


def test_no_address_of_a_listed_company_is_a_lookalike():
    companies = json.loads(COMPANIES_PATH.read_text(encoding="utf-8"))["companies"]
    for company in companies:
        for domain in (*company["domains"], *company.get("unconfirmed", ())):
            for host in (domain, f"www.{domain}", f"login.{domain}"):
                assert copy_of(f"https://{host}") is None, host


def test_a_page_on_a_company_service_can_still_imitate_another_company():
    assert copy_of("https://paypal-login.sharepoint.com") == ("pressed", "PayPal")
    assert copy_of("https://onedrive.live.com/x") is None


# --- Pages anyone can make -------------------------------------------------

@pytest.mark.parametrize("url, kind", [
    ("https://shop.weebly.com", "builder"), ("https://sites.google.com/view/x", "builder"),
    ("https://x.pages.dev", "cloud"), ("https://bucket.s3.amazonaws.com/a.html", "cloud"),
    ("https://abc.ipfs.dweb.link", "ipfs"), ("https://home.duckdns.org", "tunnel"),
    ("https://docs.google.com/document/d/1", "file"), ("https://www.dropbox.com/s/abc", "file"),
    ("https://forms.gle/abc", "form"), ("https://bit.ly/abc", "short"), ("https://www.bit.ly/abc", "short"),
    ("https://example-com.translate.goog/x", "proxy"), ("https://a.sa.com", "resold"),
    ("https://www.youtube.com/@name", "social"),
    ("https://www.dropbox.com", None), ("https://wordpress.com", None), ("https://example.com/bit.ly", None),
    ("https://notbit.ly", None), ("https://www.tax.service.gov.uk/x", None), ("https://203.0.113.7", None),
])
def test_places_where_anyone_can_make_a_page(url, kind):
    assert signals.platform(signals.read_link(url)) == kind


def test_a_place_is_listed_once():
    hosts = [host for places in signals._PLATFORMS.values() for host in set(places)]
    assert len(hosts) == len(set(hosts))


# --- Hidden destinations ---------------------------------------------------

@pytest.mark.parametrize("url, name", [
    ("https://a.example.com/go?url=https://evil.org/x", "address_in_query"),
    ("https://a.example.com/go?url=https%3A%2F%2Fevil.org", "address_in_query"),
    ("https://a.example.com/go?url=https%253A%252F%252Fevil.org", "address_in_query"),
    ("https://a.example.com/go?next=evil.org/x", "address_in_query"),
    ("https://a.example.com/go?x=aHR0cHM6Ly9ldmlsLm9yZy94", "address_in_query"),      # base64
    ("https://a.example.com/out/https://evil.org", "address_in_path"),
    ("https://a.example.com/x?e=someone@example.org", "email_in_query"),
    ("https://a.example.com/x#someone@example.org", "email_in_query"),
    ("https://a.example.com/x/someone%40example.org", "email_in_path"),
    ("http://203.0.113.7/x", "ip_address"), ("http://3405803783/x", "odd_ip_address"),
    ("http://0xCB.0.113.7/x", "odd_ip_address"),
    ("https://paypal.com@evil.org/x", "words_before_at"),
    ("https://a.example.com/%6cogin", "coded_letters"),
    ("https://a.example.com/%256cogin", "coded_letters"),
])
def test_hidden_destinations(url, name):
    assert signals.signal_features(url)[name] == 1


@pytest.mark.parametrize("url", [
    "https://a.example.com/login?next=/home", "https://a.example.com/login?next=https://example.com/home",
    "https://a.example.com/a%20b/c%C3%A9?q=x%2By", "https://a.example.com/page?file=report.pdf",
    "https://a.example.com/?q=what+is+http", "https://medium.example/@name",
])
def test_ordinary_links_hide_nothing(url):
    found = signals.signal_features(url)
    assert not [name for name in signals.HIDDEN_NAMES if found[name]]


# --- Misleading addresses --------------------------------------------------

@pytest.mark.parametrize("url, name, value", [
    ("https://bank.com.evil.org", "ending_in_the_middle", 1),
    ("https://com-login.example.org", "ending_in_the_middle", 1),
    ("https://shop.co.uk", "ending_in_the_middle", 0), ("https://comfort-shop.com", "ending_in_the_middle", 0),
    ("https://https-login.example.org", "web_word_in_name", 1),
    ("https://www.example.org", "web_word_in_name", 0),
    ("https://a-b-c-d.example.org", "hyphens_in_name", 3),
    ("https://example.org:8443", "odd_port", 1), ("https://example.org:443", "odd_port", 0),
    ("https://a.b.example.co.uk", "names_in_front", 2),
    ("https://m\u00fcnchen.de", "foreign_letters", 1), ("https://m\u00fcnchen.de", "mixed_alphabets", 0),
    ("https://\u0440aypal.com", "mixed_alphabets", 1),
])
def test_misleading_parts(url, name, value):
    assert signals.signal_features(url)[name] == value


# --- What a model may see --------------------------------------------------

def test_names_and_order_are_fixed():
    values = signals.signal_features("https://example.org")
    assert list(values) == signals.SIGNAL_NAMES and len(set(signals.SIGNAL_NAMES)) == len(signals.SIGNAL_NAMES)
    assert list(link_inputs("https://example.org")) == ALL_INPUT_NAMES
    assert not {"has_http", "has_https", "query_length", *signals.QUERY_SIGNALS} & set(INPUT_NAMES)


@pytest.mark.parametrize("other", ["http://example.org/a", "https://www.example.org/a", "example.org/a",
                                   "https://example.org/a?x=1&y=2", "https://example.org/a/"])
def test_the_way_a_link_was_collected_changes_nothing(other):
    known = "https://example.org/a"
    assert text_model.link_text(other) == text_model.link_text(known)
    new, old = link_inputs(other), link_inputs(known)
    assert {name for name in INPUT_NAMES if new[name] != old[name]} == set()


def test_a_link_encoded_twice_gives_the_same_numbers():
    assert link_inputs("https://example.org/a%20b") == link_inputs("https://example.org/a%2520b")


def test_reasons_are_plain_and_never_name_a_verdict():
    texts = signals.reasons("https://paypal.com@micros0ft-login.example.org:8443/x?u=https://evil.org")
    assert texts[0].startswith("The site name looks like Microsoft") and len(texts) == len(set(texts))
    assert not any(word in text.lower() for text in texts for word in ("phishing", "dangerous", "safe "))
    assert signals.reasons("https://www.example.org/news") == []


@pytest.mark.parametrize("url", ["", "http://", "https://user@/x"])
def test_a_link_without_a_host_is_refused(url):
    with pytest.raises(ValueError):
        signals.signal_features(url)


def test_long_hostile_links_are_read_quickly():
    import time
    started = time.perf_counter()
    for url in ("https://e.org/" + "%25" * 600, "https://e.org/?" + "url=" * 500, "https://e.org/" + "a@" * 1000,
                "https://" + "a-" * 30 + "b.org/" + "http:/" * 300, "https://e.org/?" + "aHR0c" * 400,
                "https://" + "secure" * 10 + ".org", "https://e.org/" + "a." * 1000 + "@" + "a-" * 500):
        signals.signal_features(url)
        text_model.link_text(url)
    assert time.perf_counter() - started < 1


# --- The text model: files -------------------------------------------------

@pytest.fixture
def letters():
    return text_model.LetterGroups(np.linspace(-1, 1, 2 ** 10), 0.25)


def test_saved_text_model_gives_the_same_scores(letters, tmp_path):
    urls = ["https://example.org/a", "https://paypa1.com"]
    checksum = text_model.save_text_model(letters, tmp_path / "m.safetensors")
    loaded = text_model.load_text_model(tmp_path / "m.safetensors", checksum)
    assert np.allclose(loaded.logits(urls), letters.logits(urls))
    with pytest.raises(FileExistsError):                 # never replaces a model
        text_model.save_text_model(letters, tmp_path / "m.safetensors")


def test_changed_text_model_is_refused(letters, tmp_path):
    path = tmp_path / "m.safetensors"
    checksum = text_model.save_text_model(letters, path)
    path.write_bytes(path.read_bytes()[:-1] + b"\x01")
    with pytest.raises(ValueError):
        text_model.load_text_model(path, checksum)


def test_damaged_details_are_refused(tmp_path):
    path = tmp_path / "m.details.json"
    for content in ("{", "[]", "{}", json.dumps({"features": INPUT_NAMES, "files": {}, "mix": {}})):
        path.write_text(content)
        with pytest.raises(ValueError):
            load_link_model(path)


def test_mix_stays_between_0_and_1():
    raw = Mix(0.5, 0.5, 0.0).raw(np.array([-1e9, 0, 1e9]), np.array([-1e9, 0, 1e9]))
    assert raw.min() >= 0 and raw.max() <= 1 and raw[1] == 0.5


# --- Training scripts ------------------------------------------------------

def table(tmp_path, rows):
    path = tmp_path / "data.parquet"
    pd.DataFrame(rows, columns=["clean", "label", "set", "domain", "date"]).to_parquet(path)
    return path


def test_training_never_loads_test_rows(tmp_path):
    from scripts import train_url_model_v3 as training
    rows = [(f"https://{name}.example/x", 1, name, f"{name}.example", "2025-01-01")
            for name in ("train", "validation", "test")]
    assert set(training.load(table(tmp_path, rows))["set"]) == {"train", "validation"}


def test_training_refuses_a_site_in_two_sets(tmp_path):
    from scripts import train_url_model_v3 as training
    rows = [("https://a.example/x", 1, name, "a.example", "2025-01-01") for name in ("train", "validation")]
    with pytest.raises(ValueError):
        training.load(table(tmp_path, rows))


@pytest.mark.parametrize("share", [0.05, 0.01, 0.0])
def test_cutoff_keeps_false_alarms_within_the_limit(share):
    from scripts.train_url_model_v3 import cutoff_for
    scores = np.round(np.random.default_rng(1).random(1000), 2)         # many ties
    assert (scores >= cutoff_for(scores, share)).mean() <= share
