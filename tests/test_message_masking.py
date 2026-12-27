"""
The app must prepare a message exactly as the training data was prepared.
All messages here are invented.
"""

import json
import time
from email.message import EmailMessage

import pytest

from backend.nlp_engine import message_masking as masking
from scripts import build_message_dataset as dataset

MESSAGES = [
    "Dear Anna Kowalska, your invoice 4471 of €1,240.50 is due on Friday 3 March.",
    "Hi Tomasz,\nplease see https://pay.example.com/a?b=1 or write to help@example.com.\nThanks, Priya",
    "Dear customer, your account is locked. Call +00 0000 000000 today!",
    "<<link>> [Your Name] {{FirstName}} {First Name} redacted@redacted.com",
    "Mr. Okafor, Mrs Jansen-Smith and Dr Lee will meet Maria Rossi. MARIA too, and maria.",
    "_www.example.com_ xhttp://example.com hxxps://example.com example.org/path a.b@example.net",
    "Prices: 5 < 7, a &amp; b &lt;tag&gt; and &pound;20. Caf\u00e9 \u200b\ufb01le \u2460",
    "Is it May? Will Mark grant the bill? Don't ask Rose.",
    "https://example.com/only-a-link", "   ", "", "no names here",
    "Hello " + "word 12 " * 6000,
]


def test_the_dataset_uses_this_masking():
    assert dataset.mask_email is masking.mask_email
    assert (dataset.MASK, dataset.KEEP_CHARS) == (masking.MASK, masking.KEEP_CHARS)


@pytest.mark.parametrize("text", MESSAGES, ids=range(len(MESSAGES)))
def test_same_text_as_an_email_read_by_the_dataset(text):
    for kind, body in (("plain", text), ("html", f"<style>p {{color: red}}</style><p>{text}</p>"
                                                 f"<a href='https://example.com/x'>Open it here</a>")):
        message = EmailMessage()
        message.set_content(body, subtype=kind)
        read = dataset.email_text(message.as_bytes())
        assert masking.masked_and_removed(body) == masking.remove_masks(
            dataset.mask_email(read)), kind


@pytest.mark.parametrize("piece", ["a", "1", "@", "a@", "a.", "<", "[a", "{{a", "$", "A-", "http", "-",
                                   "Dear Aa ", "@" * 150 + " ", "@" * 149 + "\x1c", "<a ", "&nbsp;", "a. ",
                                   "a.pl/", "a.de ", "a-.", "example.edu.", "Aa Aa. "])
def test_no_message_takes_long(piece):
    text = (piece * 10_000)[:10_000]        # the longest message that the API accepts
    start = time.perf_counter()
    masking.masked_and_removed(text)
    assert time.perf_counter() - start < 3


@pytest.mark.parametrize("address", ["library.example.edu", "Example.PL", "a.b.example.de/page",
                                     "example.gov", "shop.example.eu", "example.fr", "example.co.nz"])
def test_bare_web_addresses_are_masked(address):
    assert masking.masked_and_removed(f"Read {address} soon") == "Read soon"


def test_a_missing_space_after_a_full_stop_is_not_an_address():
    for text in ("your account.It is", "the form.To send", "ready.No reply", "ask us.Be quick",
                 "see report.pdf now", "the team.Hr will write", "a list.At noon"):
        assert masking.masked_and_removed(text) == text


def test_a_very_long_word_is_masked_whole():
    assert masking.masked_and_removed("open " + "x" * 151 + " now") == "open now"
    assert masking.masked_and_removed("open " + "x" * 150 + " now") == "open " + "x" * 150 + " now"


def test_details_are_gone_and_words_stay():
    text = masking.masked_and_removed(MESSAGES[0] + " " + MESSAGES[1])
    for detail in ("Anna", "Kowalska", "4471", "1,240", "Friday", "example", "@", "Tomasz", "Priya"):
        assert detail not in text
    assert "your invoice" in text and "please see" in text and masking.MASK not in text


def test_the_name_list_needs_no_system_file(monkeypatch):
    monkeypatch.setattr("builtins.open", lambda *a, **k: pytest.fail("a file was opened"))
    assert masking.mask_email("Ask Maria.") == f"Ask {masking.MASK}."


def test_everyday_words_are_not_names():
    for word in "will mark may rose grace hope art june april august don said per ram dean bill".split():
        assert word not in masking.FIRST_NAMES


def test_committed_dataset_used_this_masking():
    settings = json.loads(dataset.RESULTS.read_text())["settings"]
    assert settings["masking_sha256"] == masking.masking_checksum()
