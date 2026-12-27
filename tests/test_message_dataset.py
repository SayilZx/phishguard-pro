"""
The email dataset for the message model: masking, near-copies, sets that do not
overlap, closed sets that open once, and the gate that stops training.

Every email here is invented.  The raw data is not needed.
"""

import io
import json

import numpy as np
import pandas as pd
import pytest

from scripts import build_message_dataset as build
from scripts import message_shortcuts as shortcuts
from scripts.message_pilot import MASK, similar_groups


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "RAW_DIR", tmp_path)
    monkeypatch.setattr(build, "FROZEN", tmp_path / "frozen.json")
    monkeypatch.setattr(build, "OPENED", tmp_path / "opened.json")
    for name in build.OPEN_SETS + build.CLOSED_SETS:
        pd.DataFrame({"masked": ["text"], "label": [1]}).to_parquet(tmp_path / f"set_{name}.parquet")
    return tmp_path


# ── Masking ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("text, gone", [
    ("Dear Zanele Okonkwo, your parcel is waiting", ["Zanele", "Okonkwo"]),
    ("Regards, Alice Vandermeer.", ["Alice", "Vandermeer"]),
    ("Write to someone@example.com today", ["someone", "example"]),
    ("Pay $450 at https://login.example.com/a?b=c now", ["450", "example", "login"]),
    ("Open hxxps://login.example[.]com/a now", ["login", "example"]),
    ("See _www.example.net_ or xhttp://a.example/b or shop.example/page", ["example", "page"]),
    ("Hello [Your Name], see <<link>> or {FirstName}", ["Your Name", "link", "FirstName"]),
    ("Sent to redacted@redacted.com and phishing@pot", ["redacted", "phishing"]),
])
def test_personal_details_and_links_are_masked(text, gone):
    masked = build.mask_email(text)
    assert MASK in masked
    assert not [word for word in gone if word in masked]


def test_ordinary_words_after_a_greeting_stay():
    masked = build.mask_email("Dear Customer, please read the notice")
    assert masked == "Dear Customer, please read the notice"


def test_long_emails_are_cut_the_same_way():
    assert len(build.mask_email("word " * 9000)) <= build.KEEP_CHARS


# ── Reading ──────────────────────────────────────────────────────────────────
def test_attachments_are_not_read_and_html_is_only_used_without_plain_text():
    raw = (b"Subject: Hello\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=X\n\n"
           b"--X\nContent-Type: text/plain\n\none two three four five six\n"
           b"--X\nContent-Type: text/html\n\n<p>from the page</p>\n"
           b"--X\nContent-Type: text/plain; name=a.txt\n"
           b"Content-Disposition: attachment; filename=a.txt\n\nfrom the attachment\n--X--\n")
    text = build.email_text(raw)
    assert "Hello" in text and "one two three" in text
    assert "page" not in text and "attachment" not in text


def test_the_recipient_is_taken_out_in_any_letter_case():
    raw = (b"To: Zanele Okonkwo <z.okonkwo@uni.example.edu>\nSubject: Hi\n\n"
           b"ZANELE, okonkwo and mail.uni.example.edu please read this account notice")
    text = build.without_recipient(raw, build.email_text(raw), {"please", "account"})
    assert not [word for word in ("zanele", "okonkwo", "uni.example") if word in text.lower()]
    assert "please read this account notice" in text


def test_everyday_words_in_an_address_stay():
    raw = b"To: account@example.com\nSubject: Hi\n\nyour account is due"
    assert "your account is due" in build.without_recipient(raw, build.email_text(raw), {"account"})


@pytest.mark.parametrize("text", ["JOSE", "Dear jose,", "jNazario2", "x@monkey.org"])
def test_the_collector_is_taken_out(text):
    left = build._COLLECTOR.sub(" ", text).lower()
    assert "jose" not in left and "nazario" not in left and "monkey" not in left


def test_style_code_is_not_kept_as_words():
    raw = b"Subject: Hi\nContent-Type: text/html\n\n<p>Your account</p><style>.a{color:red}"
    assert "color" not in build.email_text(raw)


def test_unknown_character_sets_do_not_stop_the_reading():
    raw = b"Subject: =?x-unknown?q?a?=\nContent-Type: text/plain; charset=x-none\n\nplain words here"
    assert "plain words here" in build.email_text(raw)


def test_mbox_is_split_and_its_own_message_is_left_out():
    raw = (b"From MAILER-DAEMON Mon Jan 01 00:00:00 2024\nSubject: DON'T DELETE THIS MESSAGE -- "
           b"FOLDER INTERNAL DATA\n\nx\n"
           b"From caf\xe9@example.com Mon Jan 01 00:00:00 2024\nSubject: a\n\nFrom here on, text\n"
           b"\nFrom b@example.com Mon Jan 01 00:00:00 2024\nSubject: b\n\ny\n")
    assert len(build.split_mbox(raw)) == 2


def test_files_given_by_checksum_get_the_listed_link(monkeypatch):
    listing = {"entries": [{"checksum": "md5:aa", "links": {"content": "https://host/one"}},
                           {"checksum": "md5:bb", "links": {"content": "https://host/two"}}]}
    monkeypatch.setattr(build.urllib.request, "urlopen",
                        lambda *_, **__: io.BytesIO(json.dumps(listing).encode()))
    page = "https://zenodo.org/records/1"
    assert build._links(page, {"a.csv": "md5:bb"}) == {"a.csv": "https://host/two"}
    with pytest.raises(SystemExit, match="Not in the record"):
        build._links(page, {"a.csv": "md5:cc"})


# ── Near-copies and sets ─────────────────────────────────────────────────────
def test_reworded_copies_share_a_group():
    texts = pd.Series(["your account was locked please confirm your details on the page today",
                       "your account was locked please confirm your details on the page now",
                       "the quarterly meeting moves to the large room on the second floor"])
    groups = similar_groups(texts)
    assert groups[0] == groups[1] != groups[2]


def rows_for_split():
    rows = pd.DataFrame({"group": np.repeat(np.arange(400), 2), "label": 1, "real": True,
                         "source": "nazario", "role": "main", "year": 2010, "kind": "phishing"})
    rows["removed"] = [f"text {group} {copy}" for group, copy in
                       zip(rows.group, np.tile([0, 1], 400))]
    rows.loc[rows.group == 0, "label"] = [0, 1]                      # both labels
    rows.loc[rows.group == 1, "year"] = 2025                         # new phishing
    rows.loc[rows.group == 2, "year"] = [2010, 2025]                 # new copy of an old one
    rows.loc[800] = [3, 1, True, "phishplens", "phishplens", 2024, "phishing", "text 3 9"]
    return rows


def test_no_group_is_in_two_sets_or_in_a_held_out_source():
    counts = {}
    rows = build.split(rows_for_split(), counts)
    assert rows.groupby("group").set.nunique().max() == 1
    assert counts["groups_with_both_labels_removed"] == 1
    assert counts["groups_also_in_a_held_out_source_removed_from_training"] == 1
    assert 0 not in set(rows.group)
    assert list(rows.set[rows.group == 3]) == ["phishplens"]
    assert not rows.duplicated(["source", "label", "group"]).any()
    assert set(rows.set) == {"train", "tune", "validation", "test", "phishplens"}


def test_only_phishing_first_seen_late_is_kept_for_the_test():
    rows = build.split(rows_for_split(), {})
    assert list(rows.set[rows.group == 1]) == ["test"]
    old = rows_for_split()
    old = old[~old.group.eq(2) | old.year.eq(2010)]
    assert list(rows.set[rows.group == 2]) == list(
        build.split(old, {}).query("group == 2").set)


# ── Closed sets ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize("name", build.CLOSED_SETS)
def test_closed_sets_need_frozen_choices_and_open_once(folder, name):
    with pytest.raises(SystemExit, match="closed until"):
        build.load(name)
    assert not build.OPENED.exists()
    build.FROZEN.write_text("{}")
    assert len(build.load(name)) == 1
    assert json.loads(build.OPENED.read_text())[name]["frozen_choices_sha256"]
    with pytest.raises(SystemExit, match="already used"):
        build.load(name)


def test_open_sets_load_freely_and_unknown_names_do_not(folder):
    for name in build.OPEN_SETS:
        assert len(build.load(name)) == 1
    with pytest.raises(SystemExit, match="no set called"):
        build.load("../train")


# ── Shortcuts and the gate ───────────────────────────────────────────────────
def frame(texts, labels, source="a"):
    return pd.DataFrame({"view": texts, "label": labels, "source": source})


def test_the_plain_form_keeps_letters_only():
    words = shortcuts.plain(f"Dear {MASK}, PAY: now!! " + "word " * 100).split()
    assert words[:3] == ["dear", "pay", "now"] and len(words) == shortcuts.PLAIN_WORDS


def test_length_matching_leaves_equal_numbers_at_every_length():
    train = frame(["w " * 5] * 6 + ["w " * 40] * 2 + ["w " * 5] * 2 + ["w " * 40] * 9,
                  [1] * 8 + [0] * 11)
    matched, _ = shortcuts.match_length(train, train)
    sizes = matched.groupby([matched.view.str.len(), "label"]).size()
    assert (sizes == 2).all() and len(sizes) == 4


def test_a_source_with_one_label_gives_the_label_away():
    train = pd.concat([frame(["x"] * 3, 1, "a"), frame(["x"] * 3, 0, "b")])
    assert list(shortcuts.source_gives_label(train, train)) == [1, 1, 1, 0, 0, 0]


def test_the_gate_needs_real_ordinary_email_and_two_unseen_sources():
    clean = {"1": {"result": "below the limit", "stopped_by": []}}
    both = {"a / real / ordinary / en": 10, "a / real / phishing / en": 10}
    made_up = {"a / made up / ordinary / en": 10, "a / real / phishing / en": 10}
    sets = {"train": both, "phishplens": both, "aigped": both}
    assert shortcuts.gate(clean, sets)["passed"]
    assert not shortcuts.gate(clean, {**sets, "train": made_up})["passed"]
    assert not shortcuts.gate(clean, {**sets, "aigped": made_up})["passed"]
    stopped = {"1": {"result": "stopped", "stopped_by": ["length"]}}
    assert not shortcuts.gate(stopped, sets)["passed"]


def test_the_committed_records_hold_no_email_text_and_agree():
    dataset = json.loads(build.RESULTS.read_text())
    check = json.loads(shortcuts.RESULTS.read_text())
    assert check["gate"]["limit"] == 0.90
    assert check["gate"]["passed"] is (not check["gate"]["reasons"])
    for name in build.OPEN_SETS:
        assert check["dataset_files_sha256"][name] == dataset["prepared_files_sha256"][name]
    assert MASK not in build.RESULTS.read_text() + shortcuts.RESULTS.read_text()
    licences = json.loads(build.LICENCES.read_text())
    assert dataset["licences"] == licences["sources"]
    used = {row["name"] for row in dataset["licences"] if row["decision"] == "use"}
    assert used == set(build.SOURCES)
