"""
The approval records: a message model or sentence encoder that is not approved,
file by file, stays off.  The model packages are stand-ins.
"""

import json
import sys
import types

import numpy as np
import pytest

from backend.nlp_engine import approval
from backend.nlp_engine.approval import NotApproved, file_checksum
from backend.nlp_engine.message_masking import masking_checksum


@pytest.fixture
def folder(tmp_path):
    path = tmp_path / "model"
    (path / "1_Pooling").mkdir(parents=True)
    (path / "config.json").write_text("{}")
    (path / "model.safetensors").write_bytes(b"weights")
    (path / "1_Pooling" / "config.json").write_text('{"a": 1}')
    return path


def checksums(folder):
    return {path.relative_to(folder).as_posix(): file_checksum(path)
            for path in folder.rglob("*") if path.is_file()}


@pytest.fixture
def write_record(tmp_path, folder):
    path = tmp_path / "record.json"

    def write(**changes):
        record = {"approved": True, "version": "1.0", "files_sha256": checksums(folder),
                  "risk_cutoffs": {"medium": 0.5, "high": 0.9}, "text_preparation": "clean_text",
                  "max_tokens": 256, "note": "other keys are allowed"}
        record.update(changes)
        path.write_text(json.dumps({key: value for key, value in record.items() if value != "DROP"}))
        return path

    return write


def test_approved_model(folder, write_record):
    result = approval.approve_message_model(folder, write_record())
    assert result.version == "1.0" and result.cutoffs == (0.5, 0.9) and result.max_tokens == 256


@pytest.mark.parametrize("changes", [
    {"approved": False}, {"approved": "true"}, {"approved": 1}, {"approved": "DROP"},
    {"version": "DROP"}, {"version": 1}, {"files_sha256": {}}, {"files_sha256": "DROP"},
    {"files_sha256": ["config.json"]}, {"risk_cutoffs": "DROP"},
    {"risk_cutoffs": {"medium": 0.9, "high": 0.5}}, {"risk_cutoffs": {"medium": "0.5", "high": "0.9"}},
    {"text_preparation": "unknown"},
    {"text_preparation": "masked_and_removed"},           # without the checksum of the masking
    {"text_preparation": "masked_and_removed", "masking_sha256": "0"},
    {"text_preparation": "DROP"}, {"text_preparation": ["clean_text"]},
    {"max_tokens": 1024}, {"max_tokens": "256"}, {"max_tokens": "DROP"},
], ids=str)
def test_unusable_record(folder, write_record, changes):
    with pytest.raises(NotApproved):
        approval.approve_message_model(folder, write_record(**changes))


def test_missing_or_damaged_record(folder, tmp_path):
    record = tmp_path / "none.json"
    with pytest.raises(NotApproved):
        approval.approve_message_model(folder, record)
    for text in ("", "[]", "{", "null"):
        record.write_text(text)
        with pytest.raises(NotApproved):
            approval.approve_message_model(folder, record)


@pytest.mark.parametrize("change", [
    lambda folder: (folder / "model.safetensors").write_bytes(b"weightS"),
    lambda folder: (folder / "1_Pooling" / "config.json").write_text("{}"),
    lambda folder: (folder / "config.json").unlink(),
    lambda folder: (folder / "extra.json").write_text("{}"),
    lambda folder: (folder / ".hidden").write_text(""),
    lambda folder: (folder / "pytorch_model.bin").write_bytes(b"pickle"),
    lambda folder: (folder / "1_Pooling" / "code.py").write_text(""),
    lambda folder: (folder / "link.json").symlink_to(folder / "config.json"),
], ids=["weights", "subfolder", "missing", "extra", "hidden", "pickle", "code", "link"])
def test_changed_folder(folder, write_record, change):
    record = write_record()
    change(folder)
    with pytest.raises(NotApproved):
        approval.approve_message_model(folder, record)


@pytest.mark.parametrize("name", ["pytorch_model.bin", "model.pt", "model.pkl", "modeling.py", "model.h5"])
def test_listed_file_of_an_unsafe_kind(folder, write_record, name):
    (folder / name).write_bytes(b"x")
    with pytest.raises(NotApproved, match="accepted kind"):
        approval.approve_message_model(folder, write_record())


@pytest.mark.parametrize("name", ["../secret.json", "/etc/x.json", "a/../config.json", "a\\b.json"])
def test_names_outside_the_folder(folder, name):
    with pytest.raises(NotApproved, match="file name"):
        approval.check_model_folder(folder, {**checksums(folder), name: "0"})


def test_weights_must_be_safetensors(folder):
    (folder / "model.safetensors").unlink()
    with pytest.raises(NotApproved, match="safetensors"):
        approval.check_model_folder(folder, checksums(folder))


# --- The classifier --------------------------------------------------------------

class FakeTensor(list):
    def __getitem__(self, key):
        return self if isinstance(key, int) else types.SimpleNamespace(item=lambda: 0.83)


@pytest.fixture
def fake_packages(folder, monkeypatch):
    """Stand-ins that remember the bytes and texts they were given."""
    (folder / "tokenizer.json").write_text("words")
    seen = types.SimpleNamespace(texts=[], built=[], labels={0: "legitimate", 1: "phishing"}, runs=0)

    class Model:
        def __init__(self, config):
            self.config = config

        def load_state_dict(self, weights, strict):
            seen.built.append((weights, strict))

        def eval(self):
            pass

        def __call__(self, **inputs):
            seen.runs += 1
            return types.SimpleNamespace(logits=None)

    class Tokenizer:
        @classmethod
        def from_str(cls, text):
            assert text == "words"
            return cls()

        def no_padding(self):
            pass

        def enable_truncation(self, limit):
            self.limit = limit

        def encode(self, text):
            seen.texts.append(text)
            return types.SimpleNamespace(ids=text.split()[:self.limit])

    def module(name, **content):
        made = types.ModuleType(name)
        vars(made).update(content)
        monkeypatch.setitem(sys.modules, name, made)

    module("transformers", DistilBertForSequenceClassification=Model, DistilBertConfig=types.SimpleNamespace(
        from_dict=lambda values: types.SimpleNamespace(id2label=seen.labels)))
    module("tokenizers", Tokenizer=Tokenizer)
    module("safetensors")
    module("safetensors.torch", load=lambda content: content)
    for name, value in (("softmax", lambda logits, dim: FakeTensor([[0.17, 0.83]])),
                        ("tensor", lambda values: values), ("ones", lambda *size, dtype: None),
                        ("long", None)):
        monkeypatch.setattr(sys.modules["torch"], name, value, raising=False)
    return seen


def load_classifier(folder, record, monkeypatch):
    from backend.nlp_engine import distilbert_classifier as module

    monkeypatch.setattr(module.settings, "DISTILBERT_MODEL_PATH", folder)
    return module.DistilBertClassifier(record)


def test_classifier_is_built_from_the_checked_bytes(folder, write_record, monkeypatch, fake_packages):
    from backend.nlp_engine import distilbert_classifier as module

    def swap_after_the_check(*arguments):
        result = approval.approve_message_model(*arguments)
        (folder / "model.safetensors").write_bytes(b"swapped")
        return result

    monkeypatch.setattr(module, "approve_message_model", swap_after_the_check)
    classifier = load_classifier(folder, write_record(), monkeypatch)
    assert classifier.is_loaded and classifier.version == "1.0" and classifier.cutoffs == (0.5, 0.9)
    assert fake_packages.built == [(b"weights", True)]
    assert classifier._approval.contents == {}          # not kept in memory twice


def test_message_is_read_once(folder, write_record, monkeypatch, fake_packages):
    classifier = load_classifier(folder, write_record(max_tokens=8), monkeypatch)
    result = classifier.predict_with_cues("<b>Your account</b> is suspended")
    assert fake_packages.runs == 1
    assert fake_packages.texts == ["Your account is suspended"]
    assert (result["mode"], result["probability"], result["shortened"]) == ("neural", 0.83, False)
    assert result["cue_keywords_found"]["URGENCY"] == ["suspended"]
    assert classifier.predict_with_cues("word " * 30)["shortened"] is True


def test_masked_model_reads_masked_text(folder, write_record, monkeypatch, fake_packages):
    classifier = load_classifier(folder, write_record(
        text_preparation="masked_and_removed", masking_sha256=masking_checksum()), monkeypatch)
    assert classifier.predict("Please ask Anna, see https://example.com/1 soon")["mode"] == "neural"
    assert fake_packages.texts == ["Please ask , see soon"]
    # Nothing left to judge is not a calm result
    assert classifier.predict("https://example.com/1")["mode"] == "no_text"
    # Numbers are masked, so few words are left although much was not read
    assert classifier.predict("hello " + "12 " * 9000)["shortened"] is True


def test_folder_that_is_a_link_is_refused(folder, tmp_path, write_record):
    link = tmp_path / "link"
    link.symlink_to(folder, target_is_directory=True)
    with pytest.raises(NotApproved, match="symbolic link"):
        approval.approve_message_model(link, write_record())


@pytest.mark.parametrize("labels", [
    {0: "LABEL_0", 1: "LABEL_1"}, {0: "phishing", 1: "phishing link"},
    {0: "legitimate", 1: "phishing", 2: "spam"},
])
def test_unclear_labels_keep_the_model_off(folder, write_record, monkeypatch, fake_packages, labels):
    fake_packages.labels = labels
    assert not load_classifier(folder, write_record(), monkeypatch).is_loaded


@pytest.mark.parametrize("changes", [{"approved": False}, {"files_sha256": {"config.json": "0"}}])
def test_unapproved_model_is_never_opened(folder, write_record, monkeypatch, fake_packages, changes):
    classifier = load_classifier(folder, write_record(**changes), monkeypatch)
    assert classifier.mode == "keyword_baseline" and not classifier.is_loaded
    assert classifier.cutoffs is None and classifier.version is None
    assert not fake_packages.built


def test_missing_package_keeps_the_model_off(folder, write_record, monkeypatch):
    assert not load_classifier(folder, write_record(), monkeypatch).is_loaded


# --- Encoder and attack stories ----------------------------------------------------

STORIES = [
    ("invoice", "attack", "aaa"), ("invoice", "lookalike", "aab"), ("job", "attack", "ccc"),
]


class LetterEncoder:
    """Encodes a text as its counts of the letters a, b and c."""

    is_loaded = True

    def encode(self, text, **options):
        return np.array([text.count(letter) for letter in "abc"], dtype=np.float32)

    def encode_batch(self, texts):
        return np.stack([self.encode(text) for text in texts])


@pytest.fixture
def make_stories(tmp_path):
    from backend.nlp_engine.attack_stories import AttackStories

    def make(stories=STORIES, encoder=None, library=None, chosen=None, **changes):
        path, record_path = tmp_path / "stories.json", tmp_path / "stories_record.json"
        path.write_text(json.dumps({"stories": [
            {"id": str(number), "family": family, "kind": kind, "invented": True, "text": text}
            for number, (family, kind, text) in enumerate(stories)]}))
        record = {"enabled": True, "version": "1.0",
                  "checksums": {"library": library or file_checksum(path)},
                  "chosen": {"method": "nearest", "nearest": 1, "cut_off": 0.1,
                             "cut_off_real_mail": 0.8, **(chosen or {})}, **changes}
        record_path.write_text(json.dumps(record))
        return AttackStories(encoder or LetterEncoder(), path, record_path)

    return make


@pytest.mark.parametrize("text, is_match, family", [
    ("cccc", True, "job"), ("aaaa", True, "invoice"), ("aab", True, "invoice"),
    ("ab", False, "invoice"),                # below the cut-off
])
def test_closest_story(make_stories, text, is_match, family):
    match = make_stories().compare(text)
    assert match.is_match is is_match and match.family == family


def test_relative_method_subtracts_the_genuine_lookalikes(make_stories):
    stories = make_stories(chosen={"method": "relative", "cut_off_real_mail": 0.05})
    assert stories.compare("aaaa").is_match and stories.compare("cccc").is_match
    assert not stories.compare("aab").is_match


def test_closeness_is_the_mean_of_the_nearest_stories(make_stories):
    assert make_stories().compare("aaaa").closeness == pytest.approx(1.0)
    assert make_stories(chosen={"nearest": 2}).compare("aaaa").closeness == pytest.approx(0.5)


def test_text_that_cannot_be_encoded_gives_no_result(make_stories):
    assert make_stories().compare("xyz") is None


@pytest.mark.parametrize("changes", [
    {"enabled": False}, {"enabled": "true"}, {"library": "0"}, {"version": None}, {"checksums": None},
    {"chosen": {"cut_off_real_mail": None}}, {"chosen": {"cut_off_real_mail": 1.0}},
    {"chosen": {"cut_off_real_mail": "0.8"}}, {"chosen": {"method": "other"}}, {"chosen": {"nearest": 0}},
    {"stories": [("unknown", "attack", "a"), ("invoice", "lookalike", "b")]},
    {"stories": [("invoice", "attack", "a")]}, {"stories": STORIES + [("delivery", "attack", "x")]},
    {"encoder": types.SimpleNamespace(is_loaded=False)},
], ids=str)
def test_stories_stay_off(make_stories, changes):
    with pytest.raises(NotApproved):
        make_stories(**changes)


@pytest.fixture
def fake_sentence_transformers(monkeypatch):
    module = types.ModuleType("sentence_transformers")
    module.calls = []

    def load(path, **options):
        module.calls.append((path, options))
        return object()

    module.SentenceTransformer = load
    monkeypatch.setitem(sys.modules, "sentence_transformers", module)
    return module


def test_encoder_loads_only_listed_local_files(folder, tmp_path, fake_sentence_transformers):
    from backend.nlp_engine.sentence_encoder import SentenceEncoder

    record = tmp_path / "record.json"

    def write(enabled):
        record.write_text(json.dumps({"enabled": enabled, "chosen": {}, "checksums": {
            "encoder_files": {**checksums(folder), ".cache/notes.lock": "0"}}}))

    assert not SentenceEncoder(folder, record).is_loaded
    write(enabled=False)
    assert not SentenceEncoder(folder, record).is_loaded
    assert not fake_sentence_transformers.calls
    write(enabled=True)
    (folder / ".cache").mkdir()
    (folder / ".cache" / "notes.lock").write_text("")       # left by the download, never loaded
    assert SentenceEncoder(folder, record).is_loaded
    [(path, options)] = fake_sentence_transformers.calls
    assert path == str(folder)
    assert options["local_files_only"] is True and options["trust_remote_code"] is False
    assert options["model_kwargs"] == {"use_safetensors": True}

    (folder / "model.safetensors").write_bytes(b"other")
    assert not SentenceEncoder(folder, record).is_loaded
    assert len(fake_sentence_transformers.calls) == 1


# --- This repository -----------------------------------------------------------------

def test_committed_stories_record_is_read_and_keeps_them_off(tmp_path):
    """The real file.  Switched on without a cut-off from real mail, it is still refused."""
    record = json.loads(approval.STORIES_RECORD.read_text(encoding="utf-8"))
    if record["enabled"]:
        pytest.skip("The committed record turns the stories on.")
    with pytest.raises(NotApproved, match="does not turn"):
        approval.approve_stories(approval.STORIES_FILE, approval.STORIES_RECORD)
    with pytest.raises(NotApproved, match="does not turn"):
        approval.approve_encoder(approval.ENCODER_FOLDER, approval.STORIES_RECORD)

    changed = tmp_path / "record.json"
    changed.write_text(json.dumps({**record, "enabled": True}))
    with pytest.raises(NotApproved, match="real mail"):
        approval.approve_stories(approval.STORIES_FILE, changed)
    changed.write_text(json.dumps(
        {**record, "enabled": True, "chosen": {**record["chosen"], "cut_off_real_mail": 0.1}}))
    assert approval.approve_stories(approval.STORIES_FILE, changed) == (
        record["version"], record["chosen"]["method"], record["chosen"]["nearest"], 0.1)


def test_committed_message_record_is_complete():
    """If a record is committed and approves a model, its fields must be usable."""
    if not approval.MESSAGE_RECORD.exists():
        pytest.skip("No message model has been approved.")
    record = json.loads(approval.MESSAGE_RECORD.read_text(encoding="utf-8"))
    if record.get("approved") is True:
        with pytest.raises(NotApproved, match="folder does not exist"):
            approval.approve_message_model(approval.PROJECT_ROOT / "no-such-folder", approval.MESSAGE_RECORD)
