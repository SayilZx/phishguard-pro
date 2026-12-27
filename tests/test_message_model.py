"""
Training and measuring the message model: the shortcut gate, sets that open once,
the fixed pass mark and the approval record.

The machine-learning packages are stand-ins in this suite, so the run from start to
end uses its own process, a tiny untrained network and invented messages.
"""

import copy
import json
import subprocess
import sys

import numpy as np
import pandas as pd
import pytest

from backend.nlp_engine.approval import NotApproved, approve_message_model
from backend.nlp_engine.message_masking import masking_checksum
from scripts import build_message_dataset as dataset
from scripts import evaluate_message_model as evaluate
from scripts import train_message_model as train


@pytest.fixture
def paths(tmp_path):
    """The layout of the real run, in an empty folder."""
    real = train.Paths(data=tmp_path, dataset=tmp_path / "dataset.json", gate=tmp_path / "gate.json", model=tmp_path / "model",
                       baseline=tmp_path / "baseline", choices=tmp_path / "choices.json",
                       opened=tmp_path / "opened.json", results=tmp_path / "results.json",
                       approval=tmp_path / "approval.json")
    for name in (*dataset.OPEN_SETS, *dataset.CLOSED_SETS):
        pd.DataFrame({"masked": [f"hello {dataset.MASK} there {name}"], "label": [0], "real": [True],
                      "kind": ["ordinary"], "language": ["en"], "source": ["s"], "year": [2024],
                      "group": [1]}).to_parquet(tmp_path / f"set_{name}.parquet")
    return real


def pass_gate(paths, **changes):
    checked = train.data_checksums(paths)
    paths.dataset.write_text(json.dumps({"settings": {"masking_sha256": masking_checksum()}}))
    paths.gate.write_text(json.dumps(
        {"gate": {"passed": True}, "dataset_files_sha256": checked, **changes}))


# ── Gate and sets ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("content", [None, "", "[]", "{}", '{"gate": {"passed": false}}',
                                     '{"gate": {"passed": "true"}}', '{"gate": {"passed": 1}}'])
def test_real_data_needs_a_passed_gate(paths, content):
    if content is not None:
        paths.gate.write_text(content)
    for step in (train.train_all, evaluate.choose, evaluate.test):
        with pytest.raises(SystemExit, match="Stopped"):
            step(paths)
    assert not paths.model.exists() and not paths.opened.exists()


def test_the_gate_belongs_to_the_prepared_files(paths):
    pass_gate(paths)
    train.require_gate(paths)
    pass_gate(paths, dataset_files_sha256={})
    with pytest.raises(SystemExit, match="other prepared messages"):
        train.require_gate(paths)


@pytest.mark.parametrize("content", [None, "{}", '{"settings": {"masking_sha256": "0"}}'])
def test_messages_masked_in_another_way_are_refused(paths, content):
    pass_gate(paths)
    paths.dataset.unlink() if content is None else paths.dataset.write_text(content)
    with pytest.raises(SystemExit, match="masked"):
        train.train_all(paths)


@pytest.mark.parametrize("folder", ["model", "baseline"])
def test_an_existing_model_is_never_replaced(paths, folder):
    pass_gate(paths)
    getattr(paths, folder).mkdir()
    with pytest.raises(SystemExit, match="never replaced"):
        train.train_all(paths)


def test_closed_sets_open_once_and_only_after_the_choices(paths):
    before = dataset.RAW_DIR, dataset.FROZEN, dataset.OPENED
    with pytest.raises(SystemExit, match="closed"):
        train.load_set(paths, "phishplens")
    paths.choices.write_text("{}")
    assert list(train.load_set(paths, "phishplens").text) == ["hello there phishplens"]
    with pytest.raises(SystemExit, match="already used"):
        train.load_set(paths, "phishplens")
    assert (dataset.RAW_DIR, dataset.FROZEN, dataset.OPENED) == before


def test_no_closed_set_opens_before_the_choices_are_frozen(paths):
    pass_gate(paths)
    with pytest.raises(SystemExit, match="frozen"):
        evaluate.test(paths)
    assert not paths.opened.exists()


def test_a_sample_stays_outside_the_project_and_holds_no_real_mail(tmp_path, paths):
    with pytest.raises(SystemExit, match="outside"):
        train.sample_paths(train.PROJECT_ROOT / "data")
    with pytest.raises(SystemExit, match="invented"):
        train.load_set(train.sample_paths(tmp_path), "train")
    with pytest.raises(SystemExit, match="never writes"):
        evaluate.write_approval(train.sample_paths(tmp_path), {}, {"passed": True})


# ── Cut-offs and pass mark ───────────────────────────────────────────────────
def test_the_strictest_source_sets_the_cut_off():
    rows = pd.DataFrame({"label": 0, "source": ["easy"] * 1000 + ["hard"] * 300 + ["small"] * 5})
    scores = np.r_[np.linspace(0, .2, 1000), np.linspace(0, .8, 300), np.full(5, .99)]
    edge = evaluate.strictest_cut_off(rows, scores, 0.03)
    assert 0.75 < edge < 0.8
    assert (scores[1000:1300] >= edge).mean() <= 0.03


def test_unsorted_mail_is_no_false_alarm():
    found = evaluate.measure(np.array([1, 0, -1, -1]), np.array([.9, .1, .9, .1]), {"medium": .5})
    assert found["medium"]["false_alarms"]["of"] == 1
    assert found["medium"]["spam_or_unsorted_flagged"]["flagged"] == 1
    assert found["auc"]["auc"] == 1


def entry(caught=.80, alarms=.04, high=.005):
    def scorer(caught, alarms, high):
        return {"medium": {"phishing_caught": {"share": caught}, "false_alarms": {"share": alarms}},
                "high": {"phishing_caught": {"share": .5}, "false_alarms": {"share": high}}}
    return {"distilbert": scorer(caught, alarms, high), "tfidf_logistic": scorer(.6, .04, .01),
            "keyword_score": scorer(.3, .05, .01)}


def parts(every=None, english=None):
    """One source, or all of them together: its real mail and the English part of it."""
    return dict(zip(evaluate.PARTS, (every or entry(), english or entry())))


def test_the_pass_mark_itself_passes():
    good = {"one": parts(entry(.75, .05, .01), entry(.75, .05, .01)), "two": parts()}
    assert evaluate.judge(good, parts())["passed"] is True


@pytest.mark.parametrize("bad", [entry(caught=.749), entry(alarms=.051), entry(high=.011)])
def test_every_source_must_reach_every_limit_in_both_parts(bad):
    for source in (parts(every=bad), parts(english=bad)):
        assert evaluate.judge({"one": parts(), "two": source}, parts())["passed"] is False


def test_it_must_beat_both_baselines_on_every_source():
    for name in evaluate.BASELINES:
        equal = entry()
        equal[name] = copy.deepcopy(equal["distilbert"])
        for source in (parts(every=equal), parts(english=equal)):
            assert evaluate.judge({"one": parts(), "two": source}, parts())["passed"] is False
            assert evaluate.judge({"one": parts(), "two": parts()}, source)["passed"] is False


def test_one_unseen_source_or_one_rate_is_not_enough():
    assert evaluate.judge({"one": parts()}, parts())["passed"] is False
    assert evaluate.judge({}, {})["passed"] is False
    no_english = {evaluate.PARTS[0]: entry()}
    assert evaluate.judge({"one": parts(), "two": no_english}, parts())["passed"] is False
    only_phishing = entry()
    for scorer in only_phishing.values():
        for level in scorer.values():
            del level["false_alarms"]
    half = parts(only_phishing, only_phishing)
    assert evaluate.judge({"one": half, "two": half}, half)["passed"] is False
    assert evaluate.judge({"one": half, "two": parts()}, parts())["passed"] is True


# ── Approval ─────────────────────────────────────────────────────────────────
CHOICES = {"files_sha256": {"model.safetensors": "0"}, "max_tokens": 256,
           "training": {"settings": {"text": train.TEXT_PREPARATION, "masking_sha256": "0"}},
           "cut_offs": {"distilbert": {"medium": 0.5, "high": 0.9}}}


@pytest.mark.parametrize("gate, passed, approved", [(True, True, True), (False, True, False),
                                                    (True, False, False)])
def test_approval_needs_the_gate_and_every_condition(paths, gate, passed, approved):
    pass_gate(paths, gate={"passed": gate})
    evaluate.write_approval(paths, CHOICES, {"passed": passed, "conditions": {"one": passed}})
    record = json.loads(paths.approval.read_text())
    assert record["approved"] is approved
    if not approved:
        with pytest.raises(NotApproved, match="does not approve"):
            approve_message_model(paths.model, paths.approval)


def test_the_app_warns_high_from_the_same_score_on():
    cutoffs = evaluate.app_cut_offs({"medium": 0.5, "high": 0.9})
    assert cutoffs.convert(0.9) > 0.70 >= cutoffs.convert(np.nextafter(0.9, 0))
    with pytest.raises(ValueError):
        evaluate.app_cut_offs({"medium": 0.5, "high": 1.0000000000000002})


# ── From start to end ────────────────────────────────────────────────────────
RUN = '''
import json, sys
from pathlib import Path
try:
    import torch
    from transformers import AutoTokenizer, DistilBertConfig, DistilBertForSequenceClassification
except ImportError:
    sys.exit(77)
import pandas as pd
from scripts import build_message_dataset as dataset
from scripts import evaluate_message_model as evaluate, train_message_model as train

folder = Path(sys.argv[1])
if not (train.BASE_MODEL / "tokenizer.json").exists():
    sys.exit(77)
torch.manual_seed(0)
base = folder / "base"
AutoTokenizer.from_pretrained(str(train.BASE_MODEL), local_files_only=True).save_pretrained(base)
DistilBertForSequenceClassification(DistilBertConfig(
    dim=32, hidden_dim=64, n_layers=1, n_heads=2)).save_pretrained(base, safe_serialization=True)
train.BASE_MODEL, train.LEARNING_RATE = base, 5e-3
train.pick_device = evaluate.pick_device = lambda: "cpu"

words = "alpha bravo carol delta early fancy green hotel".split()
for number, name in enumerate((*dataset.OPEN_SETS, *dataset.CLOSED_SETS)):
    # One ordinary message in 16 sounds like phishing, so the two cut-offs differ
    rows = [(f"{'password now' if i % 2 or i % 32 == 0 else 'lunch later'} {words[i % 8]} "
             f"{words[i // 8 % 8]} {words[i // 64]} item", i % 2, number * 1000 + i) for i in range(400)]
    pd.DataFrame(rows, columns=["masked", "label", "group"]).assign(
        real=False, kind="made", language="en", source="sample", year=2026).to_parquet(
        folder / f"set_{name}.parquet")

paths = train.sample_paths(folder)
train.train_all(paths, epochs=1)
evaluate.choose(paths)
assert evaluate.test(paths)["passed"] is False       # invented mail never passes
results = json.loads(paths.results.read_text())
assert set(results["sets"]) == set(dataset.CLOSED_SETS)
assert results["sets"]["test"]["parts"]["all"]["distilbert"]["auc"]["auc"] > 0.9
assert not list(folder.glob("*approv*"))
for step in (evaluate.choose, evaluate.test, train.train_all):
    try:
        step(paths)
    except SystemExit:
        continue
    raise AssertionError("A step ran twice")

# The evaluator's own record, for the app.  Gate and verdict are forged, all in this folder.
from dataclasses import replace
from backend.nlp_engine import distilbert_classifier as app
from backend.nlp_engine.approval import approve_message_model
forged = replace(paths, gate=folder / "forged_gate.json", approval=folder / "forged_record.json")
forged.gate.write_text('{"gate": {"passed": true}}')
choices = json.loads(paths.choices.read_text())
evaluate.write_approval(forged, choices, {"passed": True, "conditions": {}})
approval = approve_message_model(paths.model, forged.approval)
assert approval.prepare is train.masked_and_removed and approval.max_tokens == train.MAX_TOKENS
app.settings.DISTILBERT_MODEL_PATH = paths.model
classifier = app.DistilBertClassifier(forged.approval)
assert classifier.is_loaded and classifier.cutoffs == approval.cutoffs

message = "Dear Anna, password now alpha bravo: https://pay.example.com/x 4471 item" + " delta" * 400
score = evaluate.scorers(paths)["distilbert"]
for text, shortened in ((message, True), (message[:60], False)):
    found = classifier.predict(text)
    [expected] = score([train.remove_masks(dataset.mask_email(text))])
    assert found["mode"] == "neural" and found["shortened"] is shortened
    assert abs(found["probability"] - expected) < 1e-5
assert classifier.predict("https://example.com/a")["mode"] == "no_text"

# Any other preparation or masking, or no approval, keeps it off
record = json.loads(forged.approval.read_text())
for change in ({"text_preparation": "another"}, {"masking_sha256": "0"}, {"approved": False}):
    forged.approval.write_text(json.dumps({**record, **change}))
    assert not app.DistilBertClassifier(forged.approval).is_loaded
'''


def test_the_whole_run_and_the_record_it_writes_for_the_app(tmp_path):
    done = subprocess.run([sys.executable, "-c", RUN, str(tmp_path)], cwd=train.PROJECT_ROOT,
                          capture_output=True, text=True, timeout=300)
    if done.returncode == 77:
        pytest.skip("torch, transformers or the base model is not installed.")
    assert done.returncode == 0, done.stderr[-2000:]
