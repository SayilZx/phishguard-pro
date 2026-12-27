"""
The invented attack stories, the separate check messages and the rules that keep
the comparison off until it has helped on real mail.

The machine-learning packages are stand-ins in this suite, so the one test with
the real encoder runs in its own process and is skipped when it is not installed.
"""

import json
import re
import subprocess
import sys

import numpy as np
import pandas as pd
import pytest

from scripts import build_attack_stories as build
from scripts.message_pilot import interval, similar_groups

LIBRARY = build.read_messages(build.LIBRARY, "stories")
CHECK = build.read_messages(build.CHECK, "messages")
FAMILIES = {"job", "invoice", "boss", "code", "file", "delivery", "hr", "account"}


def test_every_family_has_attacks_and_lookalikes():
    assert LIBRARY.groupby(["family", "kind"]).size().to_dict() == {
        (family, kind): 8 for family in FAMILIES for kind in ("attack", "lookalike")}
    for part in ("validation", "test"):
        rows = CHECK[(CHECK.set == part) & (CHECK.family != "other")]
        assert set(rows.groupby("family").kind.nunique()) == {2}
        assert set(rows.family) == FAMILIES
    assert LIBRARY.id.is_unique and CHECK.id.is_unique


def test_check_messages_are_not_copies_of_library_stories():
    rows = pd.concat([LIBRARY.assign(set="library"), CHECK])
    rows["group"] = similar_groups(rows.text.str.lower())
    assert rows.group.is_unique


def test_only_reserved_domains_and_no_addresses_or_phone_numbers():
    for text in [*LIBRARY.text, *CHECK.text]:
        for name in re.findall(r"\b[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b", text):
            assert name.endswith(("example.com", "example.net", "example.org")), name
        assert "@" not in text
        assert not re.search(r"\+\d{6,}|\d{9,}", text)


def test_length_does_not_give_the_library_away():
    found = interval(LIBRARY.kind == "attack", -LIBRARY.text.str.len().to_numpy(), 50)
    assert 0.35 < found["auc"] < 0.65


def test_a_message_not_marked_as_invented_is_refused(tmp_path):
    path = tmp_path / "stories.json"
    path.write_text(json.dumps({"invented": True, "stories": [{"invented": False, "text": "x"}]}))
    with pytest.raises(SystemExit):
        build.read_messages(path, "stories")


# ── Scores ───────────────────────────────────────────────────────────────────
class LetterEncoder:
    """A vector of letter counts: enough to run the steps without the real encoder."""

    def encode(self, texts, **options):
        vectors = np.array([[text.lower().count(letter) + 0.01 for letter in "abcdefghijklmnop"]
                            for text in texts], dtype=np.float32)
        return vectors / np.linalg.norm(vectors, axis=1, keepdims=True)


def test_relative_score_takes_the_lookalikes_off():
    stories = build.Stories(LetterEncoder(), pd.DataFrame(
        {"text": ["aaaa", "bbbb"], "kind": ["attack", "lookalike"], "family": ["job", "job"]}))
    near_attack, near_lookalike = LetterEncoder().encode(["aaaa", "bbbb"])[:, None]
    assert stories.score(near_attack, "relative", 1)[0] > 0.9
    assert stories.score(near_lookalike, "relative", 1)[0] < -0.9
    assert stories.score(near_attack, "nearest", 1)[0] == pytest.approx(1, abs=1e-5)


@pytest.mark.parametrize("extra, alarms, helps", [(60, 0, True), (60, 30, False), (3, 0, False)])
def test_benefit_needs_new_catches_and_few_false_alarms(extra, alarms, helps):
    labels = np.repeat([1, 0], 1000)
    flags = np.zeros(2000, bool)
    flags[:extra] = flags[1000:1000 + alarms] = True
    assert build.benefit(labels, flags, np.zeros(2000, bool))["helps"] is helps
    # What the other check already finds is no benefit
    assert build.benefit(labels, flags, flags)["helps"] is False


# ── Saved record ─────────────────────────────────────────────────────────────
@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "RESULTS", tmp_path / "record.json")
    monkeypatch.setattr(build, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(build, "load_encoder", LetterEncoder)
    monkeypatch.setattr(build, "folder_checksums", lambda path: {"model.safetensors": "0"})
    return tmp_path


def test_the_test_part_opens_once_and_freezes_the_choices(folder):
    with pytest.raises(SystemExit):
        build.test()
    assert build.choose()["enabled"] is False
    build.test()
    for step in (build.test, build.choose):
        with pytest.raises(SystemExit, match="opened"):
            step()
    assert json.loads(build.RESULTS.read_text())["enabled"] is False


def test_changed_stories_need_a_new_choice(folder, monkeypatch):
    build.choose()
    monkeypatch.setattr(build, "folder_checksums", lambda path: {"model.safetensors": "1"})
    with pytest.raises(SystemExit, match="changed"):
        build.test()


def real_mail(real=True):
    count = 1200
    return pd.DataFrame({"text": ["a b c"] * count, "label": [0, 1] * (count // 2), "real": real,
                         "source": "s", "kind": "k", "group": range(count)})


@pytest.mark.parametrize("compared_with, enabled", [("message model", True), ("keyword score", False)])
def test_only_a_benefit_beside_the_message_model_switches_it_on(folder, monkeypatch, compared_with,
                                                                enabled):
    build.choose()
    monkeypatch.setattr(build, "load_set", lambda paths, name: real_mail())
    monkeypatch.setattr(build, "data_checksums", lambda paths: {"validation": "0"})
    monkeypatch.setattr(build, "sha256", lambda path, real=build.sha256: real(path)
                        if path.exists() and path.suffix == ".json" else "0")
    monkeypatch.setattr(build, "model_flags", lambda rows: (compared_with, np.zeros(len(rows), bool)))
    monkeypatch.setattr(build.Stories, "score",
                        lambda self, vectors, *setting: np.tile([0.0, 1.0], len(vectors) // 2))
    assert build.real()["helps"] is True
    assert json.loads(build.RESULTS.read_text())["enabled"] is enabled


def test_made_up_mail_never_counts_as_real(folder, monkeypatch):
    build.choose()
    monkeypatch.setattr(build, "load_set", lambda paths, name: real_mail(real=False))
    with pytest.raises(SystemExit, match="Not measured"):
        build.real()
    assert json.loads(build.RESULTS.read_text())["enabled"] is False


def test_committed_record_belongs_to_the_files():
    record = json.loads(build.RESULTS.read_text())
    assert record["checksums"]["library"] == build.sha256(build.LIBRARY)
    assert record["checksums"]["check_messages"] == build.sha256(build.CHECK)
    assert record["enabled"] is False or record["real_validation"]["helps"] is True


def test_comparison_at_equal_false_alarms_is_only_descriptive():
    record = json.loads(build.RESULTS.read_text())
    matched = record["comparison"]["matched_on_test_false_alarms"]
    assert "not a second test" in matched["note"]
    allowed = int(matched["false_alarms_allowed"].split("/")[0])
    for name in ("stories", "keyword_score"):
        assert int(matched[name]["false_alarms"].split("/")[0]) <= allowed
    assert record["comparison"]["conclusion"] == "No useful gain over the keyword score was shown."


def test_describing_changes_no_choice(folder):
    build.choose()
    with pytest.raises(SystemExit, match="first"):
        build.describe()
    build.test()
    before = json.loads(build.RESULTS.read_text())
    build.describe()
    after = json.loads(build.RESULTS.read_text())
    assert {key: after[key] for key in before} == before and set(after) - set(before) == {"comparison"}


def test_real_encoder_gives_the_committed_validation_result():
    script = (
        "import json, sys\n"
        "try:\n    import sentence_transformers\nexcept ImportError:\n    sys.exit(77)\n"
        "from scripts import build_attack_stories as b\n"
        "if not (b.ENCODER / 'model.safetensors').exists(): sys.exit(77)\n"
        "record = b.read_record()\n"
        "rows = b.read_messages(b.CHECK, 'messages')\n"
        "rows = rows[rows.set == 'validation']\n"
        "encoder = b.load_encoder()\n"
        "stories = b.Stories(encoder, b.read_messages(b.LIBRARY, 'stories'))\n"
        "found = b.measure_part('validation', stories, b.embed(encoder, rows.text), rows, record['chosen'])\n"
        "assert found == record['validation']\n")
    done = subprocess.run([sys.executable, "-c", script], cwd=build.PROJECT_ROOT,
                          capture_output=True, text=True, timeout=300)
    if done.returncode == 77:
        pytest.skip("The sentence encoder is not installed.")
    assert done.returncode == 0, done.stderr[-2000:]
