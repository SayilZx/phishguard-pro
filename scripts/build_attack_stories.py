"""
scripts/build_attack_stories.py
===============================
Compares a message with invented attack stories and with genuine lookalikes.

    python scripts/build_attack_stories.py choose   # method and cut-off, validation part
    python scripts/build_attack_stories.py test     # once, opens the test part
    python scripts/build_attack_stories.py describe # compares at equal false alarms
    python scripts/build_attack_stories.py cost     # time and memory again, nothing else
    python scripts/build_attack_stories.py real     # does it help on real validation mail?

Two ways to score a message are compared on the validation part:
  nearest   closeness to the nearest attack stories
  relative  the same, minus closeness to the nearest lookalikes

The stories (data/attack_stories_v1.json) and the check messages
(data/attack_stories_check_v1.json) are invented, by one author.  Results on them
are optimistic and are no evidence about real mail, so they can never switch the
comparison on.  Only ``real`` can, and only by the rule in BENEFIT.

SAFETY: no text of a real message is printed or written; only counts and scores are.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import resource
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.nlp_engine.preprocessor import clean_text
from scripts.message_pilot import _app_keyword_score, _share, cut_off, interval, share_flagged
from scripts.train_message_model import (
    REAL, data_checksums, folder_checksums, load_set, sha256, write_json,
)

LIBRARY = PROJECT_ROOT / "data" / "attack_stories_v1.json"
CHECK   = PROJECT_ROOT / "data" / "attack_stories_check_v1.json"
ENCODER = PROJECT_ROOT / "models" / "base" / "all-MiniLM-L6-v2"
RESULTS = PROJECT_ROOT / "data" / "processed" / "attack_stories_v1.json"
CACHE   = REAL.data / "embeddings"

# Fixed before any result was seen
FALSE_ALARMS = 0.05
CANDIDATES = [(method, nearest) for method in ("nearest", "relative") for nearest in (1, 3, 5)]
THREADS = 3
MIN_REAL = 200                  # of each label, before a benefit is measured at all
KEYWORD_MEDIUM = 0.40           # the app's Medium band
# On real mail the stories are an extra check, so they must add catches to what the
# message model (or, without one, the keyword score) already finds, at little cost.
BENEFIT = {"extra_caught_at_least": 0.02, "extra_false_alarms_at_most": 0.01,
           "own_false_alarms_at_most": 0.01}


# ── Stories ──────────────────────────────────────────────────────────────────
def read_messages(path: Path, key: str) -> pd.DataFrame:
    content = json.loads(path.read_text(encoding="utf-8"))
    rows = pd.DataFrame(content[key])
    if content["invented"] is not True or not rows["invented"].eq(True).all():
        raise SystemExit(f"{path.name}: every entry must be marked as invented.")
    return rows


def load_encoder():
    import torch
    from sentence_transformers import SentenceTransformer
    torch.set_num_threads(THREADS)
    return SentenceTransformer(str(ENCODER), device="cpu", local_files_only=True,
                               trust_remote_code=False, model_kwargs={"use_safetensors": True})


def embed(encoder, texts) -> np.ndarray:
    """Unit vectors.  The encoder reads only the first 256 word pieces."""
    return encoder.encode([clean_text(text) for text in texts], batch_size=32,
                          normalize_embeddings=True, show_progress_bar=False)


def closeness_table(vectors: np.ndarray, stories: np.ndarray) -> np.ndarray:
    """
    Cosine of every message with every story.  Not written with ``@``: NumPy would
    start its own threads for it, and they slow the encoder about ten times.
    """
    return np.einsum("ij,kj->ik", vectors, stories)


class Stories:
    """The embedded library and the score of a message against it."""

    def __init__(self, encoder, rows: pd.DataFrame):
        vectors = embed(encoder, rows.text)
        attack = (rows.kind == "attack").to_numpy()
        self.attacks, self.lookalikes = vectors[attack], vectors[~attack]
        self.families = rows.family[attack].to_numpy()

    @staticmethod
    def _closeness(vectors, stories, nearest: int) -> np.ndarray:
        return np.sort(closeness_table(vectors, stories), axis=1)[:, -nearest:].mean(axis=1)

    def score(self, vectors: np.ndarray, method: str, nearest: int) -> np.ndarray:
        closeness = self._closeness(vectors, self.attacks, nearest)
        if method == "relative":
            closeness = closeness - self._closeness(vectors, self.lookalikes, nearest)
        return closeness

    def family(self, vectors: np.ndarray) -> np.ndarray:
        return self.families[closeness_table(vectors, self.attacks).argmax(axis=1)]


# ── Measuring ────────────────────────────────────────────────────────────────
def flagged(rows: pd.DataFrame, scores: np.ndarray, edge: float) -> dict:
    result = {"auc": interval(rows.kind == "attack", scores)}
    for kind, name in (("attack", "attacks_caught"), ("lookalike", "lookalikes_wrongly_flagged"),
                       ("ordinary", "ordinary_wrongly_flagged")):
        result[name] = share_flagged(scores[(rows.kind == kind).to_numpy()], edge)
    result["by_family"] = {
        family: {name: share_flagged(scores[((rows.family == family) & (rows.kind == kind)).to_numpy()], edge)
                 for kind, name in (("attack", "attacks_caught"),
                                    ("lookalike", "lookalikes_wrongly_flagged"))}
        for family in rows.family.unique() if family != "other"}
    return result


def measure_part(part: str, stories: Stories, vectors, rows, setting: dict) -> dict:
    keyword = _app_keyword_score()
    words = np.array([keyword(clean_text(text)) for text in rows.text])
    scores = stories.score(vectors, setting["method"], setting["nearest"])
    attack = (rows.kind == "attack").to_numpy()
    wrong = (scores >= setting["cut_off"]) != attack
    return {"messages": part, "invented": True, "stories": flagged(rows, scores, setting["cut_off"]),
            "keyword_score_same_false_alarm_rule": flagged(rows, words, setting["keyword_cut_off"]),
            "keyword_score_at_app_medium": flagged(rows, words, KEYWORD_MEDIUM),
            "right_family_named": share_flagged(
                (stories.family(vectors) == rows.family)[attack].to_numpy().astype(float), 1.0),
            "wrong_ids": sorted(rows.id[wrong])}


def cost(encoder, stories: Stories, texts, before_mb: float) -> dict:
    """One message at a time, as the app would do it."""
    embed(encoder, texts[:5])
    taken = []
    for text in texts:
        start = time.perf_counter()
        stories.score(embed(encoder, [text]), "relative", 3)
        taken.append((time.perf_counter() - start) * 1000)
    long_text = " ".join(texts[:20])
    start = time.perf_counter()
    embed(encoder, [long_text])
    return {"device": "cpu", "threads": THREADS, "median_ms": round(float(np.median(taken)), 1),
            "p95_ms": round(float(np.percentile(taken, 95)), 1),
            "longest_input_ms": round((time.perf_counter() - start) * 1000, 1),
            "peak_memory_added_mb": round(peak_mb() - before_mb),
            "vectors_kb": round((stories.attacks.nbytes + stories.lookalikes.nbytes) / 1024)}


def peak_mb() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1 << 20 if sys.platform == "darwin" else 1 << 10)


# ── Commands ─────────────────────────────────────────────────────────────────
def read_record() -> dict:
    """The saved choices, if the library, check messages and encoder are still the same."""
    if not RESULTS.exists():
        raise SystemExit("Run 'choose' first.")
    record = json.loads(RESULTS.read_text(encoding="utf-8"))
    if record["checksums"] != checksums():
        raise SystemExit("The stories, the check messages or the encoder changed after 'choose'.")
    return record


def checksums() -> dict:
    return {"library": sha256(LIBRARY), "check_messages": sha256(CHECK),
            "encoder_files": folder_checksums(ENCODER)}


def choose() -> dict:
    if RESULTS.exists() and "test" in json.loads(RESULTS.read_text(encoding="utf-8")):
        raise SystemExit("The test part has been opened: the choices are frozen.")
    library = read_messages(LIBRARY, "stories")
    rows = read_messages(CHECK, "messages")
    rows = rows[rows.set == "validation"]
    before = peak_mb()
    start = time.perf_counter()
    encoder = load_encoder()
    loaded = time.perf_counter() - start
    stories = Stories(encoder, library)
    vectors = embed(encoder, rows.text)
    attack = (rows.kind == "attack").to_numpy()

    trials = []
    for method, nearest in CANDIDATES:
        scores = stories.score(vectors, method, nearest)
        edge = cut_off(scores[~attack], FALSE_ALARMS)
        trials.append({"method": method, "nearest": nearest, "cut_off": round(edge, 6),
                       "caught": share_flagged(scores[attack], edge),
                       "auc": interval(attack, scores)["auc"]})
    best = max(trials, key=lambda trial: (trial["caught"]["share"], trial["auc"]))
    keyword = _app_keyword_score()
    words = np.array([keyword(clean_text(text)) for text in rows.text])
    setting = {**{name: best[name] for name in ("method", "nearest", "cut_off")},
               "keyword_cut_off": cut_off(words[~attack], FALSE_ALARMS)}
    record = {
        "version": "1", "enabled": False,
        "enabled_reason": "Not measured on real mail. Invented results cannot switch it on.",
        "checksums": checksums(),
        "library": {f"{family} / {kind}": int(count)
                    for (family, kind), count in library.groupby(["family", "kind"]).size().items()},
        "limits": "The library and the check messages are invented by one author. "
                  "The results are optimistic and are not evidence about real mail.",
        "false_alarm_limit": FALSE_ALARMS, "trials_on_validation": trials, "chosen": setting,
        "validation": measure_part("validation", stories, vectors, rows, setting),
        "cost": {"load_seconds": round(loaded, 1), **cost(encoder, stories, list(rows.text), before)}}
    write_json(RESULTS, record)
    return record


def test() -> dict:
    record = read_record()
    if "test" in record:
        raise SystemExit("The test part has already been opened.")
    record["test_opened"] = datetime.now(tz=timezone.utc).isoformat(timespec="seconds")
    record["test"] = "opened, not finished"
    write_json(RESULTS, record)
    rows = read_messages(CHECK, "messages")
    rows = rows[rows.set == "test"]
    encoder = load_encoder()
    stories = Stories(encoder, read_messages(LIBRARY, "stories"))
    record["test"] = measure_part("test", stories, embed(encoder, rows.text), rows, record["chosen"])
    write_json(RESULTS, record)
    return record["test"]


def describe() -> dict:
    """
    Stories and keyword score at the same number of false alarms on the test part.

    This looks at the opened test part again.  It is a description, not a second
    test, and no cut-off may be taken from it.
    """
    record = read_record()
    if not isinstance(record.get("test"), dict):
        raise SystemExit("Run 'test' first.")
    counts = {}
    for part in ("validation", "test"):
        counts[part] = {}
        for name in ("stories", "keyword_score_same_false_alarm_rule"):
            found = record[part][name]
            alarms = [found[key] for key in ("lookalikes_wrongly_flagged", "ordinary_wrongly_flagged")]
            counts[part][name] = {
                "attacks_caught": f"{found['attacks_caught']['flagged']}/{found['attacks_caught']['of']}",
                "false_alarms": f"{sum(a['flagged'] for a in alarms)}/{sum(a['of'] for a in alarms)}"}
    rows = read_messages(CHECK, "messages")
    rows = rows[rows.set == "test"]
    attack = (rows.kind == "attack").to_numpy()
    allowed = int(counts["test"]["stories"]["false_alarms"].split("/")[0])
    keyword = _app_keyword_score()
    words = np.array([keyword(clean_text(text)) for text in rows.text])
    edge = next(value for value in np.append(np.unique(words), 2.0)
                if (words[~attack] >= value).sum() <= allowed)
    record["comparison"] = {
        "at_the_chosen_cut_offs": counts,
        "matched_on_test_false_alarms": {
            "note": "Descriptive only.  It uses the opened test part, so it is not a second test, "
                    "and no cut-off was chosen from it.",
            "false_alarms_allowed": f"{allowed}/{(~attack).sum()}",
            "stories": counts["test"]["stories"],
            "keyword_score": {"attacks_caught": f"{(words[attack] >= edge).sum()}/{attack.sum()}",
                              "false_alarms": f"{(words[~attack] >= edge).sum()}/{(~attack).sum()}"}},
        "conclusion": "No useful gain over the keyword score was shown."}
    write_json(RESULTS, record)
    return record["comparison"]


def measure_cost() -> dict:
    record = read_record()
    before, start = peak_mb(), time.perf_counter()
    encoder = load_encoder()
    loaded = time.perf_counter() - start
    rows = read_messages(CHECK, "messages")
    texts = list(rows.text[rows.set == "validation"])
    stories = Stories(encoder, read_messages(LIBRARY, "stories"))
    record["cost"] = {"load_seconds": round(loaded, 1), **cost(encoder, stories, texts, before)}
    write_json(RESULTS, record)
    return record["cost"]


# ── Real validation mail ─────────────────────────────────────────────────────
def cached_embeddings(encoder, texts) -> np.ndarray:
    """Vectors of real mail stay in the folder that Git ignores."""
    key = hashlib.sha256("\0".join([sha256(ENCODER / "model.safetensors"), *texts]).encode()).hexdigest()
    path = CACHE / f"{key[:24]}.npy"
    if not path.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        np.save(path, embed(encoder, texts))
    return np.load(path, allow_pickle=False)


def benefit(labels, story_flags, other_flags) -> dict:
    """What the stories add to another check on the same messages."""
    labels = np.asarray(labels)
    extra = (story_flags & ~other_flags).astype(float)
    caught, alarms = share_flagged(extra[labels == 1], 1.0), share_flagged(extra[labels == 0], 1.0)
    own = share_flagged(story_flags[labels == 0].astype(float), 1.0)
    return {"extra_caught": caught, "extra_false_alarms": alarms, "own_false_alarms": own,
            "helps": bool(caught["low"] >= BENEFIT["extra_caught_at_least"]
                          and alarms["share"] <= BENEFIT["extra_false_alarms_at_most"]
                          and own["share"] <= BENEFIT["own_false_alarms_at_most"])}


def model_flags(rows: pd.DataFrame) -> tuple[str, np.ndarray] | None:
    """Medium warnings of the message model, once its choices are frozen."""
    if not REAL.choices.exists():
        return None
    from scripts.evaluate_message_model import MODEL, check_frozen
    from scripts.train_message_model import load_classifier, pick_device, predict, tokenise
    choices = check_frozen(REAL)
    tokenizer, model = load_classifier(REAL.model, pick_device())
    scores = predict(model, tokenizer, tokenise(tokenizer, rows.text))
    return "message model", scores >= choices["cut_offs"][MODEL]["medium"]


def real() -> dict:
    """
    One half of the real validation set gives the cut-off, the other measures the
    benefit.  Near-copies stay in one half.  No closed set is read.
    """
    record = read_record()
    rows = load_set(REAL, "validation")
    rows = rows[rows.real & (rows.label >= 0)].reset_index(drop=True)
    if rows.label.value_counts().reindex([0, 1], fill_value=0).min() < MIN_REAL:
        raise SystemExit("Not measured: the validation set needs at least "
                         f"{MIN_REAL} real phishing and {MIN_REAL} real ordinary messages.")
    encoder = load_encoder()
    stories = Stories(encoder, read_messages(LIBRARY, "stories"))
    vectors = cached_embeddings(encoder, list(rows.text))
    labels = rows.label.to_numpy()
    first = np.array([_share(f"stories:{group}") < 0.5 for group in rows.group])
    scores = stories.score(vectors, record["chosen"]["method"], record["chosen"]["nearest"])
    edge = cut_off(scores[first & (labels == 0)], BENEFIT["own_false_alarms_at_most"])
    base = model_flags(rows)
    if base is None:
        keyword = _app_keyword_score()
        words = np.array([keyword(clean_text(text)) for text in rows.text])
        base = "keyword score", words >= cut_off(words[first & (labels == 0)], FALSE_ALARMS)
    half = ~first
    found = benefit(labels[half], (scores >= edge)[half], base[1][half])
    nearest = stories.family(vectors)
    record["real_validation"] = {
        "data_sha256": data_checksums(REAL)["validation"], "rule": BENEFIT, "cut_off": round(edge, 6),
        "compared_with": base[0], "auc": interval(labels[half], scores[half]),
        "caught_alone": share_flagged(scores[half & (labels == 1)], edge), **found,
        "by_source_and_kind": {
            f"{source} / {kind}": share_flagged(
                scores[half & ((rows.source == source) & (rows.kind == kind)).to_numpy()], edge)
            for source, kind in rows[half].groupby(["source", "kind"]).groups},
        "nearest_family_of_flagged": {
            str(name): int(count)
            for name, count in zip(*np.unique(nearest[half & (scores >= edge)], return_counts=True))}}
    # Against the keyword score alone a benefit would say nothing about the real check
    record["enabled"] = found["helps"] and base[0] == "message model"
    record["enabled_reason"] = (
        "Measured on real validation mail beside the message model." if record["enabled"]
        else "It did not pass the benefit rule beside the message model on real validation mail.")
    if record["enabled"]:
        record["chosen"]["cut_off_real_mail"] = round(edge, 6)
    write_json(RESULTS, record)
    return record["real_validation"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare messages with known attack stories.")
    parser.add_argument("command", choices=("choose", "test", "describe", "cost", "real"))
    print(json.dumps({"choose": choose, "test": test, "describe": describe, "cost": measure_cost,
                      "real": real}[parser.parse_args().command](), indent=2))
