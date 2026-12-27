"""
scripts/message_shortcuts.py
============================
Can a model tell phishing from ordinary email without reading what it says?

    python scripts/message_shortcuts.py

Reads the open sets of scripts/build_message_dataset.py: trains on train and
measures on tune.  Nothing here opens a closed set.  No email text is printed.

The gate was fixed before any number was seen: a shortcut with an AUC of 0.90 or
more stops the final model.  After a stop the data is balanced and tested again,
and every attempt is recorded, also the ones that fail.  Passing the shortcut
numbers is not enough: the training data must hold real ordinary email, and two
whole real sources with both kinds of email must be left for the final test.
"""

import re
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts import build_message_dataset as data
from scripts.message_pilot import GATE_AUC, MASK, SEED, interval

RESULTS = PROJECT_ROOT / "data" / "processed" / "message_shortcut_check_v1.json"
PLAIN_WORDS = 60         # words kept per email in the plain form


# ── Shape of the text, no words ──────────────────────────────────────────────
def _texts(rows):
    return rows.view.str.replace(MASK, " ").str.split().str.join(" ")


def length(rows):
    text = _texts(rows)
    return np.column_stack([np.log1p(text.str.len()), np.log1p(text.str.split().str.len())])


def punctuation(rows):
    text = _texts(rows)
    size = text.str.len().clip(lower=1)
    return np.column_stack([*(text.str.count(re.escape(mark)) / size
                              for mark in ".,!?:;'\"-/&*()+=|_#%"),
                            text.str.count(r"\.\.") / size,
                            text.str.count(r"[^\x00-\x7f]") / size])


def word_shape(rows):
    result = []
    for text in _texts(rows):
        words = text.split() or [""]
        sizes = np.array([len(word) for word in words])
        result.append([sizes.mean(), sizes.std(), (sizes <= 2).mean(), (sizes >= 10).mean(),
                       np.mean([word.isupper() and len(word) > 1 for word in words]),
                       np.mean([word[:1].isupper() for word in words]),
                       sum(map(str.isupper, text)) / max(len(text), 1),
                       sum(map(str.isdigit, text)) / max(len(text), 1)])
    return np.array(result)


def masks(rows):
    text, count = rows.view, rows.view.str.count(MASK)
    first = text.str.find(MASK)
    return np.column_stack([count, count / text.str.split().str.len().clip(lower=1),
                            text.str.startswith(MASK), text.str.endswith(MASK),
                            np.where(first < 0, 1, first / text.str.len().clip(lower=1))])


def all_shape(rows):
    return np.column_stack([length(rows), punctuation(rows), word_shape(rows), masks(rows)])


FAMILIES = {"length": length, "punctuation": punctuation, "word_shape": word_shape,
            "masks": masks, "all_shape": all_shape}


def models():
    return {"logistic": make_pipeline(StandardScaler(), LogisticRegression(
                class_weight="balanced", max_iter=5000)),
            "small_trees": HistGradientBoostingClassifier(
                max_iter=100, max_depth=3, random_state=SEED)}


# ── Two forms of the text ────────────────────────────────────────────────────
def as_prepared(text: str) -> str:
    return text


def plain(text: str) -> str:
    """Lower case, letters only, no masks, the first PLAIN_WORDS words."""
    words = re.sub(r"[^a-z ]+", " ", text.replace(MASK, " ").lower()).split()
    return " ".join(words[:PLAIN_WORDS])


# ── Balancing ────────────────────────────────────────────────────────────────
def same_number(rows, bins):
    """As many phishing as ordinary emails in every bin; the rest is left out."""
    rows = rows.assign(bin=np.asarray(bins))
    kept = []
    for _, part in rows.groupby("bin"):
        size = part.label.value_counts().reindex([0, 1], fill_value=0).min()
        kept += [part[part.label == label].sample(size, random_state=SEED) for label in (0, 1)]
    return pd.concat(kept).drop(columns="bin")


def match_length(train, tune):
    return tuple(same_number(rows, rows.view.str.split().str.len() // 5) for rows in (train, tune))


def match_shape(train, tune):
    """Equal numbers of both labels at every level of a shape score."""
    model = models()["small_trees"]
    score = cross_val_predict(model, all_shape(train), train.label, cv=5, method="predict_proba")
    edges = np.quantile(score[:, 1], np.linspace(0, 1, 21)[1:-1])
    tune_score = model.fit(all_shape(train), train.label).predict_proba(all_shape(tune))[:, 1]
    return (same_number(train, np.digitize(score[:, 1], edges)),
            same_number(tune, np.digitize(tune_score, edges)))


# ── Attempts, in order ───────────────────────────────────────────────────────
def real_against_made_up(rows):
    """Real phishing, and the only ordinary email there is."""
    return rows[rows.real | (rows.label == 0)]


def both_kinds_made_up(rows):
    """Adds made-up phishing, one for every real one, so the source no longer gives the label."""
    real = rows[rows.real]
    extra = rows[~rows.real & (rows.label == 1)].sample(len(real), random_state=SEED)
    return pd.concat([real, extra, rows[rows.label == 0]])


def only_made_up(rows):
    return rows[~rows.real]


ATTEMPTS = {
    "1 real phishing against made-up ordinary": (real_against_made_up, as_prepared, None),
    "2 as 1, letters only and cut to 60 words": (real_against_made_up, plain, None),
    "3 as 2, matched on length": (real_against_made_up, plain, match_length),
    "4 as 2, matched on all shape features": (real_against_made_up, plain, match_shape),
    "5 made-up phishing added": (both_kinds_made_up, as_prepared, None),
    "6 as 5, letters only and cut to 60 words": (both_kinds_made_up, plain, None),
    "7 as 6, matched on length": (both_kinds_made_up, plain, match_length),
    "8 as 6, matched on all shape features": (both_kinds_made_up, plain, match_shape),
    "9 made-up only, for comparison": (only_made_up, as_prepared, None),
}


def source_gives_label(train, tune):
    """Score every row with the share of phishing in its source."""
    return tune.source.map(train.groupby("source").label.mean()).fillna(train.label.mean())


def _attempt(job):
    name, (choose, form, balance) = job
    train, tune = (choose(data.load(part)).assign(view=lambda rows: rows.masked.map(form))
                   for part in ("train", "tune"))
    train, tune = (rows[rows.view.str.split().str.len() >= data.MIN_WORDS]
                   for rows in (train, tune))
    if balance:
        train, tune = balance(train, tune)
    result = {"rows": {part: {f"{source} / {label}": int(size) for (source, label), size in
                              rows.groupby(["source", "label"]).size().items()}
                       for part, rows in (("train", train), ("tune", tune))}, "auc_on_tune": {}}
    if min(tune.label.sum(), (tune.label == 0).sum()) < 50:
        return name, {**result, "result": "too few emails left to measure"}
    aucs = result["auc_on_tune"]
    for family, features in FAMILIES.items():
        x_train, x_tune = features(train), features(tune)
        for model_name, model in models().items():
            scores = model.fit(x_train, train.label).predict_proba(x_tune)[:, 1]
            aucs[f"{family} / {model_name}"] = interval(tune.label, scores)
    aucs["source"] = interval(tune.label, source_gives_label(train, tune))
    stopped = [key for key, value in aucs.items() if value["auc"] >= GATE_AUC]
    return name, {**result, "highest": max(value["auc"] for value in aucs.values()),
                  "stopped_by": stopped, "result": "stopped" if stopped else "below the limit"}


# ── Sources ──────────────────────────────────────────────────────────────────
def words_model():
    return make_pipeline(TfidfVectorizer(ngram_range=(1, 2), min_df=3, sublinear_tf=True),
                         LogisticRegression(class_weight="balanced", max_iter=5000))


def _sources(_):
    """How well the source can be told, and whether a model carries over to another source."""
    train, tune = (data.load(part).assign(view=lambda rows: rows.masked) for part in
                   ("train", "tune"))
    result = {}
    phish_train, phish_tune = train[train.label == 1], tune[tune.label == 1]
    for form in (as_prepared, plain):
        model = words_model().fit(phish_train.masked.map(form), phish_train.real)
        result[f"real or made-up phishing, from words, {form.__name__}"] = interval(
            phish_tune.real, model.predict_proba(phish_tune.masked.map(form))[:, 1])
    model = models()["small_trees"].fit(all_shape(phish_train), phish_train.real)
    result["real or made-up phishing, from shape"] = interval(
        phish_tune.real, model.predict_proba(all_shape(phish_tune))[:, 1])
    # The two pairs share the ordinary source, because there is only one
    pairs = {"real phishing": real_against_made_up, "made-up phishing": only_made_up}
    for one, other in (tuple(pairs), tuple(pairs)[::-1]):
        a, b = pairs[one](train), pairs[other](tune)
        same = pairs[one](tune)
        for kind, fit, score in (
                ("words", lambda: words_model().fit(a.masked, a.label), lambda rows: rows.masked),
                ("shape", lambda: models()["small_trees"].fit(all_shape(a), a.label), all_shape)):
            model = fit()
            for title, rows in ((one, same), (other, b)):
                result[f"{kind}: trained on {one}, measured on {title}"] = interval(
                    rows.label, model.predict_proba(score(rows))[:, 1])
    return result


# ── Gate ─────────────────────────────────────────────────────────────────────
def gate(attempts: dict, sets: dict) -> dict:
    """The final model may be trained only if `passed` is true."""
    reasons = []
    first = next(iter(attempts.values()))
    if first.get("stopped_by"):
        reasons.append("The data as collected is stopped by: " + ", ".join(first["stopped_by"]))
    passing = [name for name, value in attempts.items()
               if value["result"] == "below the limit" and not name.startswith("9")]
    if not passing:
        reasons.append(f"No balanced version stays below {GATE_AUC}")
    real = {name: {label: sum(size for key, size in rows.items()
                              if " / real / " in key and f"/ {label} /" in key)
                   for label in ("ordinary", "phishing")} for name, rows in sets.items()}
    if not real["train"]["ordinary"]:
        reasons.append("Training has no real ordinary email, so for real email the source and "
                       "the label are the same thing")
    unseen = [name for name in data.HELD_OUT
              if real[name]["ordinary"] and real[name]["phishing"]]
    if len(unseen) < 2:
        reasons.append(f"Only {len(unseen)} unseen real source holds both phishing and ordinary "
                       "email; two are needed")
    return {"limit": GATE_AUC, "passed": not reasons, "reasons": reasons,
            "attempts_below_the_limit": passing, "real_emails": real}


def main() -> None:
    with ProcessPoolExecutor(3) as pool:
        sources = pool.submit(_sources, None)
        attempts = dict(pool.map(_attempt, ATTEMPTS.items()))
        sources = sources.result()
    built = data.json.loads(data.RESULTS.read_text())
    result = {"dataset_files_sha256": {name: built["prepared_files_sha256"][name]
                                       for name in data.OPEN_SETS},
              "settings": {"seed": SEED, "plain_words": PLAIN_WORDS, "bootstrap_repeats": 1000,
                           "trained_on": "train", "measured_on": "tune"},
              "attempts": attempts, "sources": sources,
              "gate": gate(attempts, built["counts"]["sets"])}
    RESULTS.write_text(data.json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    for name, value in attempts.items():
        print(name, "|", value["result"], "|", value.get("highest"))
    print(data.json.dumps(result["gate"], indent=2))


if __name__ == "__main__":
    main()
