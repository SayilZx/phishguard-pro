"""
scripts/train_url_model_v3.py
=============================
Trains the third link model (backend/url_extractor/link_model.py).

    python scripts/train_url_model_v3.py compare --data FILE    # which text model, which mix
    python scripts/train_url_model_v3.py train   --data FILE    # train, choose cut-offs, save

The data file is a parquet file with the columns of scripts/build_url_dataset.py:
clean (the link), label (1 = phishing), set, domain (registered domain) and date.
Only the training and validation rows are read.  The test rows are never loaded.

Two ways to validate
--------------------
  same period    all training rows, all validation rows
  later period   training rows before LATER_TRAIN_BEFORE, validation rows from
                 LATER_FROM on

Phishing sites come in families: page2708.shop and page2808.help are two registered
domains, so splitting by domain leaves relatives in both sets.  A model that reads
characters gains from that, and the same-period numbers are too good.  Everything is
chosen on the later period.

Weights: as for version 2.1, so that having a path says nothing about the label.

Nothing is overwritten: the model files get new names, and training stops if they exist.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.link_model import ALL_INPUT_NAMES, INPUT_NAMES, Mix, input_table, load_link_model
from backend.url_extractor.link_text_model import (
    LetterGroups, encode, link_text, save_text_model,
)
from backend.url_extractor.url_risk import RiskCutoffs
from scripts.train_xgboost import XGB_PARAMS
from scripts.url_metrics import measure

DEFAULT_DATA = PROJECT_ROOT / "data" / "raw" / "url_v2" / "dataset.parquet"
PROCESSED    = PROJECT_ROOT / "data" / "processed"
VERSION      = "3.0"
SEED, THREADS = 42, 4

LATER_TRAIN_BEFORE, LATER_FROM = "2025-03-01", "2025-05-01"

TREE_PARAMS = {**XGB_PARAMS, "max_depth": 6, "nthread": THREADS}
TREE_ROUNDS = 300
HASH_BITS   = 20
PENALTIES   = (4.0, 16.0, 64.0)             # C of the linear model: higher is freer
TEXT_WEIGHTS = (0.5, 1.0, 2.0)              # weight of the text model beside the trees

# Limits for the cut-offs on validation data.  Below the owner's 5% and 1%, because
# version 2.1 went from 10.0% to 12.5% and from 2.0% to 2.7% on new links
MEDIUM_FALSE_ALARMS, HIGH_FALSE_ALARMS = 0.04, 0.0075


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

def load(path: Path) -> pd.DataFrame:
    """Training and validation rows.  Test rows are never read into memory."""
    rows = pd.read_parquet(path, filters=[("set", "in", ["train", "validation"])],
                           columns=["clean", "label", "set", "domain", "date"]).reset_index(drop=True)
    if set(rows["set"]) != {"train", "validation"}:
        raise ValueError("The file needs training and validation rows.")
    both = set(rows.loc[rows["set"] == "train", "domain"]) & set(rows.loc[rows["set"] == "validation", "domain"])
    if both:
        raise ValueError(f"{len(both)} registered domains are in training and in validation.")
    rows["date"] = rows["date"].astype(str)
    return rows


def periods(rows: pd.DataFrame) -> dict[str, tuple[np.ndarray, np.ndarray]]:
    """``{name: (training rows, validation rows)}`` as yes/no arrays."""
    train = (rows["set"] == "train").to_numpy()
    early, late = (rows["date"] < LATER_TRAIN_BEFORE).to_numpy(), (rows["date"] >= LATER_FROM).to_numpy()
    return {"later period": (train & early, ~train & late), "same period": (train, ~train)}


def path_weights(has_path: np.ndarray, labels: np.ndarray) -> np.ndarray:
    """Weights that balance the labels among homepages and among other pages."""
    groups = pd.DataFrame({"path": has_path, "label": labels})
    same_path = groups.groupby("path")["label"].transform("size")
    same_both = groups.groupby(["path", "label"])["label"].transform("size")
    return (same_path / same_both / 2).to_numpy()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

def fit_trees(table: np.ndarray, labels, weights, names: list[str], params: dict = TREE_PARAMS) -> xgb.Booster:
    return xgb.train(params, xgb.DMatrix(table, label=labels, weight=weights, feature_names=names), TREE_ROUNDS)


def tree_margin(trees: xgb.Booster, table: np.ndarray) -> np.ndarray:
    return trees.predict(xgb.DMatrix(table, feature_names=trees.feature_names), output_margin=True)


def fit_letter_groups(columns, labels, weights, penalty: float) -> LetterGroups:
    from sklearn.linear_model import LogisticRegression
    model = LogisticRegression(C=penalty, solver="liblinear", random_state=SEED)
    model.fit(columns, labels, sample_weight=weights)
    return LetterGroups(model.coef_[0], model.intercept_[0])


def start_network(folder: Path, name: str, numbers, labels, weights, valid) -> subprocess.Popen:
    """Train a network in a program of its own, see scripts/train_letter_network.py."""
    np.savez(folder / f"{name}.npz", numbers=numbers, labels=np.float32(labels),
             weights=np.float32(weights), valid=valid)
    return subprocess.Popen([sys.executable, str(PROJECT_ROOT / "scripts" / "train_letter_network.py"),
                             str(folder / f"{name}.npz"), str(folder / f"{name}.npy")])


# ---------------------------------------------------------------------------
# Measuring
# ---------------------------------------------------------------------------

def cutoff_for(genuine: np.ndarray, share: float) -> float:
    """The lowest score that keeps false alarms at or under ``share``; a warning is >= it."""
    ordered = np.sort(genuine)[::-1]
    allowed = int(np.floor(share * len(ordered)))
    return float(np.nextafter(ordered[allowed], np.inf))


def at_fixed_alarms(labels: np.ndarray, scores: np.ndarray, domains, repeats: int = 300) -> dict:
    """Share caught at 5% and at 1% false alarms, with 95% intervals by registered domain."""
    report = {}
    for share in (0.05, 0.01):
        result = measure(labels, scores, cutoff_for(scores[labels == 0], share), domains, repeats)
        report[f"{share:.0%}"] = {"caught": result["recall"], "false_alarms": result["false_alarm_rate"]}
    return report


def short(report: dict) -> str:
    return "  ".join(f"{share}: {values['caught']['value']:.1%} {values['caught']['ci95']}"
                     for share, values in report.items())


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def compare(rows: pd.DataFrame, output: Path) -> None:
    """
    The text models alone and beside the trees, in both periods.

    PyTorch and xgboost each bring their own OpenMP library.  On macOS a program that
    used both hung once and crashed once, so the networks are trained in programs of
    their own.
    """
    labels = rows["label"].to_numpy()
    texts = [link_text(url) for url in rows["clean"]]
    table, columns, numbers = input_table(rows["clean"]), LetterGroups.columns(texts, HASH_BITS), encode(texts)
    has_path = np.array([bool(text[2]) for text in texts])
    report = {"rows": len(rows), "periods": {}}
    folder = Path(tempfile.mkdtemp())
    networks = {period: start_network(
        folder, period, numbers[train], labels[train], path_weights(has_path[train], labels[train]),
        numbers[valid]) for period, (train, valid) in periods(rows).items()}
    for period, (train, valid) in periods(rows).items():
        weights = path_weights(has_path[train], labels[train])
        domains, truth = rows["domain"][valid], labels[valid]
        trees = tree_margin(fit_trees(table[train], labels[train], weights, INPUT_NAMES), table[valid])
        scores = {"trees": trees}
        for penalty in PENALTIES:
            model = fit_letter_groups(columns[train], labels[train], weights, penalty)
            text = columns[valid] @ model.weights + model.bias
            scores[f"letter groups, C={penalty:g}"] = text
            for weight in TEXT_WEIGHTS:
                scores[f"trees + {weight:g} x letter groups, C={penalty:g}"] = trees + weight * text
        if networks[period].wait():
            raise SystemExit("The training of the network failed.")
        text = np.load(folder / f"{period}.npy")
        scores["letter network"] = text
        scores["trees + 1 x letter network"] = trees + text
        best = scores[f"letter groups, C={PENALTIES[1]:g}"]
        scores["trees + letter groups + letter network"] = trees + best + text
        found = report["periods"][period] = {
            "training_rows": int(train.sum()), "validation_rows": int(valid.sum()),
            "validation_phishing": int(truth.sum()),
            "models": {name: at_fixed_alarms(truth, np.asarray(value), domains) for name, value in scores.items()}}
        print(period, {key: value for key, value in found.items() if key != "models"})
        for name, value in found["models"].items():
            print(f"  {name:48} {short(value)}", flush=True)
    _save(output, report)


def train(rows: pd.DataFrame, folder: Path, output: Path, penalty: float, text_weight: float,
          with_query: bool) -> None:
    """
    Choose the cut-offs, train on all training rows and save.

    The two periods give two models with slightly different scores.  Each gets the
    lowest cut-offs that keep to the limits on its own validation rows.  The final
    model takes the stricter of the two for each level.
    """
    paths = {part: folder / name for part, name in (
        ("trees", "url_model_v3_trees.json"), ("text", "url_model_v3_text.safetensors"),
        ("details", "url_model_v3.details.json"))}
    for path in paths.values():
        if path.exists():
            raise SystemExit(f"{path.name} exists.  Nothing was changed.")
    names = ALL_INPUT_NAMES if with_query else INPUT_NAMES
    labels, truth_domains = rows["label"].to_numpy(), rows["domain"]
    texts = [link_text(url) for url in rows["clean"]]
    table, columns = input_table(rows["clean"], names), LetterGroups.columns(texts, HASH_BITS)
    has_path = np.array([bool(text[2]) for text in texts])

    report = {"version": VERSION, "features": names, "tree_params": TREE_PARAMS, "tree_rounds": TREE_ROUNDS,
              "penalty": penalty, "hash_bits": HASH_BITS, "text_weight": text_weight, "periods": {},
              "limits": {"medium": MEDIUM_FALSE_ALARMS, "high": HIGH_FALSE_ALARMS}}
    for period, (chosen, valid) in periods(rows).items():       # "same period" is last: the final model
        weights = path_weights(has_path[chosen], labels[chosen])
        trees = fit_trees(table[chosen], labels[chosen], weights, names)
        text = fit_letter_groups(columns[chosen], labels[chosen], weights, penalty)
        mix = Mix(1 / (1 + text_weight), text_weight / (1 + text_weight), 0.0)
        raw = mix.raw(tree_margin(trees, table[valid]), columns[valid] @ text.weights + text.bias)
        genuine = raw[labels[valid] == 0]
        cutoffs = RiskCutoffs(*(round(cutoff_for(genuine, share) + 5e-5, 4)
                                for share in (MEDIUM_FALSE_ALARMS, HIGH_FALSE_ALARMS)))
        report["periods"][period] = {
            "cutoffs": cutoffs._asdict(),
            "medium_or_high": measure(labels[valid], raw, cutoffs.medium, truth_domains[valid]),
            "high": measure(labels[valid], raw, float(np.nextafter(cutoffs.high, 1)), truth_domains[valid])}

    # The stricter cut-off of the two periods
    earlier, final = (RiskCutoffs(**report["periods"][name]["cutoffs"]) for name in report["periods"])
    cutoffs = RiskCutoffs(max(earlier.medium, final.medium), max(earlier.high, final.high))
    folder.mkdir(parents=True, exist_ok=True)
    data = bytes(trees.save_raw("json"))
    with open(paths["trees"], "xb") as file:
        file.write(data)
    record = {"version": VERSION, "features": names, "mix": mix._asdict(),
              "risk_cutoffs": cutoffs._asdict(),
              "files": {"trees": {"name": paths["trees"].name, "sha256": hashlib.sha256(data).hexdigest()},
                        "text": {"name": paths["text"].name, "sha256": save_text_model(text, paths["text"])}}}
    _save(paths["details"], record)

    # What the app will load must give the same scores
    loaded = load_link_model(paths["details"])
    sample = rows["clean"][valid].head(500).tolist()
    if not np.allclose(loaded.raw_scores(sample), raw[:500], atol=1e-5):
        raise SystemExit("The saved model gives other scores than the trained one.")
    report["model"] = record
    _save(output, report)
    print(json.dumps(record["risk_cutoffs"]), "saved", *(path.name for path in paths.values()))


def _save(path: Path, report: dict) -> None:
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the third link model.")
    parser.add_argument("command", choices=["compare", "train"])
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--models", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--output", type=Path, help="Where the results go")
    parser.add_argument("--penalty", type=float, default=16.0, help="C of the letter groups")
    parser.add_argument("--text-weight", type=float, default=2.0)
    parser.add_argument("--with-query", action="store_true",
                        help="Use the signals about the query; only if genuine training links kept theirs")
    chosen = parser.parse_args()
    started, rows = time.time(), load(chosen.data)
    if chosen.command == "compare":
        compare(rows, chosen.output or PROCESSED / "url_text_models_provisional.json")
    else:
        train(rows, chosen.models, chosen.output or PROCESSED / "url_model_v3.json",
              chosen.penalty, chosen.text_weight, chosen.with_query)
    print(f"{time.time() - started:.0f} s")


if __name__ == "__main__":
    main()
