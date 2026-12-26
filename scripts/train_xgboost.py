"""
scripts/train_xgboost.py
========================
Trains the XGBoost URL model on the dataset of scripts/build_url_dataset.py.

    python scripts/train_xgboost.py check    # look for shortcuts in the data
    python scripts/train_xgboost.py train    # train and choose the cut-offs

This script reads the training and validation sets only.  The test set is
not used here.  The final test is scripts/evaluate_url_model_v2_1.py.

  * Rows are weighted so that having a path says nothing about the label.  Half
    of the phishing rows are homepages but only a tenth of the legitimate ones,
    because of how the two were collected.  Without the weights an earlier
    version warned about most legitimate homepages in the validation set.
  * Early stopping and the tree depth use the validation set, with the same weights.
  * Two risk cut-offs are chosen on the validation set: MEDIUM_RISK is the lowest
    score with at most 10% false alarms, HIGH_RISK the lowest with at most 2%.
    These are plain shares of the legitimate rows, without the weights.

Results
-------
  data/processed/url_shortcut_check_v2.1.json   Class differences, single features
  data/processed/url_model_v2.1.json       Settings, cut-offs, validation results
  models/xgboost_url_classifier.json       The model (not in git)
  models/xgboost_url_classifier.details.json   Checksum and cut-offs, for the app
  models/feature_importance.png            Which features the model uses
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.feature_extractor import FEATURE_NAMES
from backend.url_extractor.url_risk import (
    HIGH_ABOVE, MEDIUM_FROM, RiskCutoffs, details_path, model_checksum,
)
from config.settings import settings
from scripts.url_metrics import best_single_threshold, feature_frame, measure

DATASET        = PROJECT_ROOT / "data" / "raw" / "url_v2" / "dataset.parquet"
PROCESSED_DIR  = PROJECT_ROOT / "data" / "processed"
SHORTCUTS_JSON = PROCESSED_DIR / "url_shortcut_check_v2.1.json"
MODEL_JSON     = PROCESSED_DIR / "url_model_v2.1.json"
VERSION        = "2.1"
MODEL_PATH     = settings.XGBOOST_MODEL_PATH
IMPORTANCE_PNG = PROJECT_ROOT / "models" / "feature_importance.png"

# One feature alone reaching this means the data is too easy to learn from
SHORTCUT_LIMIT = 0.90

XGB_PARAMS = {
    "objective":        "binary:logistic",
    "eval_metric":      "auc",
    "tree_method":      "hist",
    "learning_rate":    0.08,
    "subsample":        0.8,
    "colsample_bytree": 0.8,
    "min_child_weight": 3,
    "gamma":            0.1,
    "reg_alpha":        0.05,
    "reg_lambda":       1.0,
    "seed":             42,
}
DEPTHS             = (4, 6, 8, 10)      # compared on the validation set
MAX_ROUNDS         = 3_000
STOPPING_ROUNDS    = 50
MEDIUM_FALSE_ALARMS = 0.10
HIGH_FALSE_ALARMS   = 0.02


def load(name: str) -> pd.DataFrame:
    """Rows of one set.  The test set is refused here on purpose."""
    if name not in ("train", "validation"):
        raise ValueError("Training may only read the training and validation sets.")
    return pd.read_parquet(DATASET, filters=[("set", "==", name)])


# ---------------------------------------------------------------------------
# Shortcuts
# ---------------------------------------------------------------------------

def check_shortcuts() -> dict:
    """Compare the classes and score every feature alone, on the training set."""
    rows = load("train")
    features = feature_frame(rows["clean"])
    labels = rows["label"].to_numpy()
    after_scheme = rows["clean"].str.split("://", n=1).str[1]

    traits = pd.DataFrame({
        "uses_https": features["has_https"] == 1,
        "starts_with_www": after_scheme.str.startswith("www."),
        "has_path": features["path_length"] > 0,
        # Not a model input: almost no legitimate row has a query
        "had_query_before_removal": rows["clean"].str.contains("?", regex=False),
        "free_hosting": features["has_free_hosting"] == 1,
    })
    report = {
        "set": "train", "rows": len(rows),
        "share_with_trait": {
            trait: {name: round(float(traits.loc[labels == value, trait].mean()), 4)
                    for name, value in (("phishing", 1), ("legitimate", 0))}
            for trait in traits},
        "url_length_quartiles": {
            name: [float(v) for v in features.loc[labels == value, "url_length"].quantile([.25, .5, .75])]
            for name, value in (("phishing", 1), ("legitimate", 0))},
        "single_feature": {},
    }
    extra = traits[["starts_with_www", "has_path"]].astype(float)
    for name, values in {**features, **extra}.items():
        auc = roc_auc_score(labels, values)
        alone = best_single_threshold(labels, values)
        report["single_feature"][name] = {
            "auc_roc": round(float(max(auc, 1 - auc)), 4),
            "balanced_accuracy": round(alone["balanced_accuracy"], 4), "rule": alone["rule"]}
    report["single_feature"] = dict(sorted(
        report["single_feature"].items(), key=lambda item: -item[1]["balanced_accuracy"]))
    report["https_www_path_together"] = _score_shape_alone(traits, labels)
    report["limit"] = SHORTCUT_LIMIT
    report["features_over_the_limit"] = [
        name for name, found in report["single_feature"].items()
        if max(found["auc_roc"], found["balanced_accuracy"]) >= SHORTCUT_LIMIT]
    _save(SHORTCUTS_JSON, report)
    print(json.dumps(report, indent=2))
    return report


def _score_shape_alone(traits: pd.DataFrame, labels: np.ndarray) -> dict:
    """
    How far https, www and "has a path" get without looking at anything else.

    Each of the eight combinations is scored by its share of phishing in the
    training set, then measured on the validation set.
    """
    names = ["uses_https", "starts_with_www", "has_path"]
    balance = np.where(labels == 1, 0.5 / (labels == 1).mean(), 0.5 / (labels == 0).mean())
    table = pd.DataFrame({"phishing": balance * labels, "all": balance}).groupby(
        [traits[name] for name in names]).sum()
    share = table["phishing"] / table["all"]

    rows = load("validation")
    after_scheme = rows["clean"].str.split("://", n=1).str[1].str.split("?", n=1).str[0]
    found = pd.MultiIndex.from_arrays([
        rows["clean"].str.startswith("https"), after_scheme.str.startswith("www."),
        after_scheme.str.rstrip("/").str.contains("/")])
    result = measure(rows["label"], share.reindex(found).fillna(0.5).to_numpy(), 0.5, rows["domain"])
    return {name: result[name] for name in ("balanced_accuracy", "auc_roc")}


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------

def url_parts(features: pd.DataFrame) -> dict[str, np.ndarray]:
    """Groups reported separately, because the classes differ in these traits."""
    https = (features["has_https"] == 1).to_numpy()
    path = (features["path_length"] > 0).to_numpy()
    return {"https_only": https, "with_path": path, "homepages": ~path}


def path_weights(features: pd.DataFrame, labels: np.ndarray) -> np.ndarray:
    """
    Weights that balance the labels among homepages and among other pages.

    Both groups keep their share of the total weight.
    """
    groups = pd.DataFrame({"path": features["path_length"].to_numpy() > 0, "label": labels})
    same_path = groups.groupby("path")["label"].transform("size")
    same_both = groups.groupby(["path", "label"])["label"].transform("size")
    return (same_path / same_both / 2).to_numpy()


def choose_cutoffs(labels: np.ndarray, scores: np.ndarray) -> RiskCutoffs:
    """The lowest cut-offs that keep false alarms at or under the two limits."""
    legitimate = scores[labels == 0]
    candidates = np.arange(1, 1000) / 1000
    medium = next(limit for limit in candidates
                  if (legitimate >= limit).mean() <= MEDIUM_FALSE_ALARMS)
    # HIGH_RISK starts above its cut-off, MEDIUM_RISK at its cut-off
    high = next(limit for limit in candidates
                if limit > medium and (legitimate > limit).mean() <= HIGH_FALSE_ALARMS)
    return RiskCutoffs(float(medium), float(high))


def risk_levels(labels: np.ndarray, raw: np.ndarray, cutoffs: RiskCutoffs, domains,
                repeats: int = 1000) -> dict:
    """Measure the warnings the app gives, from the converted scores."""
    scores = np.array([cutoffs.convert(float(value)) for value in raw])
    return {"medium_or_high": measure(labels, scores, MEDIUM_FROM, domains, repeats),
            "high": measure(labels, scores, float(np.nextafter(HIGH_ABOVE, 1)), domains, repeats)}


def train() -> None:
    shortcuts = json.loads(SHORTCUTS_JSON.read_text(encoding="utf-8"))
    if shortcuts["features_over_the_limit"]:
        raise SystemExit("One feature nearly solves the data. Fix the data before training.")

    sets = {name: load(name) for name in ("train", "validation")}
    inputs = {name: feature_frame(rows["clean"]) for name, rows in sets.items()}
    labels = {name: rows["label"].to_numpy() for name, rows in sets.items()}
    weights = {name: path_weights(inputs[name], labels[name]) for name in sets}
    data = {name: xgb.DMatrix(inputs[name], label=labels[name], weight=weights[name],
                              feature_names=FEATURE_NAMES)
            for name in sets}

    compared, best = {}, None
    for depth in DEPTHS:
        model = xgb.train({**XGB_PARAMS, "max_depth": depth}, data["train"], MAX_ROUNDS,
                          evals=[(data["validation"], "validation")],
                          early_stopping_rounds=STOPPING_ROUNDS, verbose_eval=False)
        compared[depth] = {"weighted_validation_auc": round(model.best_score, 4),
                           "trees": model.best_iteration + 1}
        print(f"  depth {depth}: {compared[depth]}")
        if best is None or model.best_score > best.best_score:
            best, best_depth = model, depth

    # Keep only the trees up to the best round, so every reader gets the same scores
    best = best[: best.best_iteration + 1]
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    best.save_model(str(MODEL_PATH))

    scores = best.predict(data["validation"])
    cutoffs = choose_cutoffs(labels["validation"], scores)
    details = {"version": VERSION, "model_sha256": model_checksum(MODEL_PATH),
               "features": FEATURE_NAMES, "risk_cutoffs": cutoffs._asdict()}
    _save(details_path(MODEL_PATH), details)

    domains = sets["validation"]["domain"]
    report = {
        **details,
        "params": {**XGB_PARAMS, "max_depth": best_depth}, "depths_compared": compared,
        "validation": risk_levels(labels["validation"], scores, cutoffs, domains),
        "validation_parts": {
            part: risk_levels(labels["validation"][mask], scores[mask], cutoffs, domains[mask], 300)
            for part, mask in url_parts(inputs["validation"]).items()},
    }
    _save(MODEL_JSON, report)
    _save_importance_plot(best)
    print(json.dumps({key: report[key] for key in ("depths_compared", "risk_cutoffs", "validation")},
                     indent=2))


def _save(path: Path, report: dict) -> None:
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def _save_importance_plot(booster: xgb.Booster) -> None:
    """Horizontal bar chart of feature importances (skipped without matplotlib)."""
    try:
        import matplotlib
        matplotlib.use("Agg")           # works without a screen
        import matplotlib.pyplot as plt
    except ImportError:
        print("  matplotlib is not installed: no importance plot.")
        return
    gains = sorted(booster.get_score(importance_type="gain").items(), key=lambda item: item[1])
    figure, axes = plt.subplots(figsize=(10, 8))
    axes.barh([name for name, _ in gains], [gain for _, gain in gains], color="#E63946")
    axes.set_xlabel("Feature importance (gain)")
    axes.set_title("URL model: feature importance")
    figure.tight_layout()
    figure.savefig(str(IMPORTANCE_PNG), dpi=150)
    plt.close(figure)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the URL model.")
    parser.add_argument("command", choices=["check", "train"])
    {"check": check_shortcuts, "train": train}[parser.parse_args().command]()
