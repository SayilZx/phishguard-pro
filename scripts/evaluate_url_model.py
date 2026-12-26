"""
scripts/evaluate_url_model.py
=============================
The one final measurement of URL model v2.  Kept as a record: it needs the feature
code of commit 49d427f.  Version 2.1 is measured by evaluate_url_model_v2_1.py.

    python scripts/evaluate_url_model.py

Run it once, when the model and its thresholds are final.  It refuses to run
again while data/processed/url_evaluation_v2.json holds a test result, because choosing
between models by their test result would make that result worthless.

Measured with the thresholds that were chosen on the validation set:
  1. The test set: domains the model never saw, from the newer part of the
     source (from 8 September 2025, the day the older part ends).
  2. A separate check: phishing and ordinary pages from two other sources.
  3. 50 ordinary pages, one from each site in build_url_dataset.ORDINARY_SITES.
The app itself warns from a score of 0.40, so that is measured as "new_app".
Rates are plain shares of the rows, without the weights used in training.
The old training recipe is trained again and measured on the same rows.

Every mistake is written to data/raw/url_v2/mistakes_*.csv.  These files hold
phishing addresses, so they stay out of git and are written as hxxp://site[.]com
to prevent an accidental click.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.feature_extractor import FEATURE_NAMES, extract_features
from scripts.build_url_dataset import RAW_DIR, describe_url
from scripts.train_xgboost import PROCESSED_DIR, url_parts
from scripts.url_metrics import feature_frame, measure

MODEL_PATH    = PROJECT_ROOT / "models" / "xgboost_url_classifier_v2.json"
MODEL_JSON    = PROCESSED_DIR / "url_model_v2.json"
RESULTS_JSON  = PROCESSED_DIR / "url_evaluation_v2.json"
OLD_FEATURES  = PROCESSED_DIR / "url_features.csv"
OLD_THRESHOLD = 0.5

# The app calls a combined score of 0.40 or more MEDIUM_RISK, above 0.70 HIGH_RISK
APP_MEDIUM, APP_HIGH = 0.40, 0.70


def predict(model: xgb.Booster, features: pd.DataFrame) -> np.ndarray:
    return model.predict(xgb.DMatrix(features, feature_names=FEATURE_NAMES))


def train_old_recipe() -> xgb.Booster:
    """
    The recipe of the earlier model: its 11,283 rows, an 80/20 random split and
    early stopping on the test part.  Its URLs were not kept, so rows that are
    also in the new test set cannot be found.  Its built-in legitimate list has
    some of the 50 ordinary sites.  Both could only help this model.
    """
    rows = pd.read_csv(OLD_FEATURES)
    features, labels = rows[FEATURE_NAMES].astype(float), rows["label"]
    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.20, stratify=labels, random_state=42)
    weight = round(max(0.1, min((y_train == 0).sum() / (y_train == 1).sum(), 10.0)), 4)
    model = xgb.train(
        {"objective": "binary:logistic", "eval_metric": ["logloss", "auc"],
         "tree_method": "hist", "max_depth": 6, "learning_rate": 0.08, "subsample": 0.8,
         "colsample_bytree": 0.8, "min_child_weight": 3, "gamma": 0.1, "reg_alpha": 0.05,
         "reg_lambda": 1.0, "scale_pos_weight": weight},
        xgb.DMatrix(x_train, label=y_train), 500,
        evals=[(xgb.DMatrix(x_test, label=y_test), "eval")],
        early_stopping_rounds=30, verbose_eval=False)
    return model[: model.best_iteration + 1]


def app_view(labels: np.ndarray, scores: np.ndarray) -> dict:
    """What a user of the app sees when only the URL check runs."""
    return {
        name: {"low_risk": round(float((scores[labels == value] < APP_MEDIUM).mean()), 4),
               "high_risk": round(float((scores[labels == value] > APP_HIGH).mean()), 4)}
        for name, value in (("phishing", 1), ("legitimate", 0)) if (labels == value).any()}


def precision_when_rare(result: dict, share: float) -> float:
    """Expected precision if only ``share`` of all scanned URLs were phishing."""
    caught = result["recall"]["value"] * share
    alarms = result["false_alarm_rate"]["value"] * (1 - share)
    return round(caught / (caught + alarms), 4)


def compare(rows: pd.DataFrame, name: str, new: xgb.Booster, old: xgb.Booster,
            thresholds: dict) -> dict:
    """Measure both models on the same rows and write the new model's mistakes."""
    features, labels = feature_frame(rows["clean"]), rows["label"].to_numpy()
    # The old model was trained and used with the query, so it gets the query here
    scores = {"new": predict(new, features),
              "old_recipe": predict(old, feature_frame(rows["clean"], extract_features))}
    report = {
        f"new_{kind}": measure(labels, scores["new"], value, rows["domain"])
        for kind, value in {**thresholds, "app": APP_MEDIUM}.items()}
    report["old_recipe"] = measure(labels, scores["old_recipe"], OLD_THRESHOLD, rows["domain"])
    for result in report.values():
        result["precision_if_1_percent_is_phishing"] = precision_when_rare(result, 0.01)

    report["new_balanced_on_parts"] = {
        part: measure(labels[mask], scores["new"][mask], thresholds["balanced"],
                      rows["domain"][mask], repeats=300)
        for part, mask in url_parts(features).items()}
    report["rows_with_trait"] = {
        trait: {name: round(float(found[labels == value].mean()), 4)
                for name, value in (("phishing", 1), ("legitimate", 0))}
        for trait, found in {
            "https": (features["has_https"] == 1).to_numpy(),
            "www": rows["clean"].str.contains(r"^https?://www\.", regex=True).to_numpy(),
            "path": (features["path_length"] > 0).to_numpy(),
            "query": rows["clean"].str.contains("?", regex=False).to_numpy()}.items()}
    report["app_view"] = {model: app_view(labels, values) for model, values in scores.items()}

    write_mistakes(rows.assign(score=scores["new"]), name, thresholds["balanced"])
    return report


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def write_mistakes(rows: pd.DataFrame, name: str, threshold: float) -> None:
    warned = rows["score"] >= threshold
    wrong = rows[warned != (rows["label"] == 1)].sort_values("score")
    pd.DataFrame({
        "mistake": np.where(wrong["label"] == 1, "missed phishing", "false alarm"),
        "score": wrong["score"].round(4), "url": wrong["clean"].map(defang),
    }).to_csv(RAW_DIR / f"mistakes_{name}.csv", index=False)


def check_ordinary_pages(new: xgb.Booster, old: xgb.Booster, thresholds: dict) -> dict:
    rows = pd.read_csv(RAW_DIR / "ordinary_pages.csv")
    rows["clean"] = [describe_url(url)[0] for url in rows["url"]]
    rows["new"] = predict(new, feature_frame(rows["clean"]))
    rows["old_recipe"] = predict(old, feature_frame(rows["clean"], extract_features))
    without_scheme = rows["clean"].str.split("://", n=1).str[1]
    rows["typed_without_scheme"] = predict(new, feature_frame(without_scheme))

    limits = {"new_balanced": ("new", thresholds["balanced"]),
              "new_careful": ("new", thresholds["careful"]),
              "new_app": ("new", APP_MEDIUM),
              "new_app_typed_without_scheme": ("typed_without_scheme", APP_MEDIUM),
              "old_recipe": ("old_recipe", OLD_THRESHOLD)}
    report = {"pages": len(rows), "false_alarms": {}}
    for name, (model, limit) in limits.items():
        wrong = rows[rows[model] >= limit]
        report["false_alarms"][name] = {
            "count": len(wrong), "ci95": wilson(len(wrong), len(rows)),
            # Only the site: a page address can hold a name or a token
            "list": [{"group": row.group, "site": row.site, "score": round(float(getattr(row, model)), 4)}
                     for row in wrong.itertuples()]}
    return report


def wilson(count: int, total: int) -> list[float]:
    """95% interval of a share; also sensible for 0 out of 50."""
    z, share = 1.96, count / total
    middle = (share + z * z / (2 * total)) / (1 + z * z / total)
    margin = z * np.sqrt(share * (1 - share) / total + z * z / (4 * total ** 2)) / (1 + z * z / total)
    return [round(float(max(middle - margin, 0)), 4), round(float(min(middle + margin, 1)), 4)]


def main() -> None:
    if RESULTS_JSON.exists() and "test" in json.loads(RESULTS_JSON.read_text(encoding="utf-8")):
        raise SystemExit(f"{RESULTS_JSON.name} exists: the test set has already been used.")
    trained = json.loads(MODEL_JSON.read_text(encoding="utf-8"))
    if hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest() != trained["model_sha256"]:
        raise SystemExit("The model file is not the one described in url_model_v2.json.")

    new, old = xgb.Booster(model_file=str(MODEL_PATH)), train_old_recipe()
    thresholds = trained["thresholds"]
    separate = pd.read_parquet(RAW_DIR / "separate_check.parquet")
    test = pd.read_parquet(RAW_DIR / "dataset.parquet", filters=[("set", "==", "test")])

    report = {"measured": datetime.now(tz=timezone.utc).date().isoformat(),
              "model_sha256": trained["model_sha256"]}
    # The test set comes last, so a problem in the other parts cannot spend it
    report["ordinary_pages"] = check_ordinary_pages(new, old, thresholds)
    report["separate_check"] = compare(separate, "separate_check", new, old, thresholds)
    save(report)
    report["test"] = compare(test, "test", new, old, thresholds)
    save(report)
    print(json.dumps(report, indent=2))


def save(report: dict) -> None:
    RESULTS_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
