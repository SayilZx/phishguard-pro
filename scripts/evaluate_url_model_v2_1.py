"""
scripts/evaluate_url_model_v2_1.py
==================================
The one measurement of URL model v2.1, next to v2, on rows never used before.

    python scripts/evaluate_url_model_v2_1.py cutoffs   # v2 cut-offs, validation only
    python scripts/evaluate_url_model_v2_1.py test      # once, when all is final
    python scripts/evaluate_url_model_v2_1.py difference  # v2.1 minus v2, same rows

``difference`` was written after the test, to say whether the small gap between the
models is more than chance.  It changes no model, cut-off or test result.
``test`` refuses to run again while its result file exists.  It needs
fresh_test.parquet and fresh_pages.csv from scripts/build_url_dataset.py.

Three ways to give risk levels are measured on the same rows:
  v2.1            The new model with its cut-offs, as the app shows them.
  v2              The earlier model as the app used it: raw score, 0.40 and 0.70.
  v2_new_cutoffs  The earlier model with cut-offs chosen by the rule of v2.1.
                  It shows how much of a difference comes from the cut-offs.

These rows are not like those of the first test (evaluate_url_model.py), so the
numbers of the two tests must not be compared with each other.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.feature_extractor import FEATURE_NAMES, _FREE_HOSTING_PLATFORMS
from backend.url_extractor.url_risk import (
    HIGH_ABOVE, MEDIUM_FROM, RiskCutoffs, load_cutoffs, model_checksum,
)
from backend.utils.helpers import extract_hostname
from scripts.build_url_dataset import RAW_DIR, describe_url
from scripts.evaluate_url_model import defang, wilson
from scripts.train_xgboost import PROCESSED_DIR, choose_cutoffs, load, risk_levels
from scripts.url_metrics import feature_frame

MODEL_NEW    = PROJECT_ROOT / "models" / "xgboost_url_classifier.json"
MODEL_V2     = PROJECT_ROOT / "models" / "xgboost_url_classifier_v2.json"
REPORT_NEW   = PROCESSED_DIR / "url_model_v2.1.json"
REPORT_V2    = PROCESSED_DIR / "url_model_v2.json"
V2_CUTOFFS   = PROCESSED_DIR / "url_model_v2_cutoffs.json"
RESULTS_JSON = PROCESSED_DIR / "url_evaluation_v2.1.json"


def v2_features(urls: pd.Series, features: pd.DataFrame) -> pd.DataFrame:
    """The inputs v2 was trained on: only the last two host labels are the domain."""
    parts = [re.sub(r"^www\.(?=.+\.)", "", extract_hostname(url)).split(".") for url in urls]
    return features.assign(
        num_subdomains=[float(max(0, len(part) - 2)) for part in parts],
        domain_has_digits=[float(bool(re.search(r"\d", part[-2] if len(part) > 1 else part[0])))
                           for part in parts],
        has_free_hosting=[float(".".join(part[-2:]) in _FREE_HOSTING_PLATFORMS) for part in parts])


def load_model(path: Path, report: Path) -> xgb.Booster:
    if model_checksum(path) != json.loads(report.read_text(encoding="utf-8"))["model_sha256"]:
        raise SystemExit(f"{path.name} is not the model described in {report.name}.")
    return xgb.Booster(model_file=str(path))


def predict(model: xgb.Booster, features: pd.DataFrame) -> np.ndarray:
    return model.predict(xgb.DMatrix(features, feature_names=FEATURE_NAMES))


def choose_v2_cutoffs() -> None:
    """The rule of v2.1 applied to v2, on the validation set."""
    rows = load("validation")
    raw = predict(load_model(MODEL_V2, REPORT_V2), v2_features(rows["clean"], feature_frame(rows["clean"])))
    cutoffs = choose_cutoffs(rows["label"].to_numpy(), raw)
    save(V2_CUTOFFS, {"model_sha256": model_checksum(MODEL_V2), "chosen_on": "validation",
                      "risk_cutoffs": cutoffs._asdict()})
    print(cutoffs)


def versions(urls: pd.Series) -> dict[str, tuple[np.ndarray, RiskCutoffs]]:
    """Raw scores and cut-offs of the three ways to give risk levels."""
    features = feature_frame(urls)
    v2 = predict(load_model(MODEL_V2, REPORT_V2), v2_features(urls, features))
    chosen = json.loads(V2_CUTOFFS.read_text(encoding="utf-8"))["risk_cutoffs"]
    return {"v2.1": (predict(load_model(MODEL_NEW, REPORT_NEW), features), load_cutoffs(MODEL_NEW)),
            "v2": (v2, RiskCutoffs(MEDIUM_FROM, HIGH_ABOVE)),
            "v2_new_cutoffs": (v2, RiskCutoffs(**chosen))}


def measure_rows(rows: pd.DataFrame) -> dict:
    labels, domains = rows["label"].to_numpy(), rows["domain"]
    https = rows["clean"].str.startswith("https://").to_numpy()
    path = rows["clean"].str.contains(r"^https?://[^/?]+/[^?]", regex=True).to_numpy()
    parts = {"all": np.ones(len(rows), bool), "https": https, "http": ~https,
             "with_path": path, "homepages": ~path}
    found = versions(rows["clean"])
    raw, cutoffs = found["v2.1"]
    write_mistakes(rows, np.array([cutoffs.convert(float(value)) for value in raw]))
    return {"rows_with_trait": {
                trait: {name: round(float(mask[labels == value].mean()), 4)
                        for name, value in (("phishing", 1), ("legitimate", 0))}
                for trait, mask in {**{name: parts[name] for name in ("https", "with_path")},
                                    "www": rows["clean"].str.contains(r"^https?://www\.", regex=True)}.items()},
            **{part: {name: risk_levels(labels[mask], raw[mask], cutoffs, domains[mask],
                                        1000 if part == "all" else 300)
                      for name, (raw, cutoffs) in found.items()}
               for part, mask in parts.items()}}


def write_mistakes(rows: pd.DataFrame, scores: np.ndarray) -> None:
    wrong = (scores >= MEDIUM_FROM) != (rows["label"] == 1)
    pd.DataFrame({
        "mistake": np.where(rows["label"][wrong] == 1, "missed phishing", "false alarm"),
        "score": scores[wrong], "url": rows["clean"][wrong].map(defang),
    }).sort_values("score").to_csv(RAW_DIR / "mistakes_fresh_test.csv", index=False)


def measure_pages(rows: pd.DataFrame) -> dict:
    """False alarms on ordinary pages.  Only site names are published."""
    found = versions(pd.Series([describe_url(url)[0] for url in rows["url"]]))
    report: dict = {}
    for name, (raw, cutoffs) in found.items():
        scores = np.array([cutoffs.convert(float(value)) for value in raw])
        report[name] = {}
        for region in ("Nigerian", "Other"):
            here = (rows["region"] == region).to_numpy()
            warned = {"medium_or_high": here & (scores >= MEDIUM_FROM), "high": here & (scores > HIGH_ABOVE)}
            report[name][region] = {"pages": int(here.sum()), **{
                level: {"count": int(mask.sum()), "ci95": wilson(int(mask.sum()), int(here.sum()))}
                for level, mask in warned.items()},
                "warned": [{"group": row.group, "site": row.site, "score": float(score)}
                           for row, score in zip(rows[warned["medium_or_high"]].itertuples(),
                                                 scores[warned["medium_or_high"]])]}
    return report


def test() -> None:
    if RESULTS_JSON.exists():
        raise SystemExit(f"{RESULTS_JSON.name} exists: the fresh test has already been used.")
    rows, pages = pd.read_parquet(RAW_DIR / "fresh_test.parquet"), pd.read_csv(RAW_DIR / "fresh_pages.csv")
    report = {"measured": datetime.now(tz=timezone.utc).date().isoformat(),
              "model_sha256": {"v2.1": model_checksum(MODEL_NEW), "v2": model_checksum(MODEL_V2)},
              "fresh_test": measure_rows(rows), "ordinary_pages": measure_pages(pages)}
    save(RESULTS_JSON, report)


def difference(repeats: int = 500) -> None:
    """v2.1 minus v2 with cut-offs by the same rule, with paired 95% intervals."""
    rows = pd.read_parquet(RAW_DIR / "fresh_test.parquet")
    labels = rows["label"].to_numpy()
    found = versions(rows["clean"])
    models = []
    for name in ("v2.1", "v2_new_cutoffs"):
        raw, cutoffs = found[name]
        order = np.argsort(raw, kind="stable")
        models.append((raw >= cutoffs.medium, raw > cutoffs.high, order,
                       np.unique(raw[order], return_inverse=True)[1]))

    def gaps(weights: np.ndarray) -> list[float]:
        values = []
        for medium, high, order, ties in models:
            phishing, legitimate = weights * (labels == 1), weights * (labels == 0)
            positive = np.bincount(ties, phishing[order])
            negative = np.bincount(ties, legitimate[order])
            below = np.cumsum(negative) - negative
            values.append([
                (positive * (below + negative / 2)).sum() / (positive.sum() * negative.sum()),
                *(np.average(warned, weights=part) for warned in (medium, high)
                  for part in (legitimate, phishing))])
        return list(np.subtract(*values))

    groups = pd.factorize(rows["domain"])[0]
    count, chance = groups.max() + 1, np.random.default_rng(42)
    samples = np.array([gaps(chance.multinomial(count, np.full(count, 1 / count))[groups])
                        for _ in range(repeats)])
    names = ("auc_roc", "medium_false_alarm_rate", "medium_recall", "high_false_alarm_rate",
             "high_recall")
    report = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
    report["v2.1_minus_v2_new_cutoffs"] = {
        name: {"value": round(float(value), 4),
               "ci95": [round(float(v), 4) for v in np.percentile(samples[:, i], [2.5, 97.5])]}
        for i, (name, value) in enumerate(zip(names, gaps(np.ones(len(rows)))))}
    save(RESULTS_JSON, report)
    print(json.dumps(report["v2.1_minus_v2_new_cutoffs"], indent=1))


def save(path: Path, report: dict) -> None:
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Measure URL model v2.1.")
    parser.add_argument("command", choices=["cutoffs", "test", "difference"])
    {"cutoffs": choose_v2_cutoffs, "test": test, "difference": difference}[parser.parse_args().command]()
