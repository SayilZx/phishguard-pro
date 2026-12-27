"""
scripts/measure_link_signals.py
===============================
Measures every group of signals of backend/url_extractor/link_signals.py alone, and the
model that reads the characters of a link.

    python scripts/measure_link_signals.py

Each group is added to the features of version 2.1.  That base is trained again here on
the training data of version 3, so nothing but the added columns differs.  Version 2.1
itself is measured too.  All models get the limit that gives 5% (and 1%) false alarms by
the plan's rate, see scripts/url_plan_v3.py.  Intervals are 95%, by registered domain; a
difference compares two models on the same drawn domains.

Parts of the validation data that are measured apart:
  new period    September and October 2026.  False alarms on the random pool of the crawl.
  ... no company names  The same without phishing links that name a listed company: one
                campaign has 668 of them, and it decides how good a lookalike signal looks.
  PhreshPhish   2024 and 2025, the source that version 2.1 was trained on.

Reads training and validation rows only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.feature_extractor import FEATURE_NAMES
from backend.url_extractor.link_signals import QUERY_SIGNALS, SIGNAL_GROUPS, SIGNAL_NAMES, signal_features
from backend.url_extractor.link_text_model import LetterGroups, link_text
from scripts.train_url_model_v3 import (
    HASH_BITS, PENALTY, PROCESSED, SOURCE_POWER, TREE_PARAMS, V2_1, fit_letter_groups, fit_trees, load_rows,
    row_weights, tree_margin, validation_parts,
)
from scripts.url_metrics import feature_frame
from scripts.url_plan_v3 import at_fixed_alarms

BASE = "2.1 features"
# A number counts as "there" from this value on
THERE_FROM = {"hyphens_in_name": 2, "names_in_front": 3, "longest_name": 20}


def how_often(signals: pd.DataFrame, rows: pd.DataFrame, parts: dict) -> dict:
    """On how many phishing and genuine links a signal is there."""
    report = {}
    for name in signals:
        there = signals[name].to_numpy() >= THERE_FROM.get(name, 1)
        report[name] = {} if name not in THERE_FROM else {"counted_from": THERE_FROM[name]}
        for part, (phishing, genuine) in parts.items():
            report[name][part] = {
                word: {"links": int((there & mask).sum()), "share": round(float(there[mask].mean()), 5),
                       "sites": int(rows["domain"][there & mask].nunique())}
                for word, mask in (("phishing", phishing), ("genuine", genuine))}
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure each link signal alone.")
    parser.add_argument("--output", type=Path, default=PROCESSED / "url_signals_v3.1.json")
    chosen = parser.parse_args()
    if chosen.output.exists():
        raise SystemExit(f"{chosen.output.name} exists.  Nothing was changed.")

    rows = load_rows()
    labels, homepage = rows["label"].to_numpy(), (rows["kind"] == "homepage").to_numpy()
    train = (rows["set"] == "train").to_numpy()
    parts = {name: (part["phishing"], part["genuine"]) for name, part in validation_parts(rows).items()}
    base = feature_frame(rows["clean"])
    signals = pd.DataFrame([signal_features(url) for url in rows["clean"]], index=rows.index)
    weights = row_weights(rows[train], SOURCE_POWER)

    def trees(columns: pd.DataFrame) -> np.ndarray:
        table = columns.to_numpy(np.float32)
        return tree_margin(fit_trees(table[train], labels[train], weights, list(columns), TREE_PARAMS), table)

    fair = [name for name in SIGNAL_NAMES if name not in QUERY_SIGNALS]
    scores = {BASE: trees(base),
              "2.1 itself": xgb.Booster(model_file=str(V2_1)).predict(xgb.DMatrix(base, feature_names=FEATURE_NAMES))}
    for name, columns in SIGNAL_GROUPS.items():
        scores[f"+ {name}"] = trees(base.join(signals[[one for one in columns if one in fair]]))
    scores["+ all four groups"] = trees(base.join(signals[fair]))
    letters = LetterGroups.columns([link_text(url) for url in rows["clean"]], HASH_BITS)
    text = fit_letter_groups(letters[train], labels[train], weights, PENALTY)
    reading = letters @ text.weights + text.bias
    scores["letter groups alone"] = reading
    scores["+ letter groups"] = scores[BASE] + 2 * reading
    scores["+ all four groups + letter groups"] = scores["+ all four groups"] + 2 * reading

    report = {"training_rows": int(train.sum()),
              "measure": "caught by the plan's rate at 5% and at 1% false alarms",
              "how_often": how_often(signals[fair], rows, parts), "parts": {}}
    for name, (phishing, genuine) in parts.items():
        found = at_fixed_alarms(scores, phishing, genuine, homepage, rows["domain"], BASE)
        report["parts"][name] = {"phishing": int(phishing.sum()), "genuine": int(genuine.sum()), "models": found}
        print(name)
        for model, levels in found.items():
            print(f"  {model:36}" + "  ".join(
                f"{level}: {value['caught']:.1%} {value['ci95']} "
                + " ".join(f"{more['value']:+.1%} {more['ci95']}" for key, more in value.items() if key.startswith("more"))
                for level, value in levels.items()), flush=True)
    chosen.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
