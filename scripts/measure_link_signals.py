"""
scripts/measure_link_signals.py
===============================
Measures every signal of backend/url_extractor/link_signals.py alone.

    python scripts/measure_link_signals.py --data FILE --output FILE

For each signal: how often it is there on phishing and on genuine links of the
validation set.  For each group: how much more phishing is caught at 5% and at 1%
false alarms when the group is added to the features of version 2.1.  The model
that reads characters is measured the same way.

The base is trained again here on the same features, with the settings of 2.1 and a
fixed number of trees, so that nothing but the added columns differs.  Intervals are
95%, by registered domain; the one of a difference compares both models on the same
drawn domains.

Reads training and validation rows only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.feature_extractor import FEATURE_NAMES
from backend.url_extractor.link_signals import QUERY_SIGNALS, SIGNAL_GROUPS, SIGNAL_NAMES, signal_features
from backend.url_extractor.link_text_model import LetterGroups, link_text
from scripts.train_url_model_v3 import (
    DEFAULT_DATA, HASH_BITS, PROCESSED, TREE_PARAMS, at_fixed_alarms, cutoff_for, fit_letter_groups,
    fit_trees, load, path_weights, periods, short, tree_margin,
)
from scripts.url_metrics import feature_frame

PARAMS = {**TREE_PARAMS, "max_depth": 8}        # as in version 2.1
REPEATS = 300
# A number counts as "there" from this value on
THERE_FROM = {"hyphens_in_name": 2, "names_in_front": 3, "longest_name": 20}


def how_often(signals: pd.DataFrame, rows: pd.DataFrame, valid: np.ndarray) -> dict:
    """Share of phishing and of genuine links with each signal, on the validation set."""
    labels, report = rows["label"].to_numpy(), {}
    for name in signals:
        there = signals[name].to_numpy() >= THERE_FROM.get(name, 1)
        counts = {word: int((there & valid & (labels == value)).sum())
                  for word, value in (("phishing", 1), ("genuine", 0))}
        report[name] = {
            **{f"{word}_links": count for word, count in counts.items()},
            "phishing_share": round(counts["phishing"] / int((valid & (labels == 1)).sum()), 5),
            "genuine_share": round(counts["genuine"] / int((valid & (labels == 0)).sum()), 5),
            "sites": int(rows["domain"][there & valid].nunique())}
        if name in THERE_FROM:
            report[name]["counted_from"] = THERE_FROM[name]
        if name in QUERY_SIGNALS:
            report[name]["note"] = "Not a fair comparison if the genuine links lost their queries."
    return report


def gain(labels, base, new, domains, share: float) -> dict:
    """How much more phishing ``new`` catches than ``base`` at the same share of false alarms."""
    groups = pd.factorize(np.asarray(domains))[0]
    phishing, count = labels == 1, groups.max() + 1

    def caught(scores, weights) -> float:
        order = np.argsort(-scores[~phishing], kind="stable")
        alarms = np.cumsum(weights[~phishing][order])
        limit = scores[~phishing][order][np.searchsorted(alarms, share * alarms[-1])]
        return weights[phishing][scores[phishing] > limit].sum() / weights[phishing].sum()

    chance = np.random.default_rng(42)
    drawn = [chance.multinomial(count, np.full(count, 1 / count))[groups] for _ in range(REPEATS)]
    changes = [caught(new, weights) - caught(base, weights) for weights in drawn]
    one = np.ones(len(labels))
    return {"value": round(float(caught(new, one) - caught(base, one)), 4),
            "ci95": [round(float(value), 4) for value in np.percentile(changes, [2.5, 97.5])]}


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure each link signal alone.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--output", type=Path, default=PROCESSED / "url_signals_provisional.json")
    chosen = parser.parse_args()

    rows = load(chosen.data)
    labels = rows["label"].to_numpy()
    base = feature_frame(rows["clean"])
    signals = pd.DataFrame([signal_features(url) for url in rows["clean"]], index=rows.index)
    texts = [link_text(url) for url in rows["clean"]]
    letters = LetterGroups.columns(texts, HASH_BITS)
    has_path = np.array([bool(text[2]) for text in texts])

    fair = [name for name in SIGNAL_NAMES if name not in QUERY_SIGNALS]
    sets = {group: [name for name in names if name in fair] for group, names in SIGNAL_GROUPS.items()}
    added = {**sets, "all four groups": fair}
    report = {"rows": len(rows), "how_often": how_often(signals, rows, (rows["set"] == "validation").to_numpy()),
              "periods": {}}
    for period, (train, valid) in periods(rows).items():
        weights, truth = path_weights(has_path[train], labels[train]), labels[valid]
        domains = rows["domain"][valid]

        def fitted(columns: pd.DataFrame) -> np.ndarray:
            table = columns.to_numpy(np.float32)
            model = fit_trees(table[train], labels[train], weights, list(columns), PARAMS)
            return tree_margin(model, table[valid])

        old = fitted(base)
        scores = {"features of 2.1": old,
                  "features of 2.1 without http and https": fitted(base.drop(columns=["has_http", "has_https"]))}
        for name, columns in added.items():
            scores[f"+ {name}"] = fitted(base.join(signals[columns]))
        text = fit_letter_groups(letters[train], labels[train], weights, 16.0)
        reading = letters[valid] @ text.weights + text.bias
        scores["letter groups alone"] = reading
        scores["+ letter groups"] = old + reading
        scores["+ all four groups + letter groups"] = scores["+ all four groups"] + reading

        found = report["periods"][period] = {}
        print(period)
        for name, value in scores.items():
            found[name] = at_fixed_alarms(truth, value, domains, REPEATS)
            if name != "features of 2.1":
                found[name]["more_caught_than_2.1_features"] = {
                    f"{share:.0%}": gain(truth, old, value, domains, share) for share in (0.05, 0.01)}
            more = found[name].get("more_caught_than_2.1_features", {})
            print(f"  {name:42} {short({k: found[name][k] for k in ('5%', '1%')})}   "
                  + "  ".join(f"{v['value']:+.1%} {v['ci95']}" for v in more.values()), flush=True)
        # The two kinds of link that the skew of the data hides
        genuine, http = truth == 0, rows["clean"][valid].str.startswith("http://").to_numpy()
        found["genuine http links flagged at 5% false alarms"] = {
            "links": int((genuine & http).sum()),
            **{name: round(float((value[genuine & http] >= cutoff_for(value[genuine], 0.05)).mean()), 4)
               for name, value in scores.items()}} if (genuine & http).any() else None
        found["phishing https links caught at 5% false alarms"] = {
            "links": int((~genuine & ~http).sum()),
            **{name: round(float((value[~genuine & ~http] >= cutoff_for(value[genuine], 0.05)).mean()), 4)
               for name, value in scores.items()}}
        print(json.dumps({key: value for key, value in found.items() if "links" in key}, indent=1))
    for name, value in report["how_often"].items():
        print(f"  {name:28} {value['phishing_share']:>8.2%} {value['genuine_share']:>8.3%}")
    chosen.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
