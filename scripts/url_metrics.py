"""
scripts/url_metrics.py
======================
Measurements shared by the URL training and evaluation scripts.

Confidence intervals come from a bootstrap over registered domains, not over
single URLs: pages of one domain look alike, so counting them as independent
would make the intervals too narrow.
"""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.feature_extractor import FEATURE_NAMES, extract_model_features

RATES = ("balanced_accuracy", "accuracy", "precision", "recall", "false_alarm_rate")


def feature_frame(urls: pd.Series, extract=extract_model_features) -> pd.DataFrame:
    """The model's input columns for every URL."""
    return pd.DataFrame([extract(url) for url in urls],
                        columns=FEATURE_NAMES, index=urls.index).astype(float)


def rates(tn, fp, fn, tp) -> dict:
    """Rates from a confusion matrix; also works on arrays of matrices."""
    with np.errstate(divide="ignore", invalid="ignore"):
        recall = tp / (tp + fn)
        false_alarms = fp / (fp + tn)
        return {
            "balanced_accuracy": (recall + 1 - false_alarms) / 2,
            "accuracy": (tp + tn) / (tp + tn + fp + fn),
            "precision": tp / (tp + fp),
            "recall": recall,
            "false_alarm_rate": false_alarms,
        }


def _confusion(labels, warned, weights=None):
    pairs = ((0, 0), (0, 1), (1, 0), (1, 1))
    weights = np.ones(len(labels)) if weights is None else weights
    return [weights[(labels == label) & (warned == warning)].sum() for label, warning in pairs]


def measure(labels, scores, threshold: float, domains, repeats: int = 1000, seed: int = 42) -> dict:
    """
    All reported numbers for one set of scores, with 95% confidence intervals.

    Args:
        labels:    1 = phishing, 0 = legitimate.
        scores:    Model scores; ``score >= threshold`` is a warning.
        threshold: Chosen on the validation set, never on the data measured here.
        domains:   Registered domain of each row, the unit of the bootstrap.
    """
    labels, scores = np.asarray(labels), np.asarray(scores, dtype=float)
    warned = (scores >= threshold).astype(int)
    tn, fp, fn, tp = (int(value) for value in _confusion(labels, warned))
    phishing = tp + fn
    baseline = max(phishing, len(labels) - phishing) / len(labels)

    groups = pd.factorize(np.asarray(domains))[0]
    # Each domain contributes its own small confusion matrix
    cells = np.zeros((groups.max() + 1, 4))
    np.add.at(cells, (groups, labels * 2 + warned), 1)
    chance = np.random.default_rng(seed)
    drawn = np.array([
        chance.multinomial(len(cells), np.full(len(cells), 1 / len(cells))) @ cells
        for _ in range(repeats)])
    samples = rates(*drawn.T)
    samples["auc_roc"] = _auc_samples(labels, scores, groups, chance, min(repeats, 300))

    values = {**rates(*(np.float64(v) for v in (tn, fp, fn, tp))),
              "auc_roc": roc_auc_score(labels, scores)}
    return {
        "rows": len(labels), "phishing": phishing, "legitimate": len(labels) - phishing,
        "domains": len(cells), "threshold": threshold,
        "confusion_matrix": {"true_negative": tn, "false_positive": fp,
                             "false_negative": fn, "true_positive": tp},
        "always_guess_bigger_class_accuracy": round(baseline, 4),
        **{name: {"value": round(float(value), 4),
                  "ci95": [round(float(v), 4)
                           for v in np.nanpercentile(samples[name], [2.5, 97.5])]}
           for name, value in values.items()},
    }


def _auc_samples(labels, scores, groups, chance, repeats: int) -> np.ndarray:
    """AUC under domain resampling, computed from sorted scores with weights."""
    order = np.argsort(scores, kind="stable")
    labels, scores, groups = labels[order], scores[order], groups[order]
    _, ties = np.unique(scores, return_inverse=True)
    count = groups.max() + 1
    results = np.empty(repeats)
    for index in range(repeats):
        weights = chance.multinomial(count, np.full(count, 1 / count))[groups]
        positive = np.bincount(ties, weights * (labels == 1))
        negative = np.bincount(ties, weights * (labels == 0))
        below = np.cumsum(negative) - negative
        results[index] = (positive * (below + negative / 2)).sum() / (positive.sum() * negative.sum())
    return results


def best_single_threshold(labels, values) -> dict:
    """Best balanced accuracy of one feature used alone, in either direction."""
    labels, values = np.asarray(labels), np.asarray(values, dtype=float)
    order = np.argsort(values, kind="stable")
    ordered, positive = values[order], labels[order] == 1
    caught = np.cumsum(positive[::-1])[::-1] / positive.sum()
    alarms = np.cumsum(~positive[::-1])[::-1] / (~positive).sum()
    first = np.concatenate([[True], ordered[1:] != ordered[:-1]])
    scores = (caught + 1 - alarms) / 2
    high = np.where(first, scores, 0.5)
    low = np.where(first, 1 - scores, 0.5)
    higher = high.max() >= low.max()
    at = int((high if higher else low).argmax())
    return {"balanced_accuracy": float(max(high.max(), low.max())),
            "rule": f"{'>=' if higher else '<'} {ordered[at]:g}"}
