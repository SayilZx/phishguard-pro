"""
scripts/url_plan_v3.py
======================
The measurements of data/processed/url_test_plan_v3.json, for validation and for the test.

The plan's rate is the mean of the rate among homepages and the rate among links with a
path, for phishing caught and for false alarms.  Intervals are 95%, from a bootstrap over
registered domains.  A warning is ``score >= limit``.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

KINDS = ("homepage", "path")
REPEATS = 1000


def plan_rate(warned: np.ndarray, homepage: np.ndarray) -> float:
    """
    Raises:
        ValueError: If there are no homepages or no links with a path.
    """
    if not homepage.any() or homepage.all():
        raise ValueError("The plan's rate needs homepages and links with a path.")
    return float((warned[homepage].mean() + warned[~homepage].mean()) / 2)


def plan_limit(scores: np.ndarray, homepage: np.ndarray, share: float) -> float:
    """The lowest limit that keeps the plan's rate among these genuine links at or under ``share``."""
    weights = np.where(homepage, 0.5 / homepage.sum(), 0.5 / (~homepage).sum())
    return _limit(scores, weights, share)


def _limit(scores: np.ndarray, weights: np.ndarray, share: float) -> float:
    order = np.argsort(-scores, kind="stable")
    ordered, alarms = scores[order], np.cumsum(weights[order]) / weights.sum()
    last = np.append(ordered[1:] != ordered[:-1], True)     # links with the same score go together
    within = np.flatnonzero(last & (alarms <= share + 1e-12))
    return float(ordered[within[-1]] if len(within) else np.nextafter(ordered[0], np.inf))


def _draws(domains, repeats: int):
    """Weights of the rows for each repeat: how often their domain was drawn."""
    groups = pd.factorize(np.asarray(domains))[0]
    count, chance = groups.max() + 1, np.random.default_rng(42)
    for _ in range(repeats):
        yield chance.multinomial(count, np.full(count, 1 / count))[groups]


def _mean_of_kinds(warned: np.ndarray, homepage: np.ndarray, weights: np.ndarray) -> float:
    with np.errstate(invalid="ignore", divide="ignore"):
        return float(np.mean([(weights * (warned & kind)).sum() / (weights * kind).sum()
                              for kind in (homepage, ~homepage)]))


def interval(values) -> list[float]:
    return [round(float(value), 4) for value in np.nanpercentile(values, [2.5, 97.5])]


def share(warned: np.ndarray, domains, repeats: int = REPEATS) -> dict:
    """A plain share of links with its interval, for a group that is not split by path."""
    if not len(warned):
        return {"links": 0}
    values = [(weights * warned).sum() / max(weights.sum(), 1) for weights in _draws(domains, repeats)]
    return {"links": len(warned), "domains": int(pd.Series(np.asarray(domains)).nunique()),
            "warned": int(warned.sum()), "share": round(float(warned.mean()), 4), "ci95": interval(values)}


def both_kinds(warned: np.ndarray, homepage: np.ndarray, domains, repeats: int = REPEATS) -> dict:
    """The plan's rate with its interval, and the two rates it is made of."""
    domains = np.asarray(domains)
    values = [_mean_of_kinds(warned, homepage, weights) for weights in _draws(domains, repeats)]
    rate = plan_rate(warned, homepage)
    return {"rate": round(rate, 4), "exact_rate": rate, "ci95": interval(values),
            "homepages": share(warned[homepage], domains[homepage], repeats),
            "with_path": share(warned[~homepage], domains[~homepage], repeats)}


def difference(new: np.ndarray, old: np.ndarray, homepage: np.ndarray, domains, repeats: int = REPEATS) -> dict:
    """The plan's rate of ``new`` minus that of ``old`` on the same links, drawn together."""
    values = [_mean_of_kinds(new, homepage, weights) - _mean_of_kinds(old, homepage, weights)
              for weights in _draws(domains, repeats)]
    return {"value": round(plan_rate(new, homepage) - plan_rate(old, homepage), 4), "ci95": interval(values)}


def at_fixed_alarms(scores: dict[str, np.ndarray], phishing: np.ndarray, genuine: np.ndarray, homepage: np.ndarray,
                    domains, base: str, shares=(0.05, 0.01), repeats: int = 300) -> dict:
    """
    Phishing caught by several models when each gets the limit that gives the same false
    alarms on ``genuine``.  Every repeat draws domains and sets the limits again.
    """
    domains = np.asarray(domains)

    def caught(values: np.ndarray, weights: np.ndarray, level: float) -> float:
        total = [(weights * (genuine & kind)).sum() for kind in (homepage, ~homepage)]
        per_link = weights * np.where(homepage, 0.5 / total[0], 0.5 / total[1])
        limit = _limit(values[genuine], per_link[genuine], level)
        return _mean_of_kinds(values[phishing] >= limit, homepage[phishing], weights[phishing])

    used = phishing | genuine
    scores = {name: values[used] for name, values in scores.items()}
    phishing, genuine, homepage, domains = (part[used] for part in (phishing, genuine, homepage, domains))
    one = np.ones(len(domains))
    drawn = list(_draws(domains, repeats))
    report: dict = {name: {} for name in scores}
    for level in shares:
        values = {name: caught(score, one, level) for name, score in scores.items()}
        samples = {name: np.array([caught(score, weights, level) for weights in drawn])
                   for name, score in scores.items()}
        for name in scores:
            report[name][f"{level:.0%}"] = {"caught": round(values[name], 4), "ci95": interval(samples[name])} | (
                {} if name == base else {f"more_than_{base.replace(' ', '_')}": {
                    "value": round(values[name] - values[base], 4),
                    "ci95": interval(samples[name] - samples[base])}})
    return report
