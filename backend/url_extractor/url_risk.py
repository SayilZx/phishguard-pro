"""
backend/url_extractor/url_risk.py
=================================
Turns the raw output of a model into the score the app uses.  Written for the
URL model; the message model uses the same conversion with its own cut-offs.

The raw output has no fixed meaning: 0.40 of one model is not 0.40 of the next.
Two cut-offs are chosen on validation data by scripts/train_xgboost.py and saved
beside the model.  The conversion moves them to the fixed limits of the app:

    raw 0  ... medium cut-off  ->  0    ... 0.40   LOW_RISK
    medium ... high cut-off    ->  0.40 ... 0.70   MEDIUM_RISK
    above the high cut-off     ->  0.70 ... 1      HIGH_RISK

It is a straight line between these points, so a higher raw score never gets a
lower converted score.  The result is a risk score, not a probability.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import NamedTuple

from backend.url_extractor.feature_extractor import FEATURE_NAMES

# The app's limits: MEDIUM_RISK from 0.40, HIGH_RISK above 0.70
MEDIUM_FROM = 0.40
HIGH_ABOVE  = 0.70

# Scores have four decimals.  Rounding must not move a score over a limit.
_STEP = 0.0001


class RiskCutoffs(NamedTuple):
    """Raw scores: MEDIUM_RISK from ``medium``, HIGH_RISK above ``high``."""

    medium: float
    high: float

    def convert(self, raw: float) -> float:
        """The app's score for a raw model score between 0 and 1."""
        if not 0.0 <= raw <= 1.0:       # also rejects NaN
            raise ValueError("Model score is not between 0 and 1.")
        if raw < self.medium:
            score = raw / self.medium * MEDIUM_FROM
            return min(round(score, 4), round(MEDIUM_FROM - _STEP, 4))
        if raw <= self.high:
            share = (raw - self.medium) / (self.high - self.medium)
            return min(round(MEDIUM_FROM + share * (HIGH_ABOVE - MEDIUM_FROM), 4), HIGH_ABOVE)
        share = (raw - self.high) / (1 - self.high)
        return max(round(HIGH_ABOVE + share * (1 - HIGH_ABOVE), 4), round(HIGH_ABOVE + _STEP, 4))


def read_cutoffs(values: dict) -> RiskCutoffs:
    """
    Cut-offs from ``{"medium": 0.5, "high": 0.8}``.

    Raises:
        ValueError: If they are missing, no floats, or not 0 < medium < high < 1.
    """
    try:
        cutoffs = RiskCutoffs(*(values[name] for name in RiskCutoffs._fields))
    except (KeyError, TypeError) as exc:
        raise ValueError("The cut-offs are missing.") from exc
    if not all(type(value) is float for value in cutoffs) or not (
            0 < cutoffs.medium < cutoffs.high < 1):
        raise ValueError("The cut-offs are not usable.")
    return cutoffs


def verdict_of(score: float) -> str:
    """The risk level of a score on the app's scale."""
    if score < MEDIUM_FROM:
        return "LOW_RISK"
    if score <= HIGH_ABOVE:
        return "MEDIUM_RISK"
    return "HIGH_RISK"


def details_path(model_path: Path) -> Path:
    """``models/name.json`` -> ``models/name.details.json``"""
    return model_path.with_suffix(".details.json")


def model_checksum(model_path: Path) -> str:
    return hashlib.sha256(model_path.read_bytes()).hexdigest()


def load_cutoffs(model_path: Path) -> RiskCutoffs:
    """
    Read the cut-offs that belong to this model file.

    Raises:
        OSError:    If the details file is missing or unreadable.
        ValueError: If it is damaged or was made for another model file.
    """
    try:
        details = json.loads(details_path(model_path).read_text(encoding="utf-8"))
        checksum, features = details["model_sha256"], details["features"]
        cutoffs = read_cutoffs(details["risk_cutoffs"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("The model details file is damaged.") from exc
    if checksum != model_checksum(model_path):
        raise ValueError("The model details file belongs to another model file.")
    if features != FEATURE_NAMES:
        raise ValueError("The model was trained on other features.")
    return cutoffs
