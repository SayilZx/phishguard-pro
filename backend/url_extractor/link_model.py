"""
backend/url_extractor/link_model.py
===================================
The third link model: trees on numbers about the link, and a model that reads its
characters.  Text only, no network.

    raw score = sigmoid(tree_weight * trees + text_weight * text + bias)

Numbers for the trees
---------------------
  * the features of version 2.1 without http and https.  Nearly every genuine
    training link had https, so version 2.1 warned about 75% of the genuine http
    links in the validation set and about 17% of the same links written with https,
  * link_signals.py, without the signals that look into the query unless the
    training data can measure them fairly (see QUERY_SIGNALS).

Files
-----
A details file names the two model files with their SHA-256, the inputs, the three
weights and the cut-offs.  load_link_model() refuses anything that does not match.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import NamedTuple

import numpy as np

from backend.url_extractor.feature_extractor import FEATURE_NAMES, extract_model_features
from backend.url_extractor.link_signals import QUERY_SIGNALS, SIGNAL_NAMES, signal_features
from backend.url_extractor.link_text_model import load_text_model
from backend.url_extractor.url_risk import RiskCutoffs, read_cutoffs

SHAPE_NAMES = [name for name in FEATURE_NAMES if name not in ("has_http", "has_https", "query_length")]
INPUT_NAMES = SHAPE_NAMES + [name for name in SIGNAL_NAMES if name not in QUERY_SIGNALS]
ALL_INPUT_NAMES = SHAPE_NAMES + SIGNAL_NAMES

_SCHEME_RE = re.compile(r"^https?:[/\\]*", re.I)
_ENCODED_AGAIN_RE = re.compile(r"%(?:25)+(?=[0-9A-Fa-f]{2})")


def link_inputs(url: str) -> dict[str, float]:
    """
    Every number the trees may use, in the order of ALL_INPUT_NAMES.

    sanitise_url() writes "%20" as "%2520" each time it is used.  The links of the
    data set went through it once more than a link in the app, so version 2.1 saw
    longer paths in training.  Here both give the same numbers.

    Raises:
        ValueError: If the link has no valid host.
    """
    # "http" is one letter shorter than "https": without this the length would tell them apart
    plain = _SCHEME_RE.sub("https://", _ENCODED_AGAIN_RE.sub("%", url.strip()))
    shape = extract_model_features(plain)
    signals = signal_features(url)
    return {**{name: shape[name] for name in SHAPE_NAMES}, **signals}


def input_table(urls, names: list[str] = INPUT_NAMES) -> np.ndarray:
    """One row of numbers per link."""
    rows = [link_inputs(url) for url in urls]
    return np.array([[row[name] for name in names] for row in rows],
                    dtype=np.float32).reshape(len(rows), len(names))


class Mix(NamedTuple):
    """How the two models are added up."""

    trees: float
    text: float
    bias: float

    def raw(self, trees: np.ndarray, text: np.ndarray) -> np.ndarray:
        total = self.trees * np.asarray(trees, float) + self.text * np.asarray(text, float) + self.bias
        return 1 / (1 + np.exp(-np.clip(total, -40, 40)))


class LinkModel:
    def __init__(self, trees, text, mix: Mix, names: list[str], cutoffs: RiskCutoffs, version: str) -> None:
        self.trees, self.text, self.mix = trees, text, mix
        self.names, self.cutoffs, self.version = names, cutoffs, version

    def raw_scores(self, urls: list[str]) -> np.ndarray:
        """
        Raises:
            ValueError: If a link has no valid host.
        """
        import xgboost as xgb
        table = xgb.DMatrix(input_table(urls, self.names), feature_names=self.names)
        return self.mix.raw(self.trees.predict(table, output_margin=True), self.text.logits(urls))

    def scores(self, urls: list[str]) -> list[float]:
        """Scores on the scale of the app: MEDIUM_RISK from 0.40, HIGH_RISK above 0.70."""
        return [self.cutoffs.convert(float(raw)) for raw in self.raw_scores(urls)]


def load_link_model(details: Path) -> LinkModel:
    """
    Raises:
        OSError:    If a file is missing.
        ValueError: If a file is damaged or not the one the details file names.
    """
    import xgboost as xgb
    try:
        record = json.loads(Path(details).read_text(encoding="utf-8"))
        names, files = record["features"], record["files"]
        mix = Mix(*(float(record["mix"][name]) for name in Mix._fields))
        cutoffs, version = read_cutoffs(record["risk_cutoffs"]), str(record["version"])
        paths = {part: Path(details).with_name(Path(files[part]["name"]).name) for part in ("trees", "text")}
        sums = {part: files[part]["sha256"] for part in paths}
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ValueError("The model details file is damaged.") from exc
    if names not in (INPUT_NAMES, ALL_INPUT_NAMES):
        raise ValueError("The model was trained on other features.")
    data = paths["trees"].read_bytes()
    if hashlib.sha256(data).hexdigest() != sums["trees"]:
        raise ValueError("The tree model is not the approved file.")
    trees = xgb.Booster()
    trees.load_model(bytearray(data))
    return LinkModel(trees, load_text_model(paths["text"], sums["text"]), mix, names, cutoffs, version)
