"""
scripts/evaluate_message_model.py
=================================
Cut-offs and the one measurement of the message model, beside two baselines.

    python scripts/evaluate_message_model.py choose    # cut-offs, validation only
    python scripts/evaluate_message_model.py test      # once, opens every closed set

``choose`` writes the frozen choices: model checksums, cut-offs and pass mark.
``test`` refuses to start without them, or if a model file has changed since.
Every closed set is marked as opened before it is read, so none can be used twice.

Pass mark, on every unseen real source
--------------------------------------
  Medium  at least 75% of phishing caught, at most 5% false alarms
  High    at most 1% false alarms
  and at Medium a larger gap between phishing caught and false alarms than both
  baselines, on each source that has both labels and on all of them together.

A source with one label can only show one of the two rates.  At least two unseen
real sources are needed, and together they must show both rates.  Only real mail
decides.  Every source must pass twice: on all its real mail in every language, and
on the English part alone, so neither can hide the other.  AI-written phishing,
made-up mail and plain spam are reported beside it.

SAFETY: no message text is printed or written; only counts and scores are.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.url_risk import RiskCutoffs, read_cutoffs
from scripts.build_message_dataset import CLOSED_SETS, HELD_OUT, KINDS
from scripts.message_pilot import _app_keyword_score, cut_off, interval, share_flagged
from scripts.train_message_model import (
    REAL, Paths, data_checksums, folder_checksums, gate_passed, load_classifier, load_set, pick_device, predict,
    require_gate, sample_paths, sha256, tokenise, write_json,
)

VERSION = "1"
PASS_MARK = {"medium_caught_at_least": 0.75, "medium_false_alarms_at_most": 0.05,
             "high_false_alarms_at_most": 0.01, "unseen_real_sources_at_least": 2}
# Stricter than the pass mark, because new sources usually give more false alarms.
# The strictest cut-off over the validation sources is used.  Fixed before any result.
VALIDATION_LIMITS = {"medium": 0.03, "high": 0.005}
MIN_ORDINARY = 200      # a validation source with fewer has no cut-off of its own
VALIDATION_SET = "validation"
PARTS = ("all real mail", "English real mail")
MODEL, BASELINES = "distilbert", ("tfidf_logistic", "keyword_score")


# ── Scores ───────────────────────────────────────────────────────────────────
def scorers(paths: Paths) -> dict:
    """Score functions of the model and the baselines, on the masked text."""
    import joblib
    from backend.nlp_engine.preprocessor import clean_text

    tokenizer, model = load_classifier(paths.model, pick_device())
    tfidf = joblib.load(paths.baseline / "tfidf.joblib")
    keyword = _app_keyword_score()
    return {MODEL: lambda texts: predict(model, tokenizer, tokenise(tokenizer, texts)),
            "tfidf_logistic": lambda texts: tfidf.predict_proba(texts)[:, 1],
            "keyword_score": lambda texts: np.array([keyword(clean_text(text)) for text in texts])}


def strictest_cut_off(rows: pd.DataFrame, scores: np.ndarray, limit: float) -> float:
    """Highest of the cut-offs needed by all ordinary mail and by each large source."""
    ordinary = (rows.label == 0).to_numpy()
    edges = [cut_off(scores[ordinary], limit)]
    for source in rows.source[ordinary].unique():
        here = ordinary & (rows.source == source).to_numpy()
        if here.sum() >= MIN_ORDINARY:
            edges.append(cut_off(scores[here], limit))
    return max(edges)


def measure(labels: np.ndarray, scores: np.ndarray, cut_offs: dict) -> dict:
    """Label -1 is spam or unsorted mail: neither phishing nor a false alarm."""
    result = {}
    known = labels >= 0
    if len(set(labels[known])) == 2:
        result["auc"] = interval(labels[known], scores[known], 300)
    for level, edge in cut_offs.items():
        result[level] = {name: share_flagged(scores[labels == value], edge)
                         for name, value in (("phishing_caught", 1), ("false_alarms", 0),
                                             ("spam_or_unsorted_flagged", -1))
                         if (labels == value).any()}
    return result


# ── The pass mark ────────────────────────────────────────────────────────────
def _gap(entry: dict) -> float:
    return entry["medium"]["phishing_caught"]["share"] - entry["medium"]["false_alarms"]["share"]


def _has_both(entry: dict) -> bool:
    return {"phishing_caught", "false_alarms"} <= set(entry["medium"])


def judge(sources: dict, together: dict) -> dict:
    """
    Every condition with its answer.

    Args:
        sources:  source -> part -> scorer -> measure(), with the parts of PARTS.
        together: part -> scorer -> measure(), over all sources.
    """
    conditions = {"enough unseen real sources":
                  len(sources) >= PASS_MARK["unseen_real_sources_at_least"]}
    for source, part in ((source, part) for source in sources for part in PARTS):
        conditions[f"{source}, {part}: measured"] = part in sources[source]
        if part not in sources[source]:
            continue
        entry, source = sources[source][part], f"{source}, {part}"
        medium, high = entry[MODEL]["medium"], entry[MODEL]["high"]
        if "phishing_caught" in medium:
            conditions[f"{source}: medium catches enough"] = (
                medium["phishing_caught"]["share"] >= PASS_MARK["medium_caught_at_least"])
        if "false_alarms" in medium:
            conditions[f"{source}: medium false alarms"] = (
                medium["false_alarms"]["share"] <= PASS_MARK["medium_false_alarms_at_most"])
            conditions[f"{source}: high false alarms"] = (
                high["false_alarms"]["share"] <= PASS_MARK["high_false_alarms_at_most"])
        if _has_both(entry[MODEL]):
            for name in BASELINES:
                conditions[f"{source}: better than {name}"] = _gap(entry[MODEL]) > _gap(entry[name])
    for part in PARTS:
        entry = together.get(part)
        both = bool(entry) and _has_both(entry[MODEL])
        conditions[f"all unseen, {part}: both rates measured"] = both
        for name in BASELINES:
            conditions[f"all unseen, {part}: better than {name}"] = (
                both and _gap(entry[MODEL]) > _gap(entry[name]))
    conditions = {name: bool(value) for name, value in conditions.items()}
    return {"passed": all(conditions.values()), "conditions": conditions}


def app_cut_offs(chosen: dict) -> RiskCutoffs:
    """
    The app warns HIGH above its limit, these scripts from the limit on.  The next
    smaller number makes both the same.  Raises ValueError if the app cannot use them.
    """
    return read_cutoffs({"medium": chosen["medium"],
                         "high": float(np.nextafter(chosen["high"], 0))})


def write_approval(paths: Paths, choices: dict, verdict: dict) -> None:
    """The record that lets the app load the model (backend/nlp_engine/approval.py)."""
    if paths.is_sample:
        raise SystemExit("A sample run never writes an approval record.")
    approved = verdict["passed"] is True and gate_passed(paths.gate)
    cut_offs = app_cut_offs(choices["cut_offs"][MODEL])
    write_json(paths.approval, {
        "version": VERSION, "approved": approved,
        "decided": datetime.now(tz=timezone.utc).date().isoformat(),
        "files_sha256": choices["files_sha256"], "max_tokens": choices["max_tokens"],
        "text_preparation": choices["training"]["settings"]["text"],
        "masking_sha256": choices["training"]["settings"]["masking_sha256"],
        "risk_cutoffs": cut_offs._asdict(),
        "failed_conditions": [name for name, held in verdict["conditions"].items() if not held]})


# ── Commands ─────────────────────────────────────────────────────────────────
def choose(paths: Paths) -> dict:
    require_gate(paths)
    if paths.choices.exists():
        raise SystemExit(f"{paths.choices.name} exists: the choices are frozen.")
    training = json.loads((paths.baseline / "training.json").read_text(encoding="utf-8"))
    data = data_checksums(paths)
    if training["data_sha256"] != data:
        raise SystemExit("The prepared messages have changed since training.")
    rows = load_set(paths, VALIDATION_SET)
    labels = rows.label.to_numpy()
    cut_offs, validation = {}, {}
    for name, score in scorers(paths).items():
        values = score(rows.text)
        cut_offs[name] = {level: strictest_cut_off(rows, values, limit)
                          for level, limit in VALIDATION_LIMITS.items()}
        validation[name] = measure(labels, values, cut_offs[name])
    try:
        app_cut_offs(cut_offs[MODEL])
    except ValueError as exc:
        raise SystemExit(f"Nothing was frozen: {exc}") from exc
    choices = {"version": VERSION, "invented_sample": paths.is_sample, "chosen_on": VALIDATION_SET,
               "frozen": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"),
               "data_sha256": data, "files_sha256": folder_checksums(paths.model),
               "tfidf_sha256": sha256(paths.baseline / "tfidf.joblib"),
               "max_tokens": training["settings"]["max_tokens"], "training": training,
               "validation_limits": VALIDATION_LIMITS, "pass_mark": PASS_MARK,
               "cut_offs": cut_offs, "validation": validation}
    write_json(paths.choices, choices)
    return {"cut_offs": cut_offs, "validation": validation}


def check_frozen(paths: Paths) -> dict:
    if not paths.choices.exists():
        raise SystemExit("Run 'choose' first: no closed set opens before the choices are frozen.")
    choices = json.loads(paths.choices.read_text(encoding="utf-8"))
    same = (choices["files_sha256"] == folder_checksums(paths.model)
            and choices["tfidf_sha256"] == sha256(paths.baseline / "tfidf.joblib")
            and choices["data_sha256"] == data_checksums(paths)
            and choices["pass_mark"] == PASS_MARK)
    if not same:
        raise SystemExit("A model, the data or the pass mark is not the one in the frozen choices.")
    return choices


def groups_to_report(rows: pd.DataFrame) -> dict[str, np.ndarray]:
    """Named parts of one closed set.  A message can be in several of them."""
    parts = {"all": pd.Series(True, index=rows.index)}
    origin = rows.source + np.where(rows.real, " / real", " / made up")
    language = rows.language.where(rows.language == "en", "other language")
    for column in (origin, origin + " / " + language, origin + " / " + rows.kind):
        parts.update({name: column == name for name in sorted(column.unique())})
    names = {1: "phishing", 0: "ordinary"}
    for topic, rule in KINDS.items():
        about = rows.text.str.contains(rule, case=False, regex=True)
        parts.update({f"{word} about {topic}": about & (rows.label == label)
                      for label, word in names.items()})
    return {name: mask.to_numpy() for name, mask in parts.items() if mask.any()}


def test(paths: Paths) -> dict:
    require_gate(paths)
    choices = check_frozen(paths)
    if paths.results.exists() or paths.opened.exists():
        raise SystemExit("The closed sets have already been opened.")
    score = scorers(paths)
    report = {"version": VERSION, "invented_sample": paths.is_sample,
              "files_sha256": choices["files_sha256"], "cut_offs": choices["cut_offs"], "sets": {}}

    def results(labels: np.ndarray, values: dict, mask: np.ndarray) -> dict:
        return {name: measure(labels[mask], found[mask], choices["cut_offs"][name])
                for name, found in values.items()}

    deciding = []
    for name in CLOSED_SETS:
        rows = load_set(paths, name)
        if rows.empty:
            report["sets"][name] = {"rows": 0}
            continue
        labels = rows.label.to_numpy()
        values = {scorer: function(rows.text) for scorer, function in score.items()}
        report["sets"][name] = {
            "rows": len(rows), "parts": {part: results(labels, values, mask)
                                         for part, mask in groups_to_report(rows).items()}}
        write_json(paths.results, report)
        if name in HELD_OUT:
            counted = (rows.real & (rows.label >= 0)).to_numpy()
            deciding.append((rows.source[counted], rows.language[counted] == "en", labels[counted],
                             {scorer: found[counted] for scorer, found in values.items()}))
    source, english, labels = (np.concatenate([part[i] for part in deciding]) for i in range(3))
    values = {name: np.concatenate([part[3][name] for part in deciding]) for name in score}

    def both_parts(mask: np.ndarray) -> dict:
        found = {PARTS[0]: mask, PARTS[1]: mask & english}
        return {part: results(labels, values, rows) for part, rows in found.items() if rows.any()}

    unseen = {str(name): both_parts(source == name) for name in np.unique(source)}
    together = both_parts(np.ones(len(labels), bool))
    report["unseen_real_sources"] = {**unseen, "together": together}
    report["verdict"] = judge(unseen, together)
    write_json(paths.results, report)
    if not paths.is_sample:
        write_approval(paths, choices, report["verdict"])
    return report["verdict"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Measure the message model.")
    parser.add_argument("command", choices=("choose", "test"))
    parser.add_argument("--sample", type=Path, help="folder with invented rows, outside the project")
    options = parser.parse_args()
    chosen = sample_paths(options.sample) if options.sample else REAL
    print(json.dumps({"choose": choose, "test": test}[options.command](chosen), indent=2))
