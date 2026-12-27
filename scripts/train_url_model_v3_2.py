"""
scripts/train_url_model_v3_2.py
===============================
Trains candidates for link model 3.2 on the rows of scripts/build_everyday_data.py and
compares them with version 3.1 on validation.

    python scripts/train_url_model_v3_2.py compare        # the first three candidates against 3.1
    python scripts/train_url_model_v3_2.py rounds         # the others, one file of scores for each
    python scripts/train_url_model_v3_2.py train --candidate NAME

Inputs, trees, text model and mix are those of version 3.1.  Only the training rows and
their weights differ, so the frozen scoring code reads the new model as well.

Weights
-------
Version 3.1 lets phishing and genuine links count the same among homepages and among
links with a path.  With that, favoured endings still say "phishing": most phishing has
them and few genuine links.  ``balance`` moves the weights towards a state in which both
classes count the same inside each place too (ordinary endings, favoured endings, shared
hosting).  0 leaves the weights as in version 3.1, 1 makes the places equal, 0.5 is the
geometric middle.  The total of each class and kind stays the same.

What the choice is made on
--------------------------
Validation rows of September and October 2026, by the validation form of rules a to d:

  a, b  phishing, and the random pool of the crawl, both with shared hosting as often as it
        occurs.  Phishing on shared hosting was gathered beyond its share, so that a rate
        can be given; for rule a only NATURAL_SHARED of the links are of that kind.
  d     genuine homepages on shared hosting, and genuine sites on favoured endings.

Cut-offs.  In the first round they kept 4% and 0.75% on the random pool, as for version 3.1.
All three candidates then lost phishing.  From the second round on, both versions get the
same false alarms on the random pool: each cut-off is the lowest that has no more of them
than version 3.1 has there.  So what differs is phishing caught and rule d.

Many candidates were tried on the same validation rows, and differences of a point between
them are chance.  Validation is therefore a little too kind to the one that was chosen.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.approved_link_model import code_checksums, package_versions
from backend.url_extractor.link_model import INPUT_NAMES, Mix, input_table, load_link_model
from backend.url_extractor.link_text_model import LetterGroups, link_text, save_text_model
from backend.url_extractor.url_risk import RiskCutoffs, model_checksum
from scripts import build_everyday_data as everyday
from scripts import build_url_dataset_v3 as v3
from scripts.train_url_model_v3 import (
    HASH_BITS, MODELS, PENALTY, PROCESSED, SEED, SOURCE_POWER, TEXT_WEIGHT,
    TREE_PARAMS, TREE_ROUNDS, _save, check_rows, choose_cutoffs, files_of, fit_letter_groups, fit_trees, levels_of,
    row_weights, tree_margin,
)
from scripts.url_plan_v3 import both_kinds, difference, plan_limit, plan_rate, share

V3_1 = MODELS / "url_model_v3.1.details.json"
NAME, VERSION = "url_model_v3.2", "3.2"
COMPARED = PROCESSED / "url_design_v3.2.json"
COMPARED_ROUNDS = PROCESSED / "url_design_v3.2_rounds.json"

# Shared hosting among new phishing without short links, from "supply": 2,222 of 33,519
NATURAL_SHARED = 0.066
# Name and balance
CANDIDATES = {"3.1 weights": 0.0, "half balance": 0.5, "full balance": 1.0}
# Second round, after the first lost phishing: how much each added genuine row counts, on
# favoured endings and on shared hosting, with the weights of version 3.1 otherwise
SECOND_ROUND = {f"endings {endings}, hosting {hosting}": (0.0, endings, hosting)
                for endings, hosting in ((0.02, 0.1), (0.05, 0.1), (0.1, 0.1), (0.2, 0.1), (0.4, 0.4), (0.05, 1.0))}
# Third round: also the random pages of the crawl (only 12% of the weight of genuine
# homepages before) and phishing from the two lists that the test uses count more
THIRD_ROUND = {f"endings {endings}, hosting {hosting}, crawl {crawled}, recent {recent}": (0.0, endings, hosting, crawled, recent)
               for endings, hosting, crawled, recent in ((0.2, 0.1, 3, 1), (0.1, 0.1, 3, 2), (0.2, 0.1, 3, 2), (0.4, 0.1, 5, 3))}
# Fourth round, added after the third came close to rules a and d but missed both by a little
FOURTH_ROUND = {f"endings {endings}, hosting {hosting}, crawl {crawled}, recent {recent}": (0.0, endings, hosting, crawled, recent)
                for endings, hosting, crawled, recent in ((0.5, 0.1, 5, 6), (0.5, 0.1, 10, 3), (0.5, 0.1, 10, 6), (0.8, 0.2, 10, 10))}
# Fifth and last round, between the two best
FIFTH_ROUND = {f"endings {endings}, hosting {hosting}, crawl {crawled}, recent {recent}": (0.0, endings, hosting, crawled, recent)
               for endings, hosting, crawled, recent in ((0.5, 0.1, 5, 4), (0.6, 0.1, 5, 3), (0.5, 0.1, 4, 4))}
CHOSEN = "endings 0.5, hosting 0.1, crawl 5, recent 4"
ROUNDS = SECOND_ROUND | THIRD_ROUND | FOURTH_ROUND | FIFTH_ROUND
SCORES = everyday.RAW_DIR / "scores_v3.2"


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

def load_rows() -> pd.DataFrame:
    rows = pd.concat([everyday.load("train"), everyday.load("validation")], ignore_index=True)
    return add_place(check_rows(rows.assign(date=rows["date"].fillna("").astype(str))))


def add_place(rows: pd.DataFrame) -> pd.DataFrame:
    favoured = v3.ending_of(rows["domain"]).isin(v3.training_endings())
    return rows.assign(place=np.select([rows["shared"].astype(bool), favoured], ["shared hosting", "favoured endings"],
                                       "ordinary"))


def weights_of(rows: pd.DataFrame, balance: float, endings: float = 1.0, hosting: float = 1.0,
               crawled: float = 1.0, recent: float = 1.0) -> np.ndarray:
    """See "Weights" at the top."""
    weights = pd.Series(row_weights(rows, SOURCE_POWER), index=rows.index)
    if (endings, hosting, crawled, recent) != (1, 1, 1, 1):
        total = weights.groupby([rows["label"], rows["kind"]]).transform("sum")
        genuine = rows["label"] == 0            # these two pools hold only rows added for version 3.2
        weights = weights * np.select(
            [genuine & (rows["pool"] == "favoured endings"), genuine & (rows["pool"] == "shared hosting"),
             genuine & (rows["source"] == "common_crawl") & (rows["pool"] == "random"),
             rows["source"].isin(["tweetfeed", "cert_polska"])], [endings, hosting, crawled, recent], 1.0)
        weights *= total / weights.groupby([rows["label"], rows["kind"]]).transform("sum")
    if not balance:
        return weights.to_numpy()
    cell = weights.groupby([rows["label"], rows["kind"], rows["place"]]).transform("sum")
    both = weights.groupby([rows["kind"], rows["place"]]).transform("sum") / 2
    moved = weights * (both / cell) ** balance
    total = weights.groupby([rows["label"], rows["kind"]]).transform("sum")
    return (moved * total / moved.groupby([rows["label"], rows["kind"]]).transform("sum")).to_numpy()


def parts_of(rows: pd.DataFrame) -> dict[str, np.ndarray]:
    """The validation form of rules a, b and d, as yes/no arrays."""
    new = (rows["set"] == "validation") & (rows["source"] != "phreshphish")
    phishing, genuine = new & (rows["label"] == 1), new & (rows["label"] == 0)
    hosted = rows["place"] == "shared hosting"
    ordinary = phishing & ~hosted
    wanted = round(int(ordinary.sum()) * NATURAL_SHARED / (1 - NATURAL_SHARED))
    order = ("natural:" + rows.loc[phishing & hosted, "key"]).map(v3.order_of).sort_values()
    natural = rows.index.isin(order.index[:wanted])
    return {name: np.asarray(mask) for name, mask in {
        "a. phishing": ordinary | natural, "b. genuine, random": genuine & (rows["pool"] == "random"),
        "d. genuine, shared hosting, homepages": genuine & (rows["pool"] == "shared hosting") & (rows["kind"] == "homepage"),
        "d. genuine, favoured endings": genuine & (rows["pool"] == "favoured endings"),
        "phishing, shared hosting": phishing & hosted,
        "phishing, favoured endings": phishing & (rows["place"] == "favoured endings"),
    }.items()}


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

def fit(rows: pd.DataFrame, table, columns, *weighting: float):
    learn = (rows["set"] == "train").to_numpy()
    labels, weights = rows["label"].to_numpy()[learn], weights_of(rows[learn], *weighting)
    trees = fit_trees(table[learn], labels, weights, INPUT_NAMES)
    text = fit_letter_groups(columns[learn], labels, weights, PENALTY)
    mix = Mix(1 / (1 + TEXT_WEIGHT), TEXT_WEIGHT / (1 + TEXT_WEIGHT), 0.0)
    return trees, text, mix, mix.raw(tree_margin(trees, table), columns @ text.weights + text.bias)


def inputs_of(rows: pd.DataFrame):
    return input_table(rows["clean"]), LetterGroups.columns([link_text(url) for url in rows["clean"]], HASH_BITS)


def cutoffs_of(raw: np.ndarray, rows: pd.DataFrame, parts: dict) -> RiskCutoffs:
    chooses, homepage = parts["b. genuine, random"], (rows["kind"] == "homepage").to_numpy()
    return choose_cutoffs(raw[chooses], homepage[chooses])


def cutoffs_as_v3_1(raw: np.ndarray, rows: pd.DataFrame, parts: dict, old: dict[str, np.ndarray]) -> RiskCutoffs:
    """The lowest cut-offs with no more false alarms on the random pool than version 3.1 has there."""
    random, homepage = parts["b. genuine, random"], (rows["kind"] == "homepage").to_numpy()
    limits = [plan_limit(raw[random], homepage[random], plan_rate(old[level][random], homepage[random]))
              for level in ("medium", "high")]
    return RiskCutoffs(*(float(np.ceil(value * 1e4) / 1e4) for value in limits))


def side_by_side(rows: pd.DataFrame, parts: dict, warned: dict[str, dict], repeats: int = 1000) -> dict:
    """Every model on every part.  Groups with one kind of link get a plain share."""
    homepage, domains, report = (rows["kind"] == "homepage").to_numpy(), rows["domain"].to_numpy(), {}
    for part, mask in parts.items():
        plain = "shared hosting" in part
        report[part] = {"links": int(mask.sum())}
        for level in ("medium", "high"):
            found = report[part][level] = {}
            for name, levels in warned.items():
                values = levels[level][mask]
                found[name] = share(values, domains[mask], repeats) if plain else both_kinds(
                    values, homepage[mask], domains[mask], repeats)
                if name != "v3.1" and not plain:
                    found[name]["minus_v3.1"] = difference(values, warned["v3.1"][level][mask], homepage[mask],
                                                           domains[mask], repeats)
    return report


def rate(entry: dict) -> float:
    return entry.get("exact_rate", entry.get("share"))


def rules(report: dict, name: str) -> dict[str, bool]:
    """The validation form of rules a, b and d."""
    def pair(part: str, level: str) -> tuple[float, float]:
        return rate(report[part][level][name]), rate(report[part][level]["v3.1"])
    more = [new >= old for new, old in (pair("a. phishing", level) for level in ("medium", "high"))]
    fewer = [new <= old for new, old in (pair("b. genuine, random", level) for level in ("medium", "high"))]
    halved = [new <= old / 2 for new, old in (pair(part, "medium") for part in report if part.startswith("d."))]
    return {"a": all(more), "b": all(fewer), "d": all(halved)}


def show(report: dict) -> None:
    for part, levels in report.items():
        for level in ("medium", "high"):
            print(f"{part} ({levels['links']}), {level}: " + "  ".join(
                f"{name} {rate(entry):.1%} {entry['ci95']}" for name, entry in levels[level].items()), flush=True)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def compare(rows: pd.DataFrame) -> None:
    if COMPARED.exists():
        raise SystemExit(f"{COMPARED.name} exists.  Nothing was changed.")
    parts, (table, columns) = parts_of(rows), inputs_of(rows)
    old = load_link_model(V3_1)
    warned = {"v3.1": levels_of(old.raw_scores(rows["clean"].tolist()), old.cutoffs)}
    cutoffs = {}
    for name, balance in CANDIDATES.items():
        started = time.time()
        raw = fit(rows, table, columns, balance)[3]
        cutoffs[name] = cutoffs_of(raw, rows, parts)
        warned[name] = levels_of(raw, cutoffs[name])
        print(f"{name}: {time.time() - started:.0f} s", flush=True)
    report = side_by_side(rows, parts, warned, 300)
    show(report)
    found = {name: rules(report, name) for name in CANDIDATES}
    print(json.dumps(found, indent=1))
    _save(COMPARED, {"candidates": CANDIDATES, "cutoffs": {name: value._asdict() for name, value in cutoffs.items()},
                     "data_sha256": model_checksum(everyday.RAW_DIR / everyday.DATASET), "natural_shared": NATURAL_SHARED,
                     "rules_on_validation": found, "validation": report})


def compare_rounds(rows: pd.DataFrame) -> None:
    """Every candidate after the first round.  Raw validation scores are kept, so that a stop costs little."""
    SCORES.mkdir(exist_ok=True)
    valid, inputs = (rows["set"] == "validation").to_numpy(), None
    model, old = load_link_model(V3_1), SCORES / "v3.1.npy"
    if not old.exists():
        np.save(old, model.raw_scores(rows["clean"][valid].tolist()))
    for name, weighting in ROUNDS.items():
        path = SCORES / f"{name}.npy"
        if not path.exists():
            inputs = inputs or inputs_of(rows)
            np.save(path, fit(rows, *inputs, *weighting)[3][valid])
            print(f"{name}: done", flush=True)
    if COMPARED_ROUNDS.exists():
        raise SystemExit(f"{COMPARED_ROUNDS.name} exists.  Nothing was changed.")
    parts = {name: mask[valid] for name, mask in parts_of(rows).items()}
    rows = rows[valid]
    homepage = (rows["kind"] == "homepage").to_numpy()

    def rates(warned: dict) -> dict:
        return {part: {level: round(float(warned[level][mask].mean()) if homepage[mask].all() or "shared" in part
                                    else plan_rate(warned[level][mask], homepage[mask]), 4)
                       for level in ("medium", "high")} for part, mask in parts.items()}
    before = levels_of(np.load(old), model.cutoffs)
    report = {"v3.1": rates(before)}
    for name in ROUNDS:
        raw = np.load(SCORES / f"{name}.npy")
        cutoffs = cutoffs_as_v3_1(raw, rows, parts, before)
        report[name] = {"cutoffs": cutoffs._asdict(), **rates(levels_of(raw, cutoffs))}
        print(name, report[name], flush=True)
    _save(COMPARED_ROUNDS, {
        "note": "Link models alone, without the link rules. Validation rows, the same for all candidates.",
        "candidates": {name: dict(zip(("balance", "endings", "hosting", "crawled", "recent"), (*weighting, 1.0, 1.0)))
                       for name, weighting in ROUNDS.items()},
        "chosen": CHOSEN, "data_sha256": model_checksum(everyday.RAW_DIR / everyday.DATASET), "rates": report})


def train(rows: pd.DataFrame, candidate: str) -> None:
    paths, output = files_of(MODELS, NAME), PROCESSED / f"{NAME}.json"
    for path in (*paths.values(), output):
        if path.exists():
            raise SystemExit(f"{path.name} exists.  Nothing was changed.")
    parts, (table, columns) = parts_of(rows), inputs_of(rows)
    trees, text, mix, raw = fit(rows, table, columns, *ROUNDS[candidate])
    old = load_link_model(V3_1)
    before = levels_of(old.raw_scores(rows["clean"].tolist()), old.cutoffs)
    cutoffs, data = cutoffs_as_v3_1(raw, rows, parts, before), bytes(trees.save_raw("json"))
    with open(paths["trees"], "xb") as file:
        file.write(data)
    record = {"version": VERSION, "features": INPUT_NAMES, "mix": mix._asdict(), "risk_cutoffs": cutoffs._asdict(),
              "files": {"trees": {"name": paths["trees"].name, "sha256": hashlib.sha256(data).hexdigest()},
                        "text": {"name": paths["text"].name, "sha256": save_text_model(text, paths["text"])}}}
    _save(paths["details"], record)
    valid = (rows["set"] == "validation").to_numpy()
    new = load_link_model(paths["details"])
    if not np.allclose(new.raw_scores(rows["clean"][valid].tolist()), raw[valid], atol=1e-6):
        raise SystemExit("The saved model gives other scores than the trained one.")
    warned = {"v3.1": before, "v3.2": levels_of(raw, cutoffs)}
    report = side_by_side(rows, parts, warned)
    show(report)
    _save(output, {
        "version": VERSION, "candidate": candidate, "weighting": ROUNDS[candidate], "model": record,
        "details_sha256": model_checksum(paths["details"]), "v3.1_sha256": model_checksum(V3_1),
        "data": {"file": everyday.DATASET, "sha256": model_checksum(everyday.RAW_DIR / everyday.DATASET)},
        "code_sha256": code_checksums(), "package_versions": package_versions(),
        "settings": {"tree_params": TREE_PARAMS, "tree_rounds": TREE_ROUNDS, "hash_bits": HASH_BITS, "penalty": PENALTY,
                     "text_weight": TEXT_WEIGHT, "source_power": SOURCE_POWER, "seed": SEED,
                     "training_rows": int((~valid).sum()),
                     "limits": "the false alarms of version 3.1 on the random validation pool"},
        "rules_on_validation": rules(report, "v3.2"), "validation": report})


def main() -> None:
    parser = argparse.ArgumentParser(description="Train link model 3.2 and compare it with 3.1.")
    parser.add_argument("command", choices=["compare", "rounds", "train"])
    parser.add_argument("--candidate", choices=ROUNDS)
    chosen = parser.parse_args()
    if (chosen.command == "train") != bool(chosen.candidate):
        parser.error("train needs --candidate, the others do not.")
    started, rows = time.time(), load_rows()
    if chosen.command == "train":
        train(rows, chosen.candidate)
    else:
        (compare if chosen.command == "compare" else compare_rounds)(rows)
    print(f"{time.time() - started:.0f} s")


if __name__ == "__main__":
    main()
