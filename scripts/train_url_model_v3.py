"""
scripts/train_url_model_v3.py
=============================
Trains the third link model (backend/url_extractor/link_model.py).

    python scripts/train_url_model_v3.py compare    # text models, mixes, source weights
    python scripts/train_url_model_v3.py train      # train, choose cut-offs, save, report
    python scripts/train_url_model_v3.py report     # only the report of a saved model

Reads the training and validation rows of scripts/build_url_dataset_v3.py through its
load(), which does not give out the new test.

What is chosen where
--------------------
Every design choice and both cut-offs use the new validation rows (September and October
2026): the phishing links of that period, and as genuine links the random pool of the
crawl.  The measure is the plan's rate, see scripts/url_plan_v3.py.  The PhreshPhish rows
of 2024 and 2025 and the "same endings" pool are reported beside it and choose nothing.

Weights: phishing and genuine links count the same among homepages, and the same among
links with a path.  Inside such a group a source with n links gets n ** (1 - SOURCE_POWER)
of the weight, so a big source does not drown the others.

Nothing is overwritten: every command stops if its model files or its report exist.
Version 3.1 has the design and settings of 3.0 and other training data.  --name and
--version give another model its own names.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.approved_link_model import code_checksums, package_versions
from backend.url_extractor.feature_extractor import FEATURE_NAMES
from backend.url_extractor.link_model import INPUT_NAMES, Mix, input_table, load_link_model
from backend.url_extractor.link_signals import read_link, signal_features
from backend.url_extractor.link_text_model import LetterGroups, encode, link_text, save_text_model
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM, RiskCutoffs, load_cutoffs, model_checksum
from scripts.build_url_dataset_v3 import DATASET, RAW_DIR, load
from scripts.train_xgboost import XGB_PARAMS
from scripts.url_metrics import feature_frame
from scripts.url_plan_v3 import at_fixed_alarms, both_kinds, difference, plan_limit, plan_rate, share

PROCESSED = PROJECT_ROOT / "data" / "processed"
MODELS    = PROJECT_ROOT / "models"
V2_1      = MODELS / "xgboost_url_classifier.json"
SEED, THREADS = 42, 4
LOGIN_WORDS_RE = re.compile(r"(?i)log-?in|sign-?in|account|verif|secur|auth|passw|update|confirm|bank")

TREE_PARAMS  = {**XGB_PARAMS, "max_depth": 8, "nthread": THREADS}
TREE_ROUNDS  = 300
HASH_BITS    = 20
SOURCE_POWER = 0.5
PENALTY      = 16.0                         # C of the linear model: higher is freer
TEXT_WEIGHT  = 2.0                          # weight of the text model beside the trees

# For the command "compare"
PENALTIES     = (4.0, 16.0, 64.0)
TEXT_WEIGHTS  = (0.5, 1.0, 2.0, 3.0)
SOURCE_POWERS = (0.0, 0.5, 1.0)

# Limits for the cut-offs on validation data.  Below the owner's 5% and 1%, because
# version 2.1 went from 10.0% to 12.5% and from 2.0% to 2.7% on new links.
# Confirmed on 2026-12-27, before version 3 was trained.  They stay as they are.
MEDIUM_FALSE_ALARMS, HIGH_FALSE_ALARMS = 0.04, 0.0075


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

def load_rows() -> pd.DataFrame:
    """Training and validation rows.  ``source_link`` is the link before it was cleaned."""
    rows = pd.concat([load("train"), load("validation")], ignore_index=True)
    return check_rows(rows.assign(source_link=rows["url"], date=rows["date"].fillna("").astype(str)))


def check_rows(rows: pd.DataFrame) -> pd.DataFrame:
    """
    Raises:
        ValueError: If a set is missing or not known, a site is in both sets, or rows of
                    the new test are among them.
    """
    if {"group", "weight"} & set(rows.columns):
        raise ValueError("These are rows of the new test.  They must not be loaded here.")
    if set(rows["set"]) != {"train", "validation"}:
        raise ValueError("Training and validation rows are needed, and nothing else.")
    both = set(rows.loc[rows["set"] == "train", "domain"]) & set(rows.loc[rows["set"] == "validation", "domain"])
    if both:
        raise ValueError(f"{len(both)} registered domains are in training and in validation.")
    return rows


def validation_parts(rows: pd.DataFrame) -> dict[str, dict[str, np.ndarray]]:
    """
    The validation rows as yes/no arrays.  The cut-offs are chosen on ``new period``.

    In the data of version 3.0, 668 of its 5,630 phishing links were one campaign with the name WhatsApp in October
    2026.  The part without company names shows what is left without such campaigns.
    """
    valid, old = rows["set"] == "validation", rows["source"] == "phreshphish"
    phishing, genuine = rows["label"] == 1, rows["label"] == 0
    chance, endings = rows["pool"] == "random", rows["pool"] == "same endings"
    new, random_pool = valid & ~old, valid & ~old & genuine & chance
    masks = {"new period": {"phishing": new & phishing, "genuine": random_pool,
                            "genuine, same endings": new & genuine & endings},
             "new period, no company names": {"phishing": new & phishing & ~rows["company_name"], "genuine": random_pool},
             "PhreshPhish": {"phishing": valid & old & phishing, "genuine": valid & old & genuine}}
    return {part: {name: mask.to_numpy() for name, mask in found.items()} for part, found in masks.items()}


def link_groups(rows: pd.DataFrame) -> dict[str, np.ndarray]:
    """Kinds of link that are reported apart.  A link can be in several."""
    source = rows["source_link"].str.lower()
    www = source.str.contains(r"^https?://www\.", regex=True).to_numpy()
    path = np.array([read_link(url).path.strip("/") for url in rows["clean"]])
    length = np.char.str_len(path)
    signs = pd.DataFrame([signal_features(url) for url in rows["clean"]], index=rows.index)
    hosted = [f"platform_{kind}" for kind in ("builder", "cloud", "ipfs", "tunnel", "resold")]
    return {
        "homepages without www": (length == 0) & ~www, "homepages with www": (length == 0) & www,
        "pages with a path": length > 0,
        "short paths (1 to 10 characters)": (length > 0) & (length <= 10),
        "http page (scored as https)": rows["http_page"].to_numpy(),
        "login or account words": rows["clean"].str.contains(LOGIN_WORDS_RE).to_numpy(),
        "shared hosting": (signs[hosted].max(axis=1) == 1).to_numpy(),
        "short links": (signs["platform_short"] == 1).to_numpy(),
        "lookalikes of listed companies": (signs[[
            name for name in signs if name.startswith("lookalike_") and name != "lookalike_path"]]
            .max(axis=1) == 1).to_numpy(),
    }


def by_group(rows: pd.DataFrame, parts: dict, warned: dict[str, dict[str, np.ndarray]]) -> dict:
    """False alarms and phishing caught for each kind of link, for each model and level."""
    report: dict = {}
    for group, inside in link_groups(rows).items():
        report[group] = {}
        for part, masks in parts.items():
            for name, mask in masks.items():
                chosen = inside & mask
                report[group][f"{part}: {name}"] = {"links": int(chosen.sum())} | ({} if not chosen.any() else {
                    model: {level: round(float(values[chosen].mean()), 4) for level, values in levels.items()}
                    for model, levels in warned.items()})
    return report


def row_weights(rows: pd.DataFrame, power: float) -> np.ndarray:
    """See "Weights" at the top."""
    by_source = rows.groupby(["label", "kind", "source"])["label"].transform("size") ** -power
    total = by_source.groupby([rows["label"], rows["kind"]]).transform("sum")
    return (by_source / total * len(rows) / 4).to_numpy()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

def fit_trees(table: np.ndarray, labels, weights, names: list[str], params: dict = TREE_PARAMS) -> xgb.Booster:
    return xgb.train(params, xgb.DMatrix(table, label=labels, weight=weights, feature_names=names), TREE_ROUNDS)


def tree_margin(trees: xgb.Booster, table: np.ndarray) -> np.ndarray:
    return trees.predict(xgb.DMatrix(table, feature_names=trees.feature_names), output_margin=True)


def fit_letter_groups(columns, labels, weights, penalty: float) -> LetterGroups:
    from sklearn.linear_model import LogisticRegression
    model = LogisticRegression(C=penalty, solver="liblinear", random_state=SEED)
    model.fit(columns, labels, sample_weight=weights)
    return LetterGroups(model.coef_[0], model.intercept_[0])


def start_network(folder: Path, name: str, numbers, labels, weights, valid) -> subprocess.Popen:
    """Train a network in a program of its own, see scripts/train_letter_network.py."""
    np.savez(folder / f"{name}.npz", numbers=numbers, labels=np.float32(labels),
             weights=np.float32(weights), valid=valid)
    return subprocess.Popen([sys.executable, str(PROJECT_ROOT / "scripts" / "train_letter_network.py"),
                             str(folder / f"{name}.npz"), str(folder / f"{name}.npy")])


# ---------------------------------------------------------------------------
# Measuring
# ---------------------------------------------------------------------------

def levels_of(raw: np.ndarray, cutoffs: RiskCutoffs) -> dict[str, np.ndarray]:
    """Which links get a warning, by the scores that the app shows."""
    scores = np.array([cutoffs.convert(float(value)) for value in raw])
    return {"medium": scores >= MEDIUM_FROM, "high": scores > HIGH_ABOVE}


def v2_1_levels(urls: pd.Series) -> dict[str, np.ndarray]:
    model = xgb.Booster(model_file=str(V2_1))
    raw = model.predict(xgb.DMatrix(feature_frame(urls), feature_names=FEATURE_NAMES))
    return levels_of(raw, load_cutoffs(V2_1))


def choose_cutoffs(raw: np.ndarray, homepage: np.ndarray) -> RiskCutoffs:
    """
    Cut-offs that keep the plan's limits on these genuine links.

    Each is the lowest score of a genuine link at which the limit still holds, rounded up
    to four decimals.  Between that score and the next lower one there is no genuine link
    here, so a slightly lower number can meet the limit as well.
    """
    medium = plan_limit(raw, homepage, MEDIUM_FALSE_ALARMS)             # Medium is >=, High is >
    high = plan_limit(raw, homepage, HIGH_FALSE_ALARMS)
    return RiskCutoffs(*(float(np.ceil(value * 1e4) / 1e4) for value in (medium, high)))


def side_by_side(rows: pd.DataFrame, warned: dict, repeats: int = 1000) -> dict:
    """Both models on the validation rows: by part, by source and by kind of link."""
    homepage, domains = (rows["kind"] == "homepage").to_numpy(), rows["domain"].to_numpy()
    parts, report = validation_parts(rows), {}
    for part, masks in parts.items():
        report[part] = {name: {level: {
            **{model: both_kinds(found[level][mask], homepage[mask], domains[mask], repeats)
               for model, found in warned.items()},
            "v3_minus_v2.1": difference(warned["v3"][level][mask], warned["v2.1"][level][mask],
                                        homepage[mask], domains[mask], repeats)}
            for level in ("medium", "high")} for name, mask in masks.items()}
    valid = (rows["set"] == "validation").to_numpy()
    report["by_source"] = {f"{source}, {'phishing' if label else 'genuine'}, {kind}": {
        model: {level: share(values[index], domains[index], 200) for level, values in found.items()}
        for model, found in warned.items()}
        for (source, label, kind), index in rows[valid].groupby(["source", "label", "kind"]).groups.items()}
    report["by_kind_of_link"] = by_group(rows, parts, warned)
    return report


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def compare(rows: pd.DataFrame, output: Path) -> None:
    """
    Text models alone and beside the trees, with several weights of the sources.

    PyTorch and xgboost each bring their own OpenMP library.  On macOS a program that
    used both hung once and crashed once, so the network is trained in a program of its own.
    """
    if output.exists():
        raise SystemExit(f"{output.name} exists.  Nothing was changed.")
    labels, homepage = rows["label"].to_numpy(), (rows["kind"] == "homepage").to_numpy()
    train = (rows["set"] == "train").to_numpy()
    texts = [link_text(url) for url in rows["clean"]]
    table, columns = input_table(rows["clean"]), LetterGroups.columns(texts, HASH_BITS)
    weights = {power: row_weights(rows[train], power) for power in SOURCE_POWERS}
    folder, numbers = Path(tempfile.mkdtemp()), encode(texts)
    network = start_network(folder, "network", numbers[train], labels[train], weights[SOURCE_POWER], numbers[~train])

    def text(penalty: float, power: float) -> np.ndarray:
        model = fit_letter_groups(columns[train], labels[train], weights[power], penalty)
        return columns @ model.weights + model.bias

    trees = tree_margin(fit_trees(table[train], labels[train], weights[SOURCE_POWER], INPUT_NAMES), table)
    scores = {"trees": trees}
    for power in SOURCE_POWERS:
        scores[f"letter groups, C={PENALTY:g}, source power {power:g}"] = text(PENALTY, power)
    for penalty in PENALTIES:
        reading = scores[f"letter groups, C={PENALTY:g}, source power {SOURCE_POWER:g}"] if penalty == PENALTY \
            else text(penalty, SOURCE_POWER)
        scores[f"letter groups, C={penalty:g}"] = reading
        for weight in TEXT_WEIGHTS:
            scores[f"trees + {weight:g} x letter groups, C={penalty:g}"] = trees + weight * reading
    if network.wait():
        raise SystemExit("The training of the network failed.")
    reading = np.zeros(len(rows))
    reading[~train] = np.load(folder / "network.npy")
    chosen = scores[f"trees + {TEXT_WEIGHT:g} x letter groups, C={PENALTY:g}"]
    scores |= {"letter network": reading, "trees + letter network": trees + reading,
               "trees + letter groups + letter network": chosen + reading}
    report = {"measure": "caught by the plan's rate when false alarms on validation are 4% and 0.75%",
              "chosen": {"trees": TREE_PARAMS, "rounds": TREE_ROUNDS, "text_weight": TEXT_WEIGHT,
                         "penalty": PENALTY, "source_power": SOURCE_POWER}, "parts": {}}
    for name, part in validation_parts(rows).items():
        found = report["parts"][name] = at_fixed_alarms(
            scores, part["phishing"], part["genuine"], homepage, rows["domain"], "trees",
            (MEDIUM_FALSE_ALARMS, HIGH_FALSE_ALARMS), 200)
        print(name)
        for model, levels in found.items():
            print(f"  {model:44}" + "  ".join(f"{value['caught']:.1%} {value['ci95']}" for value in levels.values()),
                  flush=True)
    _save(output, report)


def files_of(folder: Path, name: str) -> dict[str, Path]:
    return {"trees": folder / f"{name}_trees.json", "text": folder / f"{name}_text.safetensors",
            "details": folder / f"{name}.details.json"}


def train(rows: pd.DataFrame, folder: Path, output: Path, name: str, version: str) -> None:
    """Train on the training rows, choose the cut-offs on validation, save, and compare with version 2.1."""
    paths = files_of(folder, name)
    for path in (*paths.values(), output):
        if path.exists():
            raise SystemExit(f"{path.name} exists.  Nothing was changed.")
    labels, homepage = rows["label"].to_numpy(), (rows["kind"] == "homepage").to_numpy()
    learn = (rows["set"] == "train").to_numpy()
    table = input_table(rows["clean"])
    columns = LetterGroups.columns([link_text(url) for url in rows["clean"]], HASH_BITS)
    weights = row_weights(rows[learn], SOURCE_POWER)
    trees = fit_trees(table[learn], labels[learn], weights, INPUT_NAMES)
    text = fit_letter_groups(columns[learn], labels[learn], weights, PENALTY)
    mix = Mix(1 / (1 + TEXT_WEIGHT), TEXT_WEIGHT / (1 + TEXT_WEIGHT), 0.0)
    raw = mix.raw(tree_margin(trees, table), columns @ text.weights + text.bias)
    chooses = validation_parts(rows)["new period"]["genuine"]
    cutoffs = choose_cutoffs(raw[chooses], homepage[chooses])

    folder.mkdir(parents=True, exist_ok=True)
    data = bytes(trees.save_raw("json"))
    with open(paths["trees"], "xb") as file:
        file.write(data)
    record = {"version": version, "features": INPUT_NAMES, "mix": mix._asdict(), "risk_cutoffs": cutoffs._asdict(),
              "files": {"trees": {"name": paths["trees"].name, "sha256": hashlib.sha256(data).hexdigest()},
                        "text": {"name": paths["text"].name, "sha256": save_text_model(text, paths["text"])}}}
    _save(paths["details"], record)

    # What the app will load must give the same scores
    valid = (rows["set"] == "validation").to_numpy()
    if not np.allclose(load_link_model(paths["details"]).raw_scores(rows["clean"][valid].tolist()), raw[valid], atol=1e-6):
        raise SystemExit("The saved model gives other scores than the trained one.")
    describe(rows, paths["details"], output)


def describe(rows: pd.DataFrame, details: Path, output: Path) -> None:
    """Write the report of a saved model: settings, checksums, and both models on validation."""
    if output.exists():
        raise SystemExit(f"{output.name} exists.  Nothing was changed.")
    record = json.loads(details.read_text(encoding="utf-8"))
    model, valid = load_link_model(details), rows["set"] == "validation"
    learned, rows = int((~valid).sum()), rows[valid].reset_index(drop=True)
    raw, homepage = model.raw_scores(rows["clean"].tolist()), (rows["kind"] == "homepage").to_numpy()
    chooses = validation_parts(rows)["new period"]["genuine"]
    if choose_cutoffs(raw[chooses], homepage[chooses]) != model.cutoffs:
        raise SystemExit("The cut-offs of the model do not follow from these rows.")
    report = {
        "version": model.version, "model": record, "details_sha256": model_checksum(details),
        "v2.1_sha256": model_checksum(V2_1), "data": {"file": DATASET, "sha256": model_checksum(RAW_DIR / DATASET)},
        "code_sha256": code_checksums(), "package_versions": package_versions(),
        "settings": {"tree_params": TREE_PARAMS, "tree_rounds": TREE_ROUNDS, "hash_bits": HASH_BITS,
                     "penalty": PENALTY, "text_weight": TEXT_WEIGHT, "source_power": SOURCE_POWER, "seed": SEED,
                     "training_rows": learned},
        "cutoffs_chosen_on": {
            "rows": "validation, new period, genuine links from the random pool of the crawl", "links": int(chooses.sum()),
            "homepages": int((chooses & homepage).sum()), "limits": {"medium": MEDIUM_FALSE_ALARMS, "high": HIGH_FALSE_ALARMS}},
        "validation": side_by_side(rows, {"v2.1": v2_1_levels(rows["clean"]), "v3": levels_of(raw, model.cutoffs)}),
    }
    _save(output, report)
    for part in validation_parts(rows):
        for group, found in report["validation"][part].items():
            for level, models in found.items():
                print(f"{part}, {group}, {level}: " + "  ".join(
                    f"{name} {models[name]['rate']:.1%} {models[name]['ci95']}" for name in ("v2.1", "v3")))
    print(json.dumps(record["risk_cutoffs"]), details.name)


def _save(path: Path, report: dict) -> None:
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the third link model.")
    parser.add_argument("command", choices=["compare", "train", "report"])
    parser.add_argument("--models", type=Path, default=MODELS)
    parser.add_argument("--name", default="url_model_v3.1", help="start of the names of the model files")
    parser.add_argument("--version", default="3.1")
    parser.add_argument("--output", type=Path, help="Where the results go")
    chosen = parser.parse_args()
    started, rows = time.time(), load_rows()
    if chosen.command == "compare":
        compare(rows, chosen.output or PROCESSED / "url_design_v3.1.json")
    elif chosen.command == "report":
        describe(rows, files_of(chosen.models, chosen.name)["details"], chosen.output or PROCESSED / f"{chosen.name}.json")
    else:
        train(rows, chosen.models, chosen.output or PROCESSED / f"{chosen.name}.json", chosen.name, chosen.version)
    print(f"{time.time() - started:.0f} s")


if __name__ == "__main__":
    main()
