"""
scripts/evaluate_url_model_v3.py
================================
The one measurement of link models v2.1 and v3 on the new test, by the plan in
data/processed/url_test_plan_v3.json.

    python scripts/evaluate_url_model_v3.py lock --name v3.1   # record every checksum
    python scripts/evaluate_url_model_v3.py dry-run            # on validation rows
    python scripts/evaluate_url_model_v3.py test --lock data/processed/url_lock_v3.1.json

``test`` runs once.  It refuses if its result file exists, or if one checksum in the lock
has changed: the plan, the test file, both models, the code that decides a score and the
code of this measurement.  It prints nothing before the result file is written.  The
decision is computed from the plan's rule.

``dry-run`` gives validation rows the columns and the groups of the test, and writes to a
folder that the caller names.  Its numbers are not a result: v3 was chosen on these rows.

The result file has counts, rates and site names.  Full links of mistakes go only to
data/raw/url_v3/, which git ignores.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.approved_link_model import code_checksums, package_versions
from backend.url_extractor.link_model import load_link_model
from backend.url_extractor.url_risk import details_path
from scripts.build_url_dataset_v3 import RAW_DIR, SHORTENERS, FILE_HOSTS, load, on_host
from scripts.train_url_model_v3 import MODELS, PROCESSED, V2_1, levels_of, v2_1_levels
from scripts.url_plan_v3 import both_kinds, difference, plan_rate, share

PLAN      = PROCESSED / "url_test_plan_v3.json"
RESULTS   = PROCESSED / "url_evaluation_v3.json"
MISTAKES  = RAW_DIR / "mistakes_new_test_v3.csv"
LEVELS    = ("medium", "high")
MODELS_COMPARED = ("v2.1", "v3")
# The code that turns scores into the numbers of the plan
MEASURE_CODE = ("scripts/evaluate_url_model_v3.py", "scripts/url_plan_v3.py", "scripts/train_url_model_v3.py",
                "scripts/url_metrics.py", "scripts/train_xgboost.py", "scripts/build_url_dataset_v3.py")
COLUMNS = ("clean", "label", "domain", "kind", "source", "pool", "url", "http_page", "login_page",
           "company_name", "group")


def sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# Lock
# ---------------------------------------------------------------------------

def current(details: Path) -> dict:
    """Every checksum that the test depends on.  The one of the test file is taken from the plan."""
    record = json.loads(details.read_text(encoding="utf-8"))
    files = [V2_1, details_path(V2_1), details,
             *(details.with_name(record["files"][part]["name"]) for part in ("trees", "text"))]
    return {"details": details.name, "version": record["version"], "plan_sha256": sha256(PLAN),
            "test_file_sha256": json.loads(PLAN.read_text(encoding="utf-8"))["test_file_sha256"],
            "models_sha256": {path.name: sha256(path) for path in files},
            "scoring_code_sha256": code_checksums(),
            "measuring_code_sha256": {name: sha256(PROJECT_ROOT / name) for name in MEASURE_CODE},
            "package_versions": package_versions()}


def write_lock(details: Path, path: Path) -> None:
    if path.exists():
        raise SystemExit(f"{path.name} exists.  A changed model gets a new name.")
    if RESULTS.exists():
        raise SystemExit("The new test has already been used.")
    save(path, {"locked": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"), **current(details)})
    print(f"{path.name} written")


def check_lock(path: Path) -> dict:
    """
    Raises:
        SystemExit: If anything differs from the lock.
    """
    lock = json.loads(path.read_text(encoding="utf-8"))
    now = current(MODELS / Path(lock["details"]).name)
    changed = [name for name in now if now[name] != lock.get(name)]
    if changed:
        raise SystemExit(f"Changed since the lock: {', '.join(changed)}.  Nothing was measured.")
    return lock


def read_test(expected: str, path: Path) -> pd.DataFrame:
    """The rows of the test, from the same bytes whose checksum was compared."""
    import io
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit("The test file is not the one that was sealed.  Nothing was measured.")
    return pd.read_parquet(io.BytesIO(data))


# ---------------------------------------------------------------------------
# Measuring
# ---------------------------------------------------------------------------

def warnings_of(rows: pd.DataFrame, details: Path) -> dict[str, dict[str, np.ndarray]]:
    """``{model: {level: warned}}`` on the column ``clean`` and, under "as collected", on ``url``."""
    model = load_link_model(details)

    def both(urls: pd.Series) -> dict:
        return {"v2.1": v2_1_levels(urls), "v3": levels_of(model.raw_scores(urls.tolist()), model.cutoffs)}
    http = rows["http_page"].to_numpy(bool)
    found = both(rows["clean"])
    if http.any():
        collected = both(rows.loc[http, "url"])
        for name in found:
            for level in LEVELS:
                values = found[name][level].copy()
                values[http] = collected[name][level]
                found[name][f"{level}, as collected"] = values
    return found


def measure(rows: pd.DataFrame, warned: dict, plan: dict, repeats: int = 1000) -> dict:
    """Everything that the plan asks for, with the decision."""
    missing = set(COLUMNS) - set(rows.columns)
    if missing:
        raise ValueError(f"Columns are missing: {', '.join(sorted(missing))}.")
    homepage, domains = (rows["kind"] == "homepage").to_numpy(), rows["domain"].to_numpy()
    label, group = rows["label"].to_numpy(), rows["group"].to_numpy()
    headline = group == "headline"
    phishing = headline & (label == 1)
    genuine = headline & (label == 0) & (rows["pool"] == "random").to_numpy()
    endings = headline & (label == 0) & (rows["pool"] == "same endings").to_numpy()

    def rated(mask: np.ndarray) -> dict:
        return {level: {
            **{model: both_kinds(warned[model][level][mask], homepage[mask], domains[mask], repeats)
               for model in MODELS_COMPARED},
            "v3_minus_v2.1": difference(warned["v3"][level][mask], warned["v2.1"][level][mask],
                                        homepage[mask], domains[mask], repeats)} for level in LEVELS}

    def plain(mask: np.ndarray, ending: str = "") -> dict:
        return {level: {model: share(warned[model][level + ending][mask], domains[mask], repeats)
                        for model in MODELS_COMPARED} for level in LEVELS} if mask.any() else {"links": 0}

    http = rows["http_page"].to_numpy(bool) & (label == 0)
    login, company = rows["login_page"].to_numpy(bool), rows["company_name"].to_numpy(bool)
    main_result = {"phishing caught": rated(phishing), "false alarms": rated(genuine)}
    return {
        "rows": {"phishing": int(phishing.sum()), "genuine, random": int(genuine.sum()),
                 "genuine, same endings": int(endings.sum())},
        "headline": main_result,
        "decision": decide(warned, phishing, genuine, homepage, plan),
        "reported_separately": {
            "genuine from endings phishing prefers, false alarms": rated(endings),
            "sources": {f"{source}, {'caught' if value else 'false alarms'}": plain(
                headline & (rows["source"] == source).to_numpy() & (label == value))
                for source, value in sorted(set(zip(rows["source"][headline], label[headline])))},
            "shared hosting, homepages, caught": plain((group == "shared hosting") & homepage & (label == 1)),
            "shared hosting, homepages, false alarms": plain((group == "shared hosting") & homepage & (label == 0)),
            "short links, false alarms": plain((group == "short links") & (label == 0)),
            "shared files, false alarms": plain((group == "shared files") & (label == 0)),
            "http pages in the headline as collected, false alarms": plain(headline & http, ", as collected")
            if (headline & http).any() else {"links": 0},
            "the same http pages written with https, false alarms": plain(headline & http),
            "lookalikes and company names, caught (rough)": plain(phishing & company),
            "login pages, counts only": {
                word: {"links": int(mask.sum()), **{f"{model}, {level}": int(warned[model][level][mask].sum())
                                                    for model in MODELS_COMPARED for level in LEVELS}}
                for word, mask in (("phishing", phishing & login), ("genuine", genuine & login))}},
        "sites_flagged_by_v3_at_high": sorted(set(domains[genuine & warned["v3"]["high"]]))[:100],
    }


def decide(warned: dict, phishing: np.ndarray, genuine: np.ndarray, homepage: np.ndarray, plan: dict) -> dict:
    """The plan's rule on the exact point values.  A tie in false alarms is not fewer."""
    rates = {model: {level: {"caught": plan_rate(warned[model][level][phishing], homepage[phishing]),
                             "false_alarms": plan_rate(warned[model][level][genuine], homepage[genuine])}
                     for level in LEVELS} for model in MODELS_COMPARED}
    better = {level: rates["v3"][level]["caught"] >= rates["v2.1"][level]["caught"]
              and rates["v3"][level]["false_alarms"] < rates["v2.1"][level]["false_alarms"] for level in LEVELS}
    target, new = plan["target"], rates["v3"]
    met = {"medium, caught": new["medium"]["caught"] >= target["medium"]["caught_at_least"],
           "medium, false alarms": new["medium"]["false_alarms"] <= target["medium"]["false_alarms_at_most"],
           "high, false alarms": new["high"]["false_alarms"] <= target["high"]["false_alarms_at_most"]}
    return {"rule": plan["v3_replaces_v2.1_only_if"], "rates": rates, "v3_better_at": better,
            "v3_replaces_v2.1": all(better.values()), "target_met": {**met, "all": all(met.values())}}


def mistakes(rows: pd.DataFrame, warned: dict) -> pd.DataFrame:
    """Every headline link that a model got wrong at Medium.  For data/raw only."""
    wrong = {model: warned[model]["medium"] != (rows["label"] == 1).to_numpy() for model in MODELS_COMPARED}
    found = rows.assign(**{f"wrong_{model}": values for model, values in wrong.items()})
    found = found[(wrong["v2.1"] | wrong["v3"])]
    return found[["group", "label", "source", "pool", "kind", "domain", "wrong_v2.1", "wrong_v3", "clean"]]


def save(path: Path, report: dict) -> None:
    """
    Complete or not at all, and never over an existing file.

    A draft is written to the disk first.  os.link() then gives it its name and, unlike
    a rename, fails if the name is taken.

    Raises:
        FileExistsError: If the file exists.  It is not changed.
        OSError:         If it cannot be written.  Then there is no file.
    """
    text = json.dumps(report, indent=2) + "\n"
    draft = path.with_name(f".{path.name}.{os.getpid()}.draft")
    try:
        with open(draft, "w", encoding="utf-8") as file:
            file.write(text)
            file.flush()
            os.fsync(file.fileno())
        os.link(draft, path)
    finally:
        draft.unlink(missing_ok=True)


def test(lock_path: Path) -> None:
    if RESULTS.exists():
        raise SystemExit(f"{RESULTS.name} exists: the new test has already been used.")
    if MISTAKES.exists():
        raise SystemExit(f"{MISTAKES.name} exists.  Look at it before going on.")
    lock = check_lock(lock_path)
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    rows = read_test(lock["test_file_sha256"], RAW_DIR / plan["test_file"])
    warned = warnings_of(rows, MODELS / lock["details"])
    report = {"measured": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"),
              "lock": {"file": lock_path.name, "sha256": sha256(lock_path)}, **measure(rows, warned, plan)}
    save(RESULTS, report)
    mistakes(rows, warned).to_csv(MISTAKES, index=False)
    print(json.dumps(report["decision"], indent=2))


# ---------------------------------------------------------------------------
# Dry run
# ---------------------------------------------------------------------------

def like_the_test(rows: pd.DataFrame) -> pd.DataFrame:
    """
    Validation rows with the columns and groups of the test.  The new period is the
    headline.  The groups come from the older rows, which have shared hosting, short
    links and shared files.
    """
    hosts = rows["clean"].str.removeprefix("https://").str.split("/").str[0]
    old = rows["source"] == "phreshphish"
    short = hosts.map(lambda host: on_host(host, SHORTENERS)).astype(bool)
    files = hosts.map(lambda host: on_host(host, FILE_HOSTS)).astype(bool)
    group = np.select([~old, rows["shared"].astype(bool), short, files],
                      ["headline", "shared hosting", "short links", "shared files"], "")
    rows = rows.assign(group=group, weight=1.0)
    rows["domain"] = rows["site"].where(rows["group"] == "shared hosting", rows["domain"])
    return rows[rows["group"] != ""].reset_index(drop=True)


def dry_run(details: Path, folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    rows = like_the_test(load("validation"))
    warned = warnings_of(rows, details)
    report = {"note": "A dry run on validation rows, on which v3 was chosen.  Not a result.",
              **measure(rows, warned, json.loads(PLAN.read_text(encoding="utf-8")))}
    save(folder / "dry_run.json", report)
    mistakes(rows, warned).to_csv(folder / "dry_run_mistakes.csv", index=False)
    print(json.dumps(report["decision"], indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure link models v2.1 and v3 on the new test.")
    commands = parser.add_subparsers(dest="command", required=True)
    lock = commands.add_parser("lock")
    lock.add_argument("--name", required=True, help="the version of the model, for example v3.1")
    dry = commands.add_parser("dry-run")
    dry.add_argument("--output", type=Path, required=True, help="a folder outside data/processed")
    for command in (lock, dry):
        command.add_argument("--details", type=Path, default=MODELS / "url_model_v3.1.details.json")
    commands.add_parser("test").add_argument("--lock", type=Path, required=True)
    chosen = parser.parse_args()
    if chosen.command == "lock":
        version = json.loads(chosen.details.read_text(encoding="utf-8"))["version"]
        if chosen.name != f"v{version}":
            raise SystemExit(f"{chosen.details.name} is version {version}, not {chosen.name}.  Nothing was locked.")
        write_lock(chosen.details, PROCESSED / f"url_lock_{chosen.name}.json")
    elif chosen.command == "dry-run":
        dry_run(chosen.details, chosen.output)
    else:
        test(chosen.lock)


if __name__ == "__main__":
    main()
