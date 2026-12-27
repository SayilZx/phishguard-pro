"""
scripts/evaluate_link_rules.py
==============================
Test 1 of data/processed/url_test_plan_everyday_2.json: may the link rules change scores in
the app, together with link model v3.1?

    python scripts/evaluate_link_rules.py dry-run --output FOLDER   # validation and practice sets only
    python scripts/evaluate_link_rules.py lock                      # divide the sealed links, record every checksum
    python scripts/evaluate_link_rules.py test                      # once, after the lock is committed

"v3.1" is the approved link model alone.  "new" is the same score after
backend.link_rules.rules.judge(), called as the app calls it.

``test`` refuses if the lock, the plan or any code is not committed as it is now, if a
checksum has changed, or if the test was started before.  The start is written to
data/processed before the first score, so a run that stops half way uses the test up as well.
It prints nothing before the result is written.

How the plan is read
--------------------
Points 1 to 4 are plain shares of links, by the first plan's words for "the other groups".
Counts decide, so nothing is rounded: 1% of 1,500 is 15 links, 0.1% of 2,000 is 2.  For
points 3 and 4 a link is raised by the lookalike rule if it is Medium or higher and would be
Low without that rule.  Point 5 compares two counts of the same pages.
Pages of known sites are reported and decide nothing.

Results have counts and rates.  No link of the data is ever opened.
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

from backend.link_rules import approval
from backend.link_rules.rules import Judged, judge
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM
from scripts import evaluate_everyday_links as links_test
from scripts import everyday_split as parts
from scripts.evaluate_url_model_v3 import save, sha256
from scripts.url_plan_v3 import share

PROCESSED, V3_1 = parts.PROCESSED, links_test.training.V3_1
LOCK, RESULTS = parts.RULES_LOCK, parts.RULES_RESULTS
STARTED  = PROCESSED / "url_evaluation_link_rules.started.json"
MISTAKES = parts.RAW_DIR / "mistakes_link_rules_test.csv"
MEASURE_CODE = ("scripts/evaluate_link_rules.py", *links_test.MEASURE_CODE)
ROWS = {"short links": 1500, "lookalikes": 1020, "similar names": 2000, "random": 2000, parts.KNOWN_SITES: 411}
RULES = ("short_link", "shared_place", "company_site", "lookalike")


# ---------------------------------------------------------------------------
# Lock
# ---------------------------------------------------------------------------

def current() -> dict:
    """Every checksum that the test depends on, without the two parts."""
    rules = approval.make_record()
    models = {name: sha256(V3_1.with_name(name)) for name in rules["link_model_files_sha256"]}
    if rules["link_model"] != "3.1" or V3_1.name not in models or models != rules["link_model_files_sha256"]:
        raise SystemExit("The files of link model 3.1 are not the approved ones.  Nothing was measured.")
    return {"plans_sha256": {path.name: sha256(path) for path in (parts.PLAN, parts.FIRST_PLAN)},
            "rules_version": rules["version"], "link_model": rules["link_model"], "link_model_files_sha256": models,
            "link_model_approval_sha256": sha256(approval.link_model.APPROVAL_RECORD),
            "code_sha256": rules["code_sha256"],
            "measuring_code_sha256": {name: sha256(PROJECT_ROOT / name) for name in MEASURE_CODE},
            "sets_sha256": parts.sealed_checksums(), "package_versions": rules["package_versions"]}


def lock() -> None:
    if LOCK.exists():
        raise SystemExit("There is a lock already.  Nothing was changed.")
    parts.require_unused(STARTED, RESULTS, MISTAKES)
    now = current()
    parts.require_committed(committed_files()[1:])
    save(LOCK, {"test": "1, link rules", "locked": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"),
                **now, "split": parts.write_split()})
    print(f"{LOCK.name} written.  Commit it, then the test can run once.")


def committed_files() -> list[Path]:
    return [LOCK, parts.PLAN, parts.FIRST_PLAN, approval.link_model.APPROVAL_RECORD,
            *(PROJECT_ROOT / name for name in (*approval.CODE_FILES, *MEASURE_CODE))]


def check_lock() -> dict:
    parts.require_committed(committed_files())
    locked = json.loads(LOCK.read_text(encoding="utf-8"))
    parts.compare(locked, current())
    return locked


# ---------------------------------------------------------------------------
# Measuring
# ---------------------------------------------------------------------------

def measure(rows: pd.DataFrame, old: list[float], judged: list[Judged], repeats: int = 1000) -> dict:
    """``rows`` needs clean, domain, kind, group and imitation; ``old`` has the scores of v3.1 alone."""
    group, kind, domains = (rows[name].to_numpy() for name in ("group", "kind", "domain"))
    kinds = rows["imitation"].fillna("").to_numpy()
    scores = {"v3.1": np.array(old, float), "new": np.array([one.score for one in judged], float)}
    changed = {name: np.array([name in one.rules for one in judged]) for name in RULES}
    hidden = np.array([bool(one.facts and one.facts.destination_hidden) for one in judged])
    own = np.array([bool(one.facts and one.facts.company) for one in judged])
    high = {name: values > HIGH_ABOVE for name, values in scores.items()}

    def of(mask: np.ndarray, warned: np.ndarray) -> dict:
        return share(warned[mask], domains[mask], repeats)

    def levels(mask: np.ndarray) -> dict:
        return {name: {"low": of(mask, values < MEDIUM_FROM),
                       "medium": of(mask, (values >= MEDIUM_FROM) & (values <= HIGH_ABOVE)),
                       "high": of(mask, values > HIGH_ABOVE),
                       "medium_or_higher": of(mask, values >= MEDIUM_FROM)} for name, values in scores.items()}

    def pages(name: str) -> dict:
        mask = group == name
        return {"raised by the lookalike rule": of(mask, changed["lookalike"]), **levels(mask),
                **{part: levels(mask & (kind == value)) for part, value in (("homepages", "homepage"), ("with_a_path", "path"))}}
    short, copies, similar, random = (group == name for name in ("short links", "lookalikes", "similar names", "random"))
    points = {"1": of(short, high["new"]), "2": of(copies, scores["new"] >= MEDIUM_FROM), "3": of(similar, changed["lookalike"]),
              "4": of(random, changed["lookalike"]),
              "5": {"v3.1": of(random, high["v3.1"]), "new": of(random, high["new"]),
                    "pages that only the new version rates High": int((random & high["new"] & ~high["v3.1"]).sum())}}
    return {
        "rows": {name: int((group == name).sum()) for name in sorted(set(group))},
        "points": points, "decision": decide(points),
        "about_the_intervals": "95%, bootstrap over registered domains. If no link was found, it says 0 to 0. That is not "
                               "proof that there are none: the true share can still be about 3 divided by the number of links.",
        "reported_beside_them": {
            "short links": {**levels(short), "not recognised as short links": of(short, ~hidden)},
            "clear lookalikes": levels(copies),
            "each kind of lookalike": {name: levels(copies & (kinds == name)) for name in sorted(set(kinds[copies]))},
            "similar names, all warnings": levels(similar),
            "random": pages("random"), parts.KNOWN_SITES: pages(parts.KNOWN_SITES),
            "links on proven sites of listed companies": {
                name: {"links": int((own & (group == name)).sum()),
                       "high_with_v3.1": int((own & high["v3.1"] & (group == name)).sum()),
                       "high_after_the_rules": int((own & high["new"] & (group == name)).sum()),
                       "lowered_from_high_to_medium": int((changed["company_site"] & (group == name)).sum())}
                for name in sorted(set(group))},
            "links that each rule changed": {rule: {name: int((mask & (group == name)).sum()) for name in sorted(set(group))}
                                             for rule, mask in changed.items()}},
    }


def decide(points: dict) -> dict:
    """The five points of the plan on whole numbers of links."""
    def at_most(point: dict, per_thousand: int) -> bool:
        return point["warned"] * 1000 <= per_thousand * point["links"]
    if not all(point["links"] for point in (points["1"], points["2"], points["3"], points["4"], *(points["5"][name] for name in ("v3.1", "new")))):
        raise ValueError("A group of the plan has no links.")
    held = {"1": at_most(points["1"], 10), "2": points["2"]["warned"] * 100 >= 95 * points["2"]["links"],
            "3": at_most(points["3"], 10), "4": at_most(points["4"], 1),
            "5": points["5"]["new"]["warned"] <= points["5"]["v3.1"]["warned"]}
    return {"points": held, "link_rules_may_go_live": all(held.values()),
            "failed": [name for name, value in held.items() if not value]}


def score(rows: pd.DataFrame) -> tuple[list[float], list[Judged]]:
    links = rows["clean"].tolist()
    old = links_test.scores_of(links, V3_1)
    return old, judge(links, old)


def wrong(rows: pd.DataFrame, old: list[float], judged: list[Judged]) -> pd.DataFrame:
    """Links that a version got wrong: genuine ones at Medium (short links at High), lookalikes at Low.  For data/raw only."""
    copies, short = (rows["group"] == "lookalikes").to_numpy(), (rows["group"] == "short links").to_numpy()
    found = {}
    for name, values in (("v3.1", np.array(old, float)), ("new", np.array([one.score for one in judged], float))):
        medium, high = values >= MEDIUM_FROM, values > HIGH_ABOVE
        found[f"wrong_{name}"] = np.where(copies, ~medium, np.where(short, high, medium))
    return rows.assign(**found, rules=[",".join(one.rules) for one in judged]).loc[found["wrong_v3.1"] | found["wrong_new"]]


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def sealed_rows(locked: dict) -> pd.DataFrame:
    """The rows of test 1.  The file of test 2 and the undivided one are not opened as tables."""
    genuine = parts.read_checked(parts.PARTS["test 1"], locked["split"]["sha256"][parts.PARTS["test 1"]])
    names = [parts.read_checked(name, locked["sets_sha256"][name]) for name in parts.SETS[1:]]
    rows = links_test.in_one_table(genuine.iloc[:0], genuine, *names)
    if rows["group"].value_counts().to_dict() != ROWS:
        raise SystemExit("These are not the rows of test 1.  Nothing was measured.")
    return rows


def test() -> None:
    parts.require_unused(STARTED, RESULTS, MISTAKES)
    locked = check_lock()
    rows = sealed_rows(locked)
    score(pd.DataFrame({"clean": ["https://example.com", "https://bit.ly/example"]}))     # a broken setup must show before the start
    parts.write_start(STARTED, LOCK)
    old, judged = score(rows)
    report = {"measured": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"), "plan": parts.PLAN.name,
              "note": "The plan was written with the validation results in view.",
              "lock": {"file": LOCK.name, "sha256": sha256(LOCK)}, **measure(rows, old, judged)}
    save(RESULTS, report)
    wrong(rows, old, judged).to_csv(MISTAKES, index=False)
    print(json.dumps(report["decision"], indent=2))


def dry_run(folder: Path) -> None:
    if (folder / "dry_run.json").exists():
        raise SystemExit("There is a dry run in that folder.  Nothing was changed.")
    folder.mkdir(parents=True, exist_ok=True)
    rows = links_test.validation_table()
    rows = rows[rows["group"].isin(ROWS)].reset_index(drop=True)
    old, judged = score(rows)
    report = {"note": "A dry run on validation rows and practice sets.  Not a result.", **measure(rows, old, judged)}
    save(folder / "dry_run.json", report)
    wrong(rows, old, judged).to_csv(folder / "dry_run_mistakes.csv", index=False)
    print(json.dumps(report["decision"], indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="Test the link rules with link model 3.1, once.")
    parser.add_argument("command", choices=["dry-run", "lock", "test"])
    parser.add_argument("--output", type=Path, help="a folder outside data/processed (dry-run)")
    chosen = parser.parse_args()
    if (chosen.command == "dry-run") != bool(chosen.output):
        parser.error("dry-run needs --output, the others need nothing.")
    if chosen.output:
        dry_run(chosen.output)
    else:
        {"lock": lock, "test": test}[chosen.command]()


if __name__ == "__main__":
    main()
