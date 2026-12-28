"""
scripts/evaluate_link_rules_1_1.py
==================================
The test of data/processed/url_test_plan_link_rules_1_1.json: may link rules 1.1 replace 1.0?

    python scripts/evaluate_link_rules_1_1.py dry-run --tricks FILE --output FOLDER
    python scripts/evaluate_link_rules_1_1.py lock --tricks FILE     # copies the tricks, records every checksum
    python scripts/evaluate_link_rules_1_1.py test                   # once, after the lock is committed

FILE is a CSV with the columns link, where, expected and kind, see the plan.  A dry run uses
tricks of the author, never those of the test.

Version 1.0 is backend/ and config/ of commit 01d8bd6, unpacked into a temporary folder and
run in processes of its own.  Both versions get the same links in the same portions.

``test`` refuses if the lock, the plan, the tricks or any code is not committed as it is now,
if a checksum has changed, or if the test was started before.  The start is written before
the first score, so a run that stops half way uses the test up as well.  The sets hold no
sealed row.  Results have counts; addresses are printed or saved for invented tricks only.
Links that differ go to data/raw, which git ignores.  No link is ever opened.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import random
import re
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.api import reasons as wording
from backend.api.schemas import ScanRequest
from backend.link_rules import approval
from backend.link_rules.before_at import readable
from backend.link_rules.names import listed_owners
from backend.link_rules.rules import judge
from backend.message_checks.run import check_contents
from backend.url_extractor.link_model import load_link_model
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM
from scripts import evaluate_everyday_links as links_test
from scripts import everyday_split as parts
from scripts.evaluate_url_model_v3 import save, sha256

PROCESSED, V3_1 = parts.PROCESSED, links_test.training.V3_1
PLAN    = PROCESSED / "url_test_plan_link_rules_1_1.json"
TRICKS  = PROCESSED / "link_rules_1_1_tricks.csv"
LOCK    = PROCESSED / "url_lock_link_rules_1_1.json"
RESULTS = PROCESSED / "url_evaluation_link_rules_1_1.json"
STARTED = PROCESSED / "url_evaluation_link_rules_1_1.started.json"
MISTAKES = parts.RAW_DIR / "differences_link_rules_1_1.csv"
OLD_COMMIT = "01d8bd6"
SEED = 20261228

# What decides a result beside approval.CODE_FILES: the callers in the app, the pages and this test
CALLERS = ("backend/api/schemas.py", "backend/api/routes.py", "backend/api/reasons.py", "backend/api/combine.py",
           "backend/message_checks/links.py", "backend/message_checks/run.py", "backend/message_checks/companies.py",
           "backend/message_checks/job_requests.py", "backend/url_extractor/link_notes.py", "frontend/static/js/link.js",
           "frontend/static/js/main.js", "frontend/static/js/landing.js")
MEASURE_CODE = ("scripts/evaluate_link_rules_1_1.py", "scripts/link_rules_answers.py", *CALLERS, *links_test.MEASURE_CODE)

FILES = {name: parts.RAW_DIR.parent / name for name in (
    "everyday/dataset_v3.2.parquet", "everyday/crawl_train.parquet", "everyday/crawl_validation.parquet",
    "url_v3/crawl/train.parquet", "url_v3/crawl/validation.parquet", "url_v3/crawl/train_new_endings.parquet",
    "everyday/dev_short_links.parquet", "everyday/dev_lookalikes.parquet", "everyday/dev_similar_names.parquet")}
RULES = ("short_link", "shared_place", "company_site", "lookalike")
MADE_UP_SCORES = (0.05, 0.3, 0.45, 0.72, 0.95)
MADE_UP_LIMITS = ((MEDIUM_FROM, HIGH_ABOVE), (0.2, 0.5), (0.5, 0.8))
PORTION = 3000
COLUMNS = ["link", "where", "expected", "kind"]


# ---------------------------------------------------------------------------
# The sets
# ---------------------------------------------------------------------------

# On purpose not the code of the rule: a second, simple reading of the plan's definition
_SITE_PART_RE = re.compile(r"^(?:(?:https?|ftp):[/\\]*)?([^/?#]*)(.*)$", re.I | re.S)


def has_text_before_at(link: str) -> bool:
    return bool(re.search(r"[^@]@", _SITE_PART_RE.match(link.strip()).group(1)))


def has_at_behind_site(link: str) -> bool:
    return bool(re.search(r"@|%(?:25)*40|\uff20|\ufe6b", _SITE_PART_RE.match(link.strip()).group(2), re.I))


def made_links(count: int = 1500) -> list[str]:
    """Links with an @ behind the site part, from patterns of real pages and invented names."""
    chance = random.Random(SEED)
    first = "ada bola chidi dami emeka femi grace hana ivan joy kemi lara musa ngozi ola priya rosa sade tobi uma".split()
    last = "bakes codes cooks draws hikes knits paints plays reads runs sings travels writes builds teaches films".split()
    profiles = ["https://www.tiktok.com/@{n}", "https://www.tiktok.com/@{n}/video/{d}", "tiktok.com/@{n}", "https://medium.com/@{n}",
                "https://medium.com/@{n}/my-week-in-{w}-{h}", "https://www.youtube.com/@{n}", "https://youtube.com/@{n}/videos",
                "https://www.youtube.com/@{n}?si={h}", "https://www.threads.net/@{n}", "https://www.threads.net/@{n}/post/{h}",
                "https://mastodon.social/@{n}", "https://mastodon.social/@{n}@fosstodon.org/{d}", "https://t.me/s/@{n}",
                "https://www.flickr.com/photos/{d}@N0{e}/", "https://www.npmjs.com/package/@{n}/{w}", "https://substack.com/@{n}",
                "https://unpkg.com/{w}@{e}.2.1/index.js", "https://www.google.com/maps/@{e}.51,-0.12,14z", "https://tiktok.com/%40{n}"]
    emails = ["https://www.{w}-club.example/contact/{n}@mail.example", "https://news.example/unsubscribe?email={n}@mail.example",
              "https://news.example/unsubscribe?email={n}%40mail.example&id={d}", "https://example.com?user={n}@mail.example",
              "https://example.com#{n}@mail.example", "https://forum.example/u/{n}@mail.example/posts", "www.example.org/?q={n}@mail.example",
              "https://accounts.google.com/signin?Email={n}@gmail.com", "https://www.paypal.com/myaccount?mail={n}@mail.example",
              "https://github.com/{n}/{w}/commits?author={n}@mail.example", "https://bit.ly/{w}?m={n}@mail.example"]
    links: dict[str, None] = {}
    patterns = profiles + emails
    for number in range(count * 3):
        name = chance.choice(first) + chance.choice(["", ".", "_", "-"]) + chance.choice(last) + chance.choice(["", str(chance.randrange(1, 99))])
        links[patterns[number % len(patterns)].format(
            n=name, w=chance.choice(last), d=chance.randrange(10**8, 10**9), e=chance.randrange(1, 9), h=f"{chance.randrange(16**10):010x}")] = None
        if len(links) == count:
            break
    return list(links)


def read_sets() -> tuple[dict[str, list[str]], dict]:
    """The links of sets 2 and 3 by group, and what the report says about them."""
    rows = pd.read_parquet(FILES["everyday/dataset_v3.2.parquet"], columns=["url", "clean", "label", "set", "domain", "shared"])
    if set(rows["set"]) != {"train", "validation"}:
        raise SystemExit("The data hold other rows than training and validation.  Nothing was measured.")
    rows["url"] = rows["url"].fillna(rows["clean"])
    usable = rows["url"].map(lambda link: len(link.encode()) <= 2048 and link == link.strip())
    before = rows["url"].map(has_text_before_at)
    genuine, phishing = (rows[(rows["label"] == label) & usable & ~before] for label in (0, 1))
    crawled = [pd.read_parquet(path, columns=["url"])["url"].dropna() for name, path in FILES.items() if "crawl" in name]
    with_at = {link.strip() for links in (genuine["url"], rows.loc[(rows["label"] == 0), "clean"], *crawled) for link in links
               if has_at_behind_site(link) and not has_text_before_at(link) and len(link.encode()) <= 2048}

    def some(links: pd.Series, count: int) -> list[str]:
        links = links.drop_duplicates().sort_values()
        return links.sample(min(count, len(links)), random_state=SEED).tolist()

    companies = {domain for domain in genuine["domain"].unique() if listed_owners(domain)}
    practice = {name: pd.read_parquet(FILES[f"everyday/dev_{name}.parquet"])["clean"].drop_duplicates().tolist()
                for name in ("short_links", "lookalikes", "similar_names")}
    sets = {
        "genuine, drawn": some(genuine["url"], 20_000),
        "genuine, real links with an @ behind the site part": sorted(with_at),
        "genuine, made by a program with an @ behind the site part": made_links(),
        **{f"regression, practice {name.replace('_', ' ')}": links for name, links in practice.items()},
        "regression, shared hosting": some(genuine.loc[genuine["shared"].astype(bool), "url"], 3000),
        "regression, addresses of listed companies": some(genuine.loc[genuine["domain"].isin(companies), "url"], 3000),
        "regression, phishing": some(phishing["url"], 8000),
        "regression, phishing with an @ behind the site part": some(phishing.loc[phishing["url"].map(has_at_behind_site), "url"], 5000),
    }
    about = {"genuine links left out because of text before an @": int((before & (rows["label"] == 0)).sum()),
             "of so many genuine links": int((rows["label"] == 0).sum())}
    return sets, about


def checksum_of(sets: dict[str, list[str]]) -> str:
    return hashlib.sha256(json.dumps(sets, sort_keys=True).encode()).hexdigest()


def read_tricks(path: Path) -> pd.DataFrame:
    """
    Raises:
        SystemExit: If the file is not as the plan says.
    """
    rows = pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8")
    if list(rows.columns) != COLUMNS:
        raise SystemExit(f"The columns of the tricks must be {', '.join(COLUMNS)}.  Nothing was done.")
    if not (rows["where"].isin(["link", "message"]).all() and rows["expected"].isin(["medium", "high"]).all()
            and rows["link"].str.strip().ne("").all() and rows["kind"].ne("").all()):
        raise SystemExit("A trick has an unknown place or level, or a part is missing.  Nothing was done.")
    if rows.duplicated(["link", "where"]).any():
        raise SystemExit("A trick occurs twice.  Nothing was done.")
    return rows


# ---------------------------------------------------------------------------
# Lock
# ---------------------------------------------------------------------------

def current() -> dict:
    """Every checksum that the test depends on, without the tricks."""
    rules = approval.make_record()
    models = {name: sha256(V3_1.with_name(name)) for name in rules["link_model_files_sha256"]}
    if rules["link_model"] != "3.1" or V3_1.name not in models or models != rules["link_model_files_sha256"]:
        raise SystemExit("The files of link model 3.1 are not the approved ones.  Nothing was measured.")
    if rules["version"] != "1.1":
        raise SystemExit("These are not link rules 1.1.  Nothing was measured.")
    sets, _ = read_sets()
    return {"plan_sha256": sha256(PLAN), "rules_version": rules["version"], "link_model": rules["link_model"],
            "link_model_files_sha256": models, "link_model_approval_sha256": sha256(approval.link_model.APPROVAL_RECORD),
            "old_version": {"commit": parts.git("rev-parse", OLD_COMMIT).stdout.decode().strip(),
                            "backend_and_config": [parts.git("rev-parse", f"{OLD_COMMIT}:{name}").stdout.decode().strip()
                                                   for name in ("backend", "config")]},
            "code_sha256": rules["code_sha256"],
            "measuring_code_sha256": {name: sha256(PROJECT_ROOT / name) for name in MEASURE_CODE},
            "sets": {"seed": SEED, "files_sha256": {name: sha256(path) for name, path in FILES.items()},
                     "links": {name: len(links) for name, links in sets.items()}, "sha256": checksum_of(sets)},
            "package_versions": rules["package_versions"]}


def committed_files() -> list[Path]:
    return [PLAN, approval.link_model.APPROVAL_RECORD,
            *(PROJECT_ROOT / name for name in (*approval.CODE_FILES, *MEASURE_CODE))]


def lock(tricks: Path) -> None:
    if LOCK.exists() or TRICKS.exists():
        raise SystemExit("There is a lock already.  Nothing was changed.")
    parts.require_unused(STARTED, RESULTS, MISTAKES)
    rows = read_tricks(tricks)
    if len(rows) < 200:
        raise SystemExit("The plan asks for at least 200 tricks.  Nothing was changed.")
    parts.require_committed(committed_files())
    now, data = current(), tricks.read_bytes()
    with open(TRICKS, "xb") as file:
        file.write(data)
    save(LOCK, {"test": "link rules 1.1", "locked": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"), **now,
                "tricks": {"sha256": hashlib.sha256(data).hexdigest(), "rows": len(rows),
                           "expected": Counter(rows["expected"]), "where": Counter(rows["where"])}})
    print(f"{LOCK.name} and {TRICKS.name} written.  Commit both, then the test can run once.")


def check_lock() -> dict:
    parts.require_committed([LOCK, TRICKS, *committed_files()])
    locked = json.loads(LOCK.read_text(encoding="utf-8"))
    parts.compare(locked, current())
    if sha256(TRICKS) != locked["tricks"]["sha256"]:
        raise SystemExit("The tricks are not those that were locked.  Nothing was measured.")
    return locked


# ---------------------------------------------------------------------------
# Measuring
# ---------------------------------------------------------------------------

def unpack_old_version(folder: Path) -> None:
    """backend/ and config/ as they were with link rules 1.0.  No .env is in it."""
    packed = parts.git("archive", "--format=tar", OLD_COMMIT, "backend", "config")
    if packed.returncode:
        raise SystemExit("Version 1.0 is not in this repository.  Nothing was measured.")
    with tarfile.open(fileobj=io.BytesIO(packed.stdout)) as archive:
        archive.extractall(folder)


def ask(folder: Path, questions: dict, work: Path, name: str) -> dict:
    """The answers of the version in ``folder``."""
    asked, answered = work / f"{name}.questions.json", work / f"{name}.answers.json"
    asked.write_text(json.dumps(questions), encoding="utf-8")
    subprocess.run([sys.executable, str(PROJECT_ROOT / "scripts/link_rules_answers.py"), str(folder), str(asked), str(answered)],
                   check=True, cwd=folder, stdout=subprocess.DEVNULL, env={**os.environ, "LOG_LEVEL": "CRITICAL", "OMP_NUM_THREADS": "1"})
    return json.loads(answered.read_text(encoding="utf-8"))


def compare_versions(sets: dict[str, list[str]]) -> tuple[dict, list[dict]]:
    """Points 2 and 3.  Also returns the links that differ."""
    rows = [(group, link) for group, links in sets.items() for link in links]
    portions = [rows[start:start + PORTION] for start in range(0, len(rows), PORTION)]
    # A part of every group, so that all four old rules have something to do
    sample = [link for links in sets.values() for link in links[:300]]
    grid = [[sample[start::8], [score] * len(sample[start::8]), limits]
            for start in range(8) for score in MADE_UP_SCORES for limits in MADE_UP_LIMITS]
    questions = [{"details": str(V3_1.resolve()), "links": [link for _, link in portion], "made_up": []} for portion in portions]
    for number, part in enumerate(grid):
        questions[number % len(questions)]["made_up"].append(part)

    with tempfile.TemporaryDirectory() as folder:
        work, old = Path(folder), Path(folder) / "version_1_0"
        old.mkdir()
        unpack_old_version(old)
        with ThreadPoolExecutor(max(2, (os.cpu_count() or 4) - 2)) as pool:
            jobs = {version: [pool.submit(ask, place, asked, work, f"{version}_{number}") for number, asked in enumerate(questions)]
                    for version, place in (("1.0", old), ("1.1", PROJECT_ROOT))}
            answers = {version: [job.result() for job in found] for version, found in jobs.items()}
    if any(answer["version"] != version for version, found in answers.items() for answer in found):
        raise RuntimeError("A version answered for the other one.")

    different, counts = [], {group: {"links": len(links), "refused by both": 0, "different": 0} for group, links in sets.items()}
    worked = {"with the model's scores": Counter(), "with made-up scores": Counter()}
    for portion, before, after in zip(portions, answers["1.0"], answers["1.1"]):
        for (group, link), one, other in zip(portion, before["links"], after["links"], strict=True):
            if one != other:
                counts[group]["different"] += 1
                different.append({"group": group, "link": link, "1.0": json.dumps(one), "1.1": json.dumps(other)})
            elif one == "refused":
                counts[group]["refused by both"] += 1
            if one != "refused":
                worked["with the model's scores"].update(one["rules"])
    made_up = made_up_different = 0
    for asked, before, after in zip(questions, answers["1.0"], answers["1.1"]):
        for (links, scores, limits), one, other in zip(asked["made_up"], before["made_up"], after["made_up"], strict=True):
            for link, score, first, second in zip(links, scores, one, other, strict=True):
                made_up += 1
                worked["with made-up scores"].update(first[1])
                if first != second:
                    made_up_different += 1
                    different.append({"group": f"made-up score {score}, limits {limits}", "link": link,
                                      "1.0": json.dumps(first), "1.1": json.dumps(second)})
    return {"groups": counts, "made-up scores": {"judged": made_up, "different": made_up_different},
            "scores changed by each old rule": {name: dict(found) for name, found in worked.items()}}, different


def measure_tricks(rows: pd.DataFrame) -> tuple[list[dict], dict]:
    """Points 1 and 4.  Every trick with the level it got, and counts."""
    model = load_link_model(V3_1)

    def scores_of(links) -> list[float | None]:
        found = []
        for link in links:
            try:
                found += model.scores([link])
            except ValueError:
                found.append(None)
        return found

    results = []
    for trick in rows.to_dict("records"):
        score, said = None, None
        if trick["where"] == "message":
            found = check_contents(trick["link"], scores_of, True)
            score = found.links_score
        else:
            try:
                link = ScanRequest(url=trick["link"]).url
                [judged] = judge([link], scores_of([readable(link)]))
                score = judged.score
                if judged.facts and judged.facts.before_at:
                    reason = judged.facts.before_at.reason
                    scan = [*judged.why, *wording.about_address(link, judged.facts.signs)]
                    # The history reads the saved address again
                    facts = judge([link], [None])[0].facts
                    history = wording.of_saved_scan({"url_scanned": link, "combined_score": score, "url_score": score}, facts.signs)
                    said = reason in scan and reason in history
                else:
                    said = False
            except ValueError:
                said = False
        reached = score is not None and (score > HIGH_ABOVE if trick["expected"] == "high" else score >= MEDIUM_FROM)
        results.append({**trick, "score": score, "reached": reached, "same_reason": said})
    groups = {}
    for one in results:
        for name in (f"expected {one['expected']}", f"in a {one['where']}", f"kind: {one['kind']}"):
            found = groups.setdefault(name, {"tricks": 0, "reached": 0})
            found["tricks"] += 1
            found["reached"] += one["reached"]
    links = [one for one in results if one["where"] == "link"]
    return results, {"tricks": len(results), "reached": sum(one["reached"] for one in results), "groups": groups,
                     "links with the same reason in the scan and the history": sum(one["same_reason"] for one in links),
                     "links": len(links)}


def decide(tricks: dict, versions: dict, least_tricks: int = 200) -> dict:
    """The four points of the plan."""
    def same(start: str) -> bool:
        found = [group for name, group in versions["groups"].items() if name.startswith(start)]
        return bool(found) and all(group["links"] and not group["different"] for group in found)
    worked = Counter()
    for found in versions["scores changed by each old rule"].values():
        worked.update(found)
    held = {"1": tricks["tricks"] >= least_tricks and tricks["reached"] == tricks["tricks"],
            "2": same("genuine") and versions["groups"]["genuine, drawn"]["links"] >= 20_000,
            "3": same("regression") and versions["made-up scores"]["different"] == 0 and versions["made-up scores"]["judged"] > 0
                 and all(worked[rule] >= 100 for rule in RULES),
            "4": tricks["links"] > 0 and tricks["links with the same reason in the scan and the history"] == tricks["links"]}
    return {"points": held, "link_rules_1_1_may_go_live": all(held.values()),
            "failed": [name for name, value in held.items() if not value]}


def measure(rows: pd.DataFrame, sets: dict[str, list[str]], about: dict, least_tricks: int = 200) -> tuple[dict, list[dict]]:
    results, tricks = measure_tricks(rows)
    versions, different = compare_versions(sets)
    missed = [{name: one[name] for name in (*COLUMNS, "score", "same_reason")} for one in results
              if not one["reached"] or one["same_reason"] is False]
    return {"decision": decide(tricks, versions, least_tricks), "tricks": tricks, "tricks that failed": missed,
            "1.0 and 1.1 compared": versions, "about the genuine links": about}, different


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def test() -> None:
    parts.require_unused(STARTED, RESULTS, MISTAKES)
    check_lock()
    rows, (sets, about) = read_tricks(TRICKS), read_sets()
    # A broken setup must show before the start
    compare_versions({"trial": ["https://example.com", "https://bit.ly/example"]})
    parts.write_start(STARTED, LOCK)
    report, different = measure(rows, sets, about)
    save(RESULTS, {"measured": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"), "plan": PLAN.name,
                   "lock": {"file": LOCK.name, "sha256": sha256(LOCK)}, **report})
    if different:
        pd.DataFrame(different).to_csv(MISTAKES, index=False)
    print(json.dumps(report["decision"], indent=2))


def dry_run(tricks: Path, folder: Path) -> None:
    if (folder / "dry_run.json").exists():
        raise SystemExit("There is a dry run in that folder.  Nothing was changed.")
    folder.mkdir(parents=True, exist_ok=True)
    rows, (sets, about) = read_tricks(tricks), read_sets()
    report, different = measure(rows, sets, about, least_tricks=1)
    save(folder / "dry_run.json", {"note": "A dry run with tricks of the author.  Not a result.", **report})
    pd.DataFrame(different).to_csv(folder / "dry_run_differences.csv", index=False)
    print(json.dumps(report, indent=2, ensure_ascii=True))


def main() -> None:
    parser = argparse.ArgumentParser(description="Test link rules 1.1 against 1.0, once.")
    parser.add_argument("command", choices=["dry-run", "lock", "test"])
    parser.add_argument("--tricks", type=Path, help="the CSV file with the tricks (dry-run and lock)")
    parser.add_argument("--output", type=Path, help="a folder outside data/processed (dry-run)")
    chosen = parser.parse_args()
    if (chosen.command != "test") != bool(chosen.tricks) or (chosen.command == "dry-run") != bool(chosen.output):
        parser.error("dry-run needs --tricks and --output, lock needs --tricks, test needs nothing.")
    if chosen.command == "dry-run":
        dry_run(chosen.tricks, chosen.output)
    elif chosen.command == "lock":
        lock(chosen.tricks)
    else:
        test()


if __name__ == "__main__":
    main()
