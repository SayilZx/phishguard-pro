"""
scripts/evaluate_everyday_links.py
==================================
The one test of the new version for everyday links against version 3.1, by the plan in
data/processed/url_test_plan_everyday.json.

    python scripts/evaluate_everyday_links.py dry-run --details MODEL --output FOLDER   # validation and tuning sets only,
                                                                        # also writes url_validation_everyday.json
    python scripts/evaluate_everyday_links.py limits --details MODEL --output FOLDER    # other limits for shared places, on validation
    python scripts/evaluate_everyday_links.py lock --details MODEL      # record every checksum, then commit the file
    python scripts/evaluate_everyday_links.py download                  # the two lists, about 25 days later
    python scripts/evaluate_everyday_links.py status                    # is there enough?  Counts only, no scores
    python scripts/evaluate_everyday_links.py test                      # once

Collecting
----------
Both lists keep the date of every entry (CERT Polska for six months, removed entries too;
TweetFeed for a year), so one download at the end is enough.  Its date does not move the
period.  The period starts on
the day after the lock was committed and ends on the first whole day on which there are
enough links.  Both days follow from git and from the dates in the lists.

``status`` and ``test`` work this out in the same function.  ``test`` refuses before that
day, if its result exists, or if one checksum in the lock has changed.  It prints nothing
before the result is written.

The caps are read literally: at most 3 links of a registered domain, so 3 for all of
vercel.app.  The site of a customer counts only for the question whether a link is new.
Entries that CERT Polska took back later may be no phishing.  The plan does not leave them
out, so they are in, and counted beside the result.

The sealed genuine links have a group that the plan does not name, "random, known sites":
random pages of the same crawl on sites that Wikidata, Wikipedia or Majestic list.  Those
lists were downloaded for version 3, so by the plan ("in no earlier data, no download
before the lock") their sites are not part of the random sample.  The same holds for
phishing: links on such sites are "phishing, known sites", reported beside rule a and not
counted for the minimum.  Shared hosting and shared files go by the customer site or link.
Rule b is decided on the group "random" alone.  This was fixed when the rows were sealed, before any score, and the
other group is only reported beside it.

"new" is the locked link model with backend.link_rules.rules.judge(), the function that
the app uses.  "v3.1" is the approved model alone.  Results have counts, rates and site
names of genuine sites at most.  No link of the data is ever opened.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import subprocess
import sys
import time
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.link_rules import approval
from backend.link_rules.rules import judge
from backend.url_extractor.approved_link_model import package_versions
from backend.url_extractor.link_model import load_link_model
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM, RiskCutoffs
from scripts import build_everyday_data as everyday
from scripts import build_url_dataset_v3 as v3
from scripts import train_url_model_v3_2 as training
from scripts.evaluate_url_model_v3 import save, sha256
from scripts.url_plan_v3 import both_kinds, difference, plan_rate, share

PROCESSED, MODELS, RAW_DIR = training.PROCESSED, training.MODELS, everyday.RAW_DIR
PLAN, LOCK = PROCESSED / "url_test_plan_everyday.json", PROCESSED / "url_lock_everyday.json"
RESULTS    = PROCESSED / "url_evaluation_everyday.json"
MISTAKES   = RAW_DIR / "mistakes_everyday_test.csv"
VALIDATED  = PROCESSED / "url_validation_everyday.json"
KNOWN      = RAW_DIR / "known_before_lock.parquet"
LISTS      = RAW_DIR / "test_lists"
SOURCES = {"tweetfeed_year.csv": "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/year.csv",
           "certpl_domains.csv": "https://hole.cert.pl/domains/v2/domains.csv"}
SETS = ("SEALED_genuine", "SEALED_lookalikes", "SEALED_similar_names")
LEVELS = ("medium", "high")
CERT_POLSKA_ROWS, LONGEST = 3000, 60        # rows from CERT Polska; days
# Everything beside the scoring code that turns links into the numbers of the plan
MEASURE_CODE = ("scripts/evaluate_everyday_links.py", "scripts/evaluate_url_model_v3.py", "scripts/url_plan_v3.py",
                "scripts/train_url_model_v3_2.py", "scripts/train_url_model_v3.py", "scripts/url_metrics.py",
                "scripts/train_xgboost.py", "scripts/build_everyday_data.py", "scripts/build_url_dataset_v3.py",
                "scripts/build_url_dataset.py", "scripts/fresh_test_sites.py")


# ---------------------------------------------------------------------------
# Lock
# ---------------------------------------------------------------------------

def current(details: Path, locked: bool = True) -> dict:
    """Every checksum that the test depends on."""
    models = {}
    for path in {training.V3_1, details}:
        record = json.loads(path.read_text(encoding="utf-8"))
        for file in (path, *(path.with_name(part["name"]) for part in record["files"].values())):
            models[file.name] = sha256(file)
    return {"details": details.name, "version": json.loads(details.read_text(encoding="utf-8"))["version"],
            "plan_sha256": sha256(PLAN), "models_sha256": dict(sorted(models.items())),
            "scoring_code_sha256": approval.code_checksums(),
            "measuring_code_sha256": {name: sha256(PROJECT_ROOT / name) for name in MEASURE_CODE},
            "sets_sha256": {name: sha256(RAW_DIR / f"{name}.parquet") for name in SETS},
            **({"known_sha256": sha256(KNOWN)} if locked else {}), "majestic_sha256": sha256(v3.FILES / "majestic_million.csv"),
            "package_versions": package_versions()}


def write_known() -> None:
    """Names of everything that any data before the lock has: units, links and families of phishing names."""
    seen = everyday.earlier()
    frames = [everyday.crawl_rows(part)[["domain", "site", "key"]] for part in everyday.BLOCKS]
    frames.append(pd.concat([everyday.load("train"), everyday.load("validation")])[["domain", "site", "key"]])
    bad = everyday.bad()
    phishing = pd.concat([v3.phishing_rows()[["domain", "site"]], v3.phishing_database_rows()[["domain", "site"]]])
    old = v3.old_rows()
    families = {v3.family_of(name) for name in {*phishing["domain"], *phishing["site"],
                                                *old.loc[old["label"] == 1, "domain"]}}
    names = {"domains": seen["domains"] | bad["domains"], "sites": seen["sites"] | bad["sites"],
             "keys": seen["keys"] | bad["keys"], "families": families}
    for frame in frames:
        for kind, column in (("domains", "domain"), ("sites", "site"), ("keys", "key")):
            names[kind] |= set(frame[column])
    names["reference"] = everyday.known_sites()         # apart, because these rows are reported beside the result
    pd.concat([pd.DataFrame({"kind": kind, "name": sorted(found)}) for kind, found in names.items()]).to_parquet(KNOWN)
    KNOWN.chmod(0o444)


def lock(details: Path) -> None:
    if LOCK.exists() or RESULTS.exists() or KNOWN.exists():
        raise SystemExit("There is a lock already, or the test was used.")
    write_known()
    save(LOCK, {"locked": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"), **current(details)})
    print(f"{LOCK.name} written.  The period starts on the day (UTC) after it is committed.")


def check_lock() -> dict:
    """Also refuses a lock file that is not the committed one."""
    first_day()
    if subprocess.run(["git", "diff", "--quiet", "HEAD", "--", str(LOCK)], cwd=PROJECT_ROOT).returncode:
        raise SystemExit("The lock file is not the one that was committed.  Nothing was measured.")
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    now = current(MODELS / Path(lock["details"]).name)
    if changed := [name for name in now if now[name] != lock.get(name)]:
        raise SystemExit(f"Changed since the lock: {', '.join(changed)}.  Nothing was measured.")
    return lock


def first_day() -> date:
    """The day after the lock file was committed for the first time, in UTC."""
    name = str(LOCK.relative_to(PROJECT_ROOT))
    found = subprocess.run(["git", "log", "--diff-filter=A", "--format=%cI", "--", name], cwd=PROJECT_ROOT,
                           capture_output=True, text=True, check=True).stdout.split()
    if not found:
        raise SystemExit("The lock is not committed yet, so the period has not begun.")
    return datetime.fromisoformat(found[-1]).astimezone(timezone.utc).date() + timedelta(days=1)


# ---------------------------------------------------------------------------
# New phishing links
# ---------------------------------------------------------------------------

def download() -> None:
    """Both lists into a folder of their own.  An older download is never replaced."""
    first_day()
    now = datetime.now(tz=timezone.utc)
    folder = LISTS / now.strftime("%Y-%m-%d_%H%M")
    folder.mkdir(parents=True)
    for name, address in SOURCES.items():
        request = urllib.request.Request(address, headers={"User-Agent": "url-dataset-builder"})
        with urllib.request.urlopen(request, timeout=300) as response:
            (folder / name).write_bytes(response.read())
        time.sleep(2)
    (folder / "downloaded.json").write_text(json.dumps(
        {"at": now.isoformat(timespec="seconds"), "sha256": {name: sha256(folder / name) for name in SOURCES}}))
    print(folder.name)


def read_lists(folder: Path) -> tuple[pd.DataFrame, date]:
    """The rows of both lists, and the day of the download."""
    downloaded = json.loads((folder / "downloaded.json").read_text(encoding="utf-8"))
    return (read_rows(folder / "tweetfeed_year.csv", folder / "certpl_domains.csv"),
            datetime.fromisoformat(downloaded["at"]).date())


def read_rows(tweetfeed: Path, cert_polska: Path) -> pd.DataFrame:
    """Every row tagged phishing and every row of the warning list.  ``doubt`` says why one may be no phishing."""
    names = ["date", "user", "type", "value", "tags", "post"]
    posts = pd.read_csv(tweetfeed, header=None, names=names, dtype=str)
    posts = posts[posts["tags"].fillna("").str.contains("#phishing", case=False)
                  & posts["type"].isin(["url", "domain"]) & posts["value"].notna()]
    bare = ~posts["value"].str.contains("://", regex=False)
    tweeted = pd.DataFrame({"url": ("https://" + posts["value"]).where(bare, posts["value"]),
                            "date": posts["date"].str.replace(" ", "T"), "source": "tweetfeed"})
    listed = pd.read_csv(cert_polska, sep="\t", dtype=str)
    warned = pd.DataFrame({"url": "https://" + listed["AdresDomeny"], "date": listed["DataWpisu"].str[:19],
                           "source": "cert_polska"})
    rows = v3.describe_all(pd.concat([tweeted, warned], ignore_index=True)).sort_values(["date", "url"], kind="stable")
    rows = everyday.add_unit(rows.drop_duplicates("key"))
    back = set(listed.loc[listed["DataWykreslenia"].notna(), "AdresDomeny"])
    host = rows["key"].str.split("/").str[0]
    taken_back = (rows["source"] == "cert_polska") & (host.isin(back) | ("www." + host).isin(back))
    return rows.assign(doubt=np.where(taken_back, "taken back by CERT Polska", ""))


def name_family(rows: pd.DataFrame) -> pd.Series:
    """The family of the name that somebody chose: of the customer site on shared hosting."""
    return rows["unit"].map(v3.family_of).where(rows["place"].isin(["ordinary", "shared hosting"]), rows["unit"])


def new_phishing(rows: pd.DataFrame, known: dict[str, set[str]], start: date) -> pd.DataFrame:
    """
    Links first listed from ``start`` on, whose unit and family of names are in nothing earlier.
    ``known_site`` marks those on a registered domain of the reference lists.
    """
    family = name_family(rows)
    first = np.minimum.reduce([rows.groupby(names)["date"].transform("min") for names in (rows["unit"], family)])
    new = everyday.is_new(rows, known) & ~family.isin(known["families"])
    rows = rows.assign(known_site=on_known_site(rows, known["reference"]))
    return rows[new & (first >= start.isoformat())]


def on_known_site(rows: pd.DataFrame, reference: set[str]) -> pd.Series:
    return rows["domain"].isin(reference) & (rows["place"] == "ordinary")


def with_caps(rows: pd.DataFrame) -> pd.DataFrame:
    """
    The rows of the test: without short links, at most 3 for each registered domain and 3
    for each family of names, and a random 3,000 of CERT Polska.
    """
    rows = v3.take(rows[rows["place"] != "short link"])
    rows = rows[rows.groupby(name_family(rows)).cumcount() < v3.FAMILY_CAP]
    warned = rows["source"] == "cert_polska"
    return pd.concat([rows[~warned], v3.take(rows[warned], CERT_POLSKA_ROWS)])


def in_two_groups(rows: pd.DataFrame) -> pd.DataFrame:
    """The phishing of rule a, and beside it the links on known sites, each with the caps."""
    known = rows["known_site"]
    return pd.concat([with_caps(rows[~known]).assign(group="phishing"), with_caps(rows[known]).assign(group=KNOWN_PHISHING)])


def period(rows: pd.DataFrame, start: date, downloaded: date, minimum: dict) -> dict:
    """
    The last day of the period by the plan's rule, or how much is there so far.  Links on
    known sites do not count.  Only days
    that were over when the lists were downloaded count.
    """
    rows, found = rows[~rows["known_site"]], {"links": 0, "with_a_path": 0}
    for number in range(min((downloaded - start).days, LONGEST)):
        day = start + timedelta(days=number)
        chosen = with_caps(rows[rows["date"] < (day + timedelta(days=1)).isoformat()])
        found = {"links": len(chosen), "with_a_path": int((chosen["kind"] == "path").sum())}
        enough = all(found[name] >= minimum[name] for name in found)
        last = number == LONGEST - 1 and found["links"] >= 1000 and found["with_a_path"] >= 100
        if enough or last:
            return {"ready": True, "first_day": start.isoformat(), "last_day": day.isoformat(), **found}
    return {"ready": False, "first_day": start.isoformat(), "whole_days": max((downloaded - start).days, 0), **found}


def collected() -> tuple[pd.DataFrame, dict]:
    folders = sorted(LISTS.glob("*/downloaded.json"))
    if not folders:
        raise SystemExit("Nothing was downloaded yet.")
    rows, downloaded = read_lists(folders[-1].parent)
    names = pd.read_parquet(KNOWN)
    known = {kind: set(part["name"]) for kind, part in names.groupby("kind")}
    start, plan = first_day(), json.loads(PLAN.read_text(encoding="utf-8"))
    rows = new_phishing(rows, known, start)
    state = {"lists": folders[-1].parent.name, **period(rows, start, downloaded, plan["phishing"]["minimum"])}
    return rows, state


def status() -> None:
    print(json.dumps(collected()[1], indent=1))


# ---------------------------------------------------------------------------
# Measuring
# ---------------------------------------------------------------------------

def scores_of(links: list[str], details: Path) -> list[float]:
    model = load_link_model(details)
    return [model.cutoffs.convert(float(value)) for value in model.raw_scores(links)]


def warnings_of(links: list[str], details: Path, limits=None) -> tuple[dict, list]:
    """``{version: {level: warned}}`` for v3.1, the new version, and its link model alone; and what judge() said."""
    old, model = scores_of(links, training.V3_1), scores_of(links, details)
    judged = judge(links, model, limits=limits)

    def levels(scores) -> dict[str, np.ndarray]:
        scores = np.array(scores, float)
        return {"medium": scores >= MEDIUM_FROM, "high": scores > HIGH_ABOVE}
    return {"v3.1": levels(old), "new": levels([one.score for one in judged]), "new, model alone": levels(model)}, judged


def measure(rows: pd.DataFrame, warned: dict, judged: list, repeats: int = 1000) -> dict:
    """
    ``rows`` needs clean, domain, kind, label, source, place and group.  The groups are those
    of the plan: phishing, random, shared hosting, favoured endings, short links, lookalikes,
    similar names, and what is only reported.
    """
    homepage, domains = (rows["kind"] == "homepage").to_numpy(), rows["domain"].to_numpy()
    group, label, place = (rows[name].to_numpy() for name in ("group", "label", "place"))
    changed = {name: np.array([name in one.rules for one in judged])
               for name in ("short_link", "shared_place", "company_site", "lookalike")}
    own = np.array([bool(one.facts and one.facts.company) for one in judged])

    def rated(mask: np.ndarray) -> dict:
        found = {}
        for level in LEVELS:
            found[level] = {name: both_kinds(levels[level][mask], homepage[mask], domains[mask], repeats)
                            for name, levels in warned.items()}
            found[level]["new_minus_v3.1"] = difference(warned["new"][level][mask], warned["v3.1"][level][mask],
                                                        homepage[mask], domains[mask], repeats)
        return found

    def plain(mask: np.ndarray) -> dict:
        return {level: {name: share(levels[level][mask], domains[mask], repeats) for name, levels in warned.items()}
                for level in LEVELS} if mask.any() else {"links": 0}

    main = {"a. phishing caught": rated(group == "phishing"),
            "beside a, phishing on known sites": plain(group == KNOWN_PHISHING), "b. random, false alarms": rated(group == "random"),
            "beside b, random pages of known sites": (rated if (homepage & (group == KNOWN_SITES)).any() else plain)(
                group == KNOWN_SITES),
            "c. genuine short links": plain(group == "short links"),
            "d. shared hosting, false alarms": plain(group == "shared hosting"),
            "d. favoured endings, false alarms": rated(group == "favoured endings"),
            "e. clear lookalikes": plain(group == "lookalikes"),
            "e. similar names, raised by the lookalike rule": share(
                changed["lookalike"][group == "similar names"], domains[group == "similar names"], repeats)}
    genuine = (label == 0) & np.isin(group, ["random", KNOWN_SITES, "shared hosting", "favoured endings"])
    kinds = rows["imitation"].fillna("").to_numpy()
    doubtful = rows["doubt"].fillna("").to_numpy()
    return {
        "about_rule_b": ABOUT_RULE_B,
        "rows": {name: int((group == name).sum()) for name in sorted(set(group))},
        "phishing_rows_that_may_be_no_phishing": {
            name: plain((group == "phishing") & (doubtful == name)) for name in sorted(set(doubtful) - {""})},
        "main": main, "decision": decide(main),
        "reported_separately": {
            "sources of phishing": {name: plain((group == "phishing") & (rows["source"] == name).to_numpy())
                                    for name in sorted(set(rows["source"][group == "phishing"]))},
            "phishing on shared hosting": plain((group == "phishing") & (place == "shared hosting")),
            "phishing on shared files": plain((group == "phishing") & (place == "shared file")),
            "random, on shared hosting": plain((group == "random") & (place == "shared hosting")),
            "random, on shared files": plain((group == "random") & (place == "shared file")),
            "phishing short links": plain(group == "phishing short links"),
            "each kind of lookalike": {name: plain((group == "lookalikes") & (kinds == name))
                                       for name in sorted(set(kinds[group == "lookalikes"]))},
            "similar names, all warnings": plain(group == "similar names"),
            "genuine links on proven sites of listed companies": plain(genuine & own),
            "links that each rule changed": {name: {part: int((mask & (group == part)).sum()) for part in sorted(set(group))}
                                             for name, mask in changed.items()}},
    }


def decide(main: dict) -> dict:
    """The rules of the plan on the exact point values."""
    def exact(part: str, level: str, name: str) -> float:
        entry = main[part][level][name]
        return entry["exact_rate"] if "exact_rate" in entry else entry["warned"] / entry["links"]

    def pair(part: str, level: str) -> tuple[float, float]:
        return exact(part, level, "new"), exact(part, level, "v3.1")
    similar = main["e. similar names, raised by the lookalike rule"]
    rules = {
        "a": all(new >= old for new, old in (pair("a. phishing caught", level) for level in LEVELS)),
        "b": all(new <= old for new, old in (pair("b. random, false alarms", level) for level in LEVELS)),
        "c": exact("c. genuine short links", "high", "new") <= 0.01,
        "d": all(new <= old / 2 for new, old in (pair(part, "medium") for part in main if part.startswith("d."))),
        "e": exact("e. clear lookalikes", "medium", "new") >= 0.95 and similar["warned"] / similar["links"] <= 0.01}
    return {"rules": rules, "new_replaces_v3.1": all(rules.values()),
            "failed": [name for name, held in rules.items() if not held]}


KNOWN_SITES, KNOWN_PHISHING = "random, known sites", "phishing, known sites"
ABOUT_RULE_B = ("Rule b covers little-known sites only: its random pages are on sites that neither Wikidata nor Wikipedia "
                "nor Majestic lists, because the plan leaves out every domain of earlier downloads. Random pages of "
                "sites that they do list are reported beside it and decide nothing. The same holds for phishing in rule a.")
COLUMNS = ["clean", "domain", "kind", "label", "source", "place", "group", "imitation", "doubt"]


def in_one_table(phishing: pd.DataFrame, genuine: pd.DataFrame, lookalikes: pd.DataFrame, similar: pd.DataFrame) -> pd.DataFrame:
    made = lookalikes.assign(label=1, source="made", place="ordinary", imitation=lookalikes["group"], group="lookalikes")
    names = similar.assign(label=0, source="wikidata", place="ordinary", imitation=similar["group"], group="similar names")
    rows = pd.concat([phishing, genuine, made, names], ignore_index=True).reindex(columns=COLUMNS)
    # In the sealed file "domain" is the customer site on shared hosting; intervals are over registered domains
    return rows.assign(doubt=rows["doubt"].fillna(""), domain=v3.describe_all(rows[["clean"]].rename(
        columns={"clean": "url"}))["domain"].to_numpy())


def mistakes(rows: pd.DataFrame, warned: dict) -> pd.DataFrame:
    """Links that a version got wrong at Medium.  For data/raw only."""
    wrong = {name: warned[name]["medium"] != (rows["label"] == 1).to_numpy() for name in ("v3.1", "new")}
    found = rows.assign(**{f"wrong_{name}": values for name, values in wrong.items()})
    return found[wrong["v3.1"] | wrong["new"]]


def read_sealed(name: str, expected: str) -> pd.DataFrame:
    data = (RAW_DIR / f"{name}.parquet").read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"{name} is not the file that was locked.  Nothing was measured.")
    return pd.read_parquet(io.BytesIO(data))


def test() -> None:
    if RESULTS.exists() or MISTAKES.exists():
        raise SystemExit("The test has already been used.")
    locked = check_lock()
    rows, state = collected()
    if not state["ready"]:
        raise SystemExit(f"Not enough new phishing links yet: {json.dumps(state)}.  Nothing was scored.")
    until = (date.fromisoformat(state["last_day"]) + timedelta(days=1)).isoformat()
    rows = rows[rows["date"] < until].assign(label=1)
    short = rows[rows["place"] == "short link"].assign(group="phishing short links")
    phishing = pd.concat([in_two_groups(rows), short])
    genuine, lookalikes, similar = (read_sealed(name, locked["sets_sha256"][name]) for name in SETS)
    table = in_one_table(phishing, genuine, lookalikes, similar)
    warned, judged = warnings_of(table["clean"].tolist(), MODELS / locked["details"])
    report = {"measured": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"),
              "lock": {"file": LOCK.name, "sha256": sha256(LOCK)}, "phishing_period": state,
              "phishing_lists_sha256": json.loads((LISTS / state["lists"] / "downloaded.json").read_text())["sha256"],
              **measure(table, warned, judged)}
    save(RESULTS, report)
    mistakes(table, warned).to_csv(MISTAKES, index=False)
    print(json.dumps(report["decision"], indent=2))


# ---------------------------------------------------------------------------
# Dry run
# ---------------------------------------------------------------------------

def validation_phishing(rows: pd.DataFrame) -> pd.DataFrame:
    """
    Phishing of September and October 2026 with the caps of the plan.  Rows that the data of
    version 3 left out as doubtful are put back, unless their site or family is in training.
    """
    chosen = everyday.add_unit(rows[training.parts_of(rows)["a. phishing"]])
    both = read_rows(v3.FILES / "tweetfeed_year.csv", v3.FILES / "certpl_1.csv")
    train, known = rows[rows["set"] == "train"], everyday.known_sites()
    front = (both["kind"] == "homepage") & on_known_site(both, everyday.majestic_domains(100_000))
    left_out = both[(both["date"].map(v3.period_of) == "validation") & (both["doubt"].ne("") | front)
                    & ~both["domain"].isin(train["domain"])]
    chosen = chosen.merge(both[["key", "doubt"]], on="key", how="left")
    chosen = chosen.assign(domain=v3.describe_all(chosen[["clean"]].rename(columns={"clean": "url"}))["domain"].to_numpy())
    left_out = left_out[~left_out["key"].isin(chosen["key"]) & ~name_family(left_out).isin(
        set(train.loc[train["label"] == 1, "domain"].map(v3.family_of)))]
    found = pd.concat([chosen, left_out], ignore_index=True)
    return in_two_groups(found.assign(label=1, known_site=on_known_site(found, known)))


def validation_table() -> pd.DataFrame:
    """Validation rows and the sets for tuning in the shape of the test.  No sealed file is read."""
    rows = training.load_rows()
    parts, known = training.parts_of(rows), rows["domain"].isin(everyday.known_sites())
    rows = rows.assign(place=everyday.add_unit(rows)["place"])
    endings = parts["d. genuine, favoured endings"] & ~known
    genuine = [rows[parts["b. genuine, random"] & ~known].assign(group="random"),
               rows[parts["b. genuine, random"] & known].assign(group=KNOWN_SITES),
               rows[parts["d. genuine, shared hosting, homepages"]].assign(group="shared hosting"),
               rows[endings].assign(group="favoured endings")]
    short = pd.read_parquet(RAW_DIR / everyday.SHORT_DEV).assign(source="common_crawl", place="short link", group="short links")
    return in_one_table(validation_phishing(rows), pd.concat([*genuine, short]),
                        pd.read_parquet(RAW_DIR / "dev_lookalikes.parquet"),
                        pd.read_parquet(RAW_DIR / "dev_similar_names.parquet"))


# Rows of the test to expect.  Phishing: a period of about 20 days, see "expected_days" in VALIDATED
EXPECTED = {("phishing", "cert_polska", "homepage"): 3000, ("phishing", "tweetfeed", "homepage"): 340,
            ("phishing", "tweetfeed", "path"): 150, ("random", None, "homepage"): 2970, ("random", None, "path"): 3030,
            ("favoured endings", None, "homepage"): 1250, ("favoured endings", None, "path"): 1250,
            ("shared hosting", None, "homepage"): 1500}


def odds(table: pd.DataFrame, warned: dict, repeats: int = 4000) -> dict:
    """How often rules a, b and d hold when a test of the expected size and mix is drawn from the validation rows."""
    chance, drawn = np.random.default_rng(42), {}
    for (group, source, kind), size in EXPECTED.items():
        mask = (table["group"] == group) & (table["kind"] == kind) & (table["source"].eq(source) if source else True)
        rows = np.flatnonzero(mask)
        # Links are drawn one by one: how often each of the four answers of the two versions comes up
        for level in LEVELS:
            old, new = (warned[name][level][rows] for name in ("v3.1", "new"))
            if level == LEVELS[0]:
                codes = np.zeros(len(rows), int)
            codes = codes * 4 + old * 2 + new
        counts = chance.multinomial(size, np.bincount(codes, minlength=16) / len(rows), repeats)
        cells = np.arange(16)
        for level, code in ((LEVELS[0], cells // 4), (LEVELS[1], cells % 4)):
            for name, hit in (("v3.1", code // 2), ("new", code % 2)):
                drawn.setdefault((group, level, name, kind), []).append((counts @ hit, size))

    def rate(group: str, level: str, name: str) -> np.ndarray:
        kinds = [drawn[group, level, name, kind] for kind in ("homepage", "path") if (group, level, name, kind) in drawn]
        return np.mean([sum(hits for hits, _ in parts) / sum(size for _, size in parts) for parts in kinds], axis=0)

    held = {"a": np.all([rate("phishing", level, "new") >= rate("phishing", level, "v3.1") for level in LEVELS], axis=0),
            "b": np.all([rate("random", level, "new") <= rate("random", level, "v3.1") for level in LEVELS], axis=0),
            "d": np.all([rate(group, "medium", "new") <= rate(group, "medium", "v3.1") / 2
                         for group in ("shared hosting", "favoured endings")], axis=0)}
    held["a, b and d together"] = held["a"] & held["b"] & held["d"]
    gain = {level: round(float((rate("phishing", level, "new") - rate("phishing", level, "v3.1")).mean()), 4) for level in LEVELS}
    return {"held": {name: round(float(values.mean()), 3) for name, values in held.items()},
            "phishing_caught_new_minus_v3.1_with_this_mix": gain,
            "rows": {" ".join(filter(None, key)): size for key, size in EXPECTED.items()}, "repeats": repeats}


def collecting_days(starts: int = 6) -> dict:
    """How long the period would have been for earlier start days, by the dates in the lists."""
    rows = read_rows(v3.FILES / "tweetfeed_year.csv", v3.FILES / "certpl_1.csv")
    known = {kind: set() for kind in ("domains", "sites", "keys", "families")} | {"reference": everyday.known_sites()}
    minimum, last = json.loads(PLAN.read_text(encoding="utf-8"))["phishing"]["minimum"], date(2026, 12, 27)
    found = {}
    for back in range(starts):
        start = last - timedelta(days=30 + 10 * back)
        state = period(new_phishing(rows, known, start), start, last, minimum)
        found[start.isoformat()] = {"days": (date.fromisoformat(state["last_day"]) - start).days + 1 if state["ready"] else None,
                                    "links": state["links"], "with_a_path": state["with_a_path"]}
    return {"note": "New here means not in the two lists before the start day. The real test also leaves out older data, "
                    "so it can take a little longer.", "starts": found}


def write_validated(details: Path, table: pd.DataFrame, warned: dict, report: dict) -> None:
    rounds = json.loads(training.COMPARED_ROUNDS.read_text(encoding="utf-8"))
    tried = len(training.CANDIDATES) + len(rounds["candidates"])
    pooled = {group: {level: {name: share(levels[level][mask], table["domain"].to_numpy()[mask])
                              for name, levels in warned.items() if name != "new, model alone"} for level in LEVELS}
              for group in ("phishing", KNOWN_PHISHING, "random", KNOWN_SITES, "favoured endings", "shared hosting")
              if (mask := (table["group"] == group).to_numpy()).any()}
    save(VALIDATED, {
        "note": "Validation, not the test. Rows of September and October 2026, read by the rules of the test plan. The model was "
                "chosen on these rows and the lookalike rule was tuned on the name sets, so the test can be worse.",
        "chosen_by": f"{tried} weightings were tried on the same validation rows, in five rounds. When the model was chosen, "
                     "phishing on shared hosting had its natural share; the caps of the plan were read literally afterwards.",
        "weightings_tried": tried, "chosen": rounds["chosen"],
        **{name: value for name, value in report.items() if name not in ("note", "details")},
        "pooled_rates": pooled, "odds_for_the_test": odds(table, warned), "expected_days": collecting_days(),
        "checksums": {**{name: value for name, value in current(details, locked=False).items() if name.endswith("sha256")},
                      "dataset_sha256": sha256(RAW_DIR / everyday.DATASET),
                      "tuning_sets_sha256": {name: sha256(RAW_DIR / name) for name in (
                          "dev_lookalikes.parquet", "dev_similar_names.parquet", everyday.SHORT_DEV)}}})


def dry_run(details: Path, folder: Path) -> None:
    if VALIDATED.exists():
        raise SystemExit(f"{VALIDATED.name} exists.  Nothing was changed.")
    folder.mkdir(parents=True, exist_ok=True)
    table = validation_table()
    warned, judged = warnings_of(table["clean"].tolist(), details)
    report = {"note": "A dry run on validation rows and on the sets for tuning.  Not a result.",
              "details": details.name, **measure(table, warned, judged)}
    save(folder / "dry_run.json", report)
    mistakes(table, warned).to_csv(folder / "dry_run_mistakes.csv", index=False)
    write_validated(details, table, warned, report)
    print(json.dumps(report["decision"], indent=2))


SHARED_LIMITS = ((0.2, 0.5), (0.3, 0.6), (0.35, 0.65), (0.4, 0.7), (0.45, 0.75), (0.5, 0.8), (0.6, 0.85))


def try_limits(details: Path, folder: Path) -> None:
    """The validation form of rules a, b and d for several limits of settings.json."""
    folder.mkdir(parents=True, exist_ok=True)
    table = validation_table()
    table = table[table["group"].isin(["phishing", "random", "shared hosting"])].reset_index(drop=True)
    old, model = scores_of(table["clean"].tolist(), training.V3_1), scores_of(table["clean"].tolist(), details)
    homepage = (table["kind"] == "homepage").to_numpy()

    def rates(scores) -> dict:
        scores, found = np.array(scores, float), {}
        for level, warned in (("medium", scores >= MEDIUM_FROM), ("high", scores > HIGH_ABOVE)):
            for name in ("phishing", "random", "shared hosting"):
                mask = (table["group"] == name).to_numpy()
                found[f"{name}, {level}"] = round(float(warned[mask].mean()) if name == "shared hosting"
                                                  else plan_rate(warned[mask], homepage[mask]), 4)
        return found
    report = {"v3.1": rates(old)}
    for limits in SHARED_LIMITS:
        judged = judge(table["clean"].tolist(), model, limits=RiskCutoffs(*limits))
        report[str(limits)] = rates([one.score for one in judged])
    for name, found in report.items():
        print(name, found)
    save(folder / "shared_limits.json", report)


def main() -> None:
    parser = argparse.ArgumentParser(description="Test the new version for everyday links against version 3.1.")
    parser.add_argument("command", choices=["dry-run", "limits", "lock", "download", "status", "test"])
    parser.add_argument("--details", type=Path, help="the link model of the new version (dry-run and lock)")
    parser.add_argument("--output", type=Path, help="a folder outside data/processed (dry-run)")
    chosen = parser.parse_args()
    tries = chosen.command in ("dry-run", "limits")
    if (tries or chosen.command == "lock") != bool(chosen.details) or tries != bool(chosen.output):
        parser.error("dry-run and limits need --details and --output, lock needs --details, the others need nothing.")
    if chosen.command == "dry-run":
        dry_run(chosen.details, chosen.output)
    elif chosen.command == "limits":
        try_limits(chosen.details, chosen.output)
    elif chosen.command == "lock":
        lock(chosen.details)
    else:
        {"download": download, "status": status, "test": test}[chosen.command]()


if __name__ == "__main__":
    main()
