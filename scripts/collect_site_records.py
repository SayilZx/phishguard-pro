"""
scripts/collect_site_records.py
===============================
Asks the official registries when a site name was registered, for fresh phishing
and genuine names in the same hours, to find out whether a website's age is a
fair signal and whether a missing record gives the answer away.

    python scripts/collect_site_records.py sample    # choose the names, once
    python scripts/collect_site_records.py lookup    # ask; can be stopped and started
    python scripts/collect_site_records.py lookup --refused   # ask again, much slower
    python scripts/collect_site_records.py report    # counts and rates
    python scripts/collect_site_records.py lookup --round repeat   # a week later

SAFETY: no site is opened and no name is resolved.  Only the registries' RDAP
servers in the list of IANA are asked, for the registered domain only.

  * One request every PAUSE seconds for each server, all groups mixed.
  * "missing" means that the registry said it has no such name (404).  Refused, no
    server, timeout and error are kept apart and never count as missing.
  * Only the date of registration is kept.  Names of owners, addresses, emails,
    phone numbers and status codes are not saved: "on hold" is often set because of
    the report, so it would give the answer away.
  * The names chosen here are used for nothing else: build_url_dataset_v3.py keeps
    them out of training, validation and the new test.
"""

import argparse
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts import build_url_dataset_v3 as data

FOLDER  = data.RAW_DIR / "lookups"
SAMPLE  = FOLDER / "sample.parquet"
REPORT  = PROJECT_ROOT / "data" / "processed" / "site_records_check_v3.json"
SERVERS = "https://data.iana.org/rdap/dns.json"

PAUSE    = 2.5          # seconds between two requests to one server
SLOW     = 15           # the same for servers that refused at first
TIMEOUT  = 15
ATTEMPTS = 3
SIZES = {"genuine, random crawl": 1000, "genuine, same endings": 500, "genuine, Wikidata": 300}
SERIES_CAP = 5          # names that differ only in digits and hyphens


# ---------------------------------------------------------------------------
# Sample
# ---------------------------------------------------------------------------

def choose_sample() -> None:
    if SAMPLE.exists():
        raise SystemExit("The sample was already chosen.")
    now = datetime.now(tz=timezone.utc)
    phishing = data.phishing_rows()
    first = phishing.groupby("domain")["date"].min()
    fresh = set(first[first >= (now - timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M")].index)
    with_path = set(phishing.loc[phishing["kind"] == "path", "domain"])     # rare, kept for the test
    earlier = data.earlier_domains()
    rows = phishing[phishing["domain"].isin(fresh - with_path - earlier) & ~phishing["shared"]]
    rows = rows.sort_values("date").drop_duplicates("domain")
    rows = rows[rows.groupby(rows["domain"].map(data.family_of)).cumcount() < SERIES_CAP]
    chosen = [rows.assign(group="phishing")]

    bad = data.listed_as_bad() | earlier
    pieces = sorted((data.RAW_DIR / "crawl" / "test").glob("*.parquet"))
    crawl = pd.concat([pd.read_parquet(path) for path in pieces], ignore_index=True)
    crawl = data.describe_all(crawl[crawl["pool"].isin(["random", "same endings"])].drop_duplicates("url"))
    crawl = crawl[~crawl["shared"] & ~crawl["domain"].isin(bad)].drop_duplicates("domain")
    crawl = crawl.assign(source="common_crawl", order=crawl["domain"].map(data.order_of)).sort_values("order")
    random_part = crawl[crawl["pool"] == "random"].head(SIZES["genuine, random crawl"])
    chosen.append(random_part.assign(group="genuine, random crawl"))

    rest = crawl[~crawl["domain"].isin(random_part["domain"])]
    share = ending(rows["domain"]).value_counts()
    share = share.drop([name for name in ("com", "net", "org") if name in share])
    wanted = np.ceil(share / share.sum() * SIZES["genuine, same endings"]).astype(int)
    place = rest.groupby(ending(rest["domain"])).cumcount()
    chosen.append(rest[place < ending(rest["domain"]).map(wanted).fillna(0)]
                  .assign(group="genuine, same endings"))

    wikidata = data.wikidata_rows()
    wikidata = wikidata[~wikidata["shared"] & ~wikidata["domain"].isin(bad)].drop_duplicates("domain")
    wikidata = wikidata.assign(order=wikidata["domain"].map(data.order_of)).sort_values("order")
    chosen.append(wikidata.head(SIZES["genuine, Wikidata"]).assign(group="genuine, Wikidata"))

    sample = pd.concat(chosen, ignore_index=True)[["domain", "group", "source", "date"]].drop_duplicates("domain")
    sample["order"] = sample["domain"].map(asking_order)
    FOLDER.mkdir(parents=True, exist_ok=True)
    sample.sort_values("order").to_parquet(SAMPLE)
    print(sample.groupby(["group", "source"]).size().to_string())


def asking_order(domain: str) -> str:
    """Not the order that chose the sample: that one would put every genuine name first."""
    return data.order_of(f"ask:{domain}")


def ending(domains: pd.Series) -> pd.Series:
    return domains.str.rsplit(".", n=1).str[-1]


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------

def servers() -> dict[str, str]:
    path = FOLDER / "rdap_servers.json"
    if not path.exists():
        request = urllib.request.Request(SERVERS, headers={"User-Agent": "site-age-study"})
        path.write_bytes(urllib.request.urlopen(request, timeout=30).read())
    listing = json.loads(path.read_text())
    return {name: group[1][0].rstrip("/") for group in listing["services"] for name in group[0]}


def ask(server: str, domain: str) -> dict:
    """One name, with a pause that doubles when the server says that it is too much."""
    request = urllib.request.Request(f"{server}/domain/{domain}", headers={
        "User-Agent": "site-age-study", "Accept": "application/rdap+json"})
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                record = json.load(response)
            dates = [event.get("eventDate") for event in record.get("events", [])
                     if event.get("eventAction") == "registration"]
            return {"outcome": "found", "created": dates[0] if dates else None}
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return {"outcome": "missing"}
            if error.code not in (403, 429, 503):
                return {"outcome": "error", "detail": error.code}
            outcome = {"outcome": "refused", "detail": error.code}
            wait = error.headers.get("Retry-After", "")
            time.sleep(min(int(wait), 600) if wait.isdigit() else 60 * 2 ** attempt)
        except TimeoutError:
            outcome = {"outcome": "timeout"}
        except Exception as error:  # noqa: BLE001 - every failure is recorded, none is a "missing"
            outcome = {"outcome": "timeout" if "timed out" in str(error) else "error",
                       "detail": type(error).__name__}
            time.sleep(PAUSE)
    return outcome


def lookup(name: str, again: bool = False) -> None:
    sample, path = pd.read_parquet(SAMPLE), FOLDER / f"{name}.jsonl"
    sample = sample.iloc[sample["domain"].map(asking_order).argsort()]
    last = {row["domain"]: row["outcome"] for row in map(json.loads, path.read_text().splitlines())
            } if path.exists() else {}
    done = {domain for domain, outcome in last.items() if not (again and outcome == "refused")}
    pause = SLOW if again else PAUSE
    known, queues = servers(), defaultdict(list)
    for domain in sample["domain"]:                 # a random order that mixes the groups
        if domain not in done:
            server = known.get(domain.rsplit(".", 1)[-1], "")
            # Some hosts serve several endings at different addresses: one queue for each host
            queues[server.split("/")[2] if server else ""].append((server, domain))
    lock = threading.Lock()

    def save(domain: str, server: str, found: dict) -> None:
        found = {"domain": domain, "server": server.split("/")[2] if server else None,
                 "asked": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"), **found}
        with lock, path.open("a") as file:
            file.write(json.dumps(found) + "\n")

    def work(queue: list[tuple[str, str]]) -> None:
        refused = 0
        for number, (server, domain) in enumerate(queue, start=1):
            found = ask(server, domain)
            save(domain, server, found)
            refused = refused + 1 if found["outcome"] == "refused" else 0
            if refused == 3:                        # the server does not want us: leave it alone
                for other, left in queue[number:]:
                    save(left, other, {"outcome": "refused", "detail": "not asked, server refused before"})
                return
            time.sleep(pause)

    for _, domain in queues.pop("", []):
        save(domain, "", {"outcome": "no server"})
    print({host: len(queue) for host, queue in queues.items()}, flush=True)
    threads = [threading.Thread(target=work, args=(queue,)) for queue in queues.values()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def interval(hits: int, total: int) -> list[float]:
    """95% Wilson interval of a share, in percent."""
    if not total:
        return [0.0, 100.0]
    share, z = hits / total, 1.96
    middle = (share + z * z / (2 * total)) / (1 + z * z / total)
    half = z * np.sqrt(share * (1 - share) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return [round(100 * max(middle - half, 0), 1), round(100 * min(middle + half, 1), 1)]


def results(name: str) -> pd.DataFrame:
    rows = pd.DataFrame(json.loads(line) for line in (FOLDER / f"{name}.jsonl").read_text().splitlines())
    rows = rows.drop_duplicates("domain", keep="last").merge(pd.read_parquet(SAMPLE), on="domain")
    created = pd.to_datetime(rows["created"], utc=True, errors="coerce", format="ISO8601")
    rows["age"] = (pd.to_datetime(rows["asked"], utc=True) - created).dt.total_seconds() / 86400
    rows["ending"] = ending(rows["domain"])
    return rows


def in_shared_time(rows: pd.DataFrame) -> pd.Series:
    """Rows of the ten-minute stretches in which both classes were looked up."""
    slot, bad = rows["asked"].str[:15], rows["group"] == "phishing"
    return bad.groupby(slot).transform("sum").ge(5) & (~bad).groupby(slot).transform("sum").ge(5)


def summary(rows: pd.DataFrame) -> dict:
    answered = rows["outcome"].isin(["found", "missing"])
    missing, age = int((rows["outcome"] == "missing").sum()), rows["age"].dropna()
    return {"names": len(rows), "outcomes": rows["outcome"].value_counts().to_dict(),
            "missing_percent_of_answered": round(100 * missing / max(answered.sum(), 1), 1),
            "missing_ci95": interval(missing, int(answered.sum())),
            "with_age": len(age), "median_age_days": round(float(age.median()), 1) if len(age) else None,
            **{f"younger_than_{days}_days_percent": round(float(100 * (age < days).mean()), 1) if len(age) else None
               for days in (30, 90, 365)}}


def report(name: str) -> None:
    from sklearn.metrics import roc_auc_score

    rows = results(name)
    everything, shared = len(rows), in_shared_time(rows)
    rows = rows[shared].copy()
    found = {"round": name, "asked": f"{rows['asked'].min()} to {rows['asked'].max()}",
             "chosen": len(pd.read_parquet(SAMPLE)), "looked_up": everything,
             "left_out_only_one_class_at_that_time": int((~shared).sum()),
             "groups": {group: summary(part) for group, part in rows.groupby("group")}, "same_ending": {}}
    aged = rows[rows["age"].notna()]
    found["age_auc"] = {}
    for group in [name for name in rows["group"].unique() if name != "phishing"]:
        part = aged[aged["group"].isin(["phishing", group])]
        if part["group"].nunique() == 2:
            found["age_auc"][group] = round(float(roc_auc_score(part["group"] == "phishing", -part["age"])), 3)
    for name_, part in rows.groupby("ending"):
        bad, good = part[part["group"] == "phishing"], part[part["group"] != "phishing"]
        if len(bad) >= 10 and len(good) >= 10:
            ages = part.dropna(subset=["age"])
            both = ages["group"].eq("phishing").nunique() == 2
            found["same_ending"][name_] = {
                "phishing": summary(bad), "genuine": summary(good),
                "age_auc": round(float(roc_auc_score(ages["group"].eq("phishing"), -ages["age"])), 3) if both else None}
    REPORT.write_text(json.dumps(found, indent=2) + "\n")
    print(json.dumps(found, indent=1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Registration dates of fresh phishing and genuine sites.")
    parser.add_argument("command", choices=["sample", "lookup", "report"])
    parser.add_argument("--round", default="first", choices=["first", "repeat"])
    parser.add_argument("--refused", action="store_true", help="ask again, slowly, where the server refused")
    options = parser.parse_args()
    if options.command == "sample":
        choose_sample()
    elif options.command == "lookup":
        lookup(options.round, options.refused)
    else:
        report(options.round)
