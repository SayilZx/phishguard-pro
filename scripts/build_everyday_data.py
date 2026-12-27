"""
scripts/build_everyday_data.py
==============================
Data for the test of everyday links, and more balanced training rows for version 3.2.

    python scripts/build_everyday_data.py crawl test        # blocks for the genuine side of the test
    python scripts/build_everyday_data.py reserve           # choose and seal those rows
    python scripts/build_everyday_data.py crawl train       # then more blocks for training
    python scripts/build_everyday_data.py crawl validation
    python scripts/build_everyday_data.py build             # rows of version 3.2
    python scripts/build_everyday_data.py check             # shortcuts and leakage
    python scripts/build_everyday_data.py supply            # new phishing links for each day

SAFETY: every link is text.  Nothing here opens, resolves or looks up a link from the
data, and no short link is followed.  The only host contacted is Common Crawl's index.

Order of work
-------------
The genuine side of the test is reserved first, by the rules in
data/processed/url_test_plan_everyday.json.  Only then are training rows chosen, and they
give way to every reserved site.  The commands stop if they are used in another order.

What counts as one site
-----------------------
``unit``: the registered domain; the customer site on shared hosting; the exact link for
shared files and short links, where a million people share one name.

A reserved unit is in no earlier data: not in a set of any version, not in a study, not in
a link that was downloaded, not in a list of phishing.  Wikidata, Wikipedia and Majestic
were downloads as well, so sites in them are not in the pools that decide.  They are well
known, which makes them interesting: a pool of their own, "random, known sites", is only
reported beside.

Version 3.2 of the training rows
--------------------------------
All rows of version 3.1 stay in their set.  Added are genuine sites on the endings that
phishing favours, and genuine and phishing customer sites on shared hosting, which the
crawl rows of version 3 left out.  Added rows have their unit in the column ``domain``.
"""

import argparse
import gzip
import json
import random
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.link_signals import read_link, platform
from scripts import build_url_dataset_v3 as v3
from scripts.build_url_dataset_v3 import v2, SEED, FILE_HOSTS, on_host, order_of, take

RAW_DIR   = PROJECT_ROOT / "data" / "raw" / "everyday"
SEALED    = "SEALED_genuine.parquet"
DATASET   = "dataset_v3.2.parquet"
SHORT_DEV = "dev_short_links.parquet"       # genuine short links of the validation crawl, for no training
MANIFEST  = PROJECT_ROOT / "data" / "processed" / "url_dataset_v3.2.json"
SHORTCUTS = PROJECT_ROOT / "data" / "processed" / "url_shortcut_check_v3.2.json"
RESERVED  = PROJECT_ROOT / "data" / "processed" / "url_reserved_everyday.json"

# Hosting that gives every customer a name of their own
HOSTING = ("vercel.app", "netlify.app", "github.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
           "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "webflow.io", "notion.site", "gitbook.io",
           "myshopify.com", "neocities.org", "herokuapp.com", "onrender.com", "godaddysites.com", "square.site",
           "framer.website", "lovable.app", "gitlab.io", "altervista.org", "webnode.page", "tilda.ws", "carrd.co",
           "azurewebsites.net", "pantheonsite.io", "streamlit.app", "myportfolio.com", "hostingersite.com",
           "site123.me", "duckdns.org", "fly.dev", "surge.sh", "bigcartel.com", "strikingly.com")
SHORT = ("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "goo.gl", "t.ly", "rb.gy", "rebrand.ly",
         "tiny.cc", "buff.ly", "dlvr.it", "adf.ly", "smarturl.it", "reurl.cc", "surl.li", "s.id", "lnkd.in",
         "trib.al", "u.to", "x.gd", "snip.ly", "n9.cl", "bitly.com", "v.gd", "lnk.to", "zpr.io", "acortar.link")

# Blocks to read: for the random pool, and at most so many for each ending, host and service
BLOCKS = {"test": {"random": 1000, "endings": 10, "hosting": 10, "short": 8},
          "train": {"random": 0, "endings": 24, "hosting": 12, "short": 0},
          "validation": {"random": 0, "endings": 10, "hosting": 10, "short": 3}}

# Rows of the reserved pools
WANTED = {"random": 6000, "random, known sites": 2000, "shared hosting": 1500, "favoured endings": 2500,
          "short links": 1500}
HOST_CAP, SERVICE_CAP = 150, 250            # rows of one hosting service, of one short link service


def reversed_name(host: str) -> str:
    return ",".join(reversed(host.split(".")))


# ---------------------------------------------------------------------------
# Common Crawl
# ---------------------------------------------------------------------------

class Crawl(v3.Crawl):
    """A crawl without the blocks that earlier work has read."""

    def __init__(self, part: str) -> None:
        super().__init__(part)
        for folder in (part, *(["train_new_endings"] if part == "train" else [])):
            self.used |= {int(path.name[:7]) for path in (v3.RAW_DIR / "crawl" / folder).glob("*.parquet")}

    def plan(self) -> list[tuple[str, str, int]]:
        chance, sizes = random.Random(f"{SEED}:everyday:{self.name}"), BLOCKS[self.part]
        free = [number for number in range(len(self.lines)) if number not in self.used]
        plan = [("random", "", number) for number in chance.sample(free, sizes["random"])]
        groups = [("favoured endings", f"{ending},", sizes["endings"]) for ending in v3.training_endings()]
        groups += [("shared hosting", f"{reversed_name(host)},", sizes["hosting"]) for host in HOSTING]
        groups += [("short links", f"{reversed_name(host)})", sizes["short"]) for host in SHORT]
        for pool, key, wanted in groups:
            blocks = [number for number in self.span(key) if number not in self.used]
            plan += [(pool, key, number) for number in chance.sample(blocks, min(wanted, len(blocks)))]
        chance.shuffle(plan)            # so that an interrupted run is still a fair sample
        return plan


def crawl(part: str) -> None:
    if part != "test" and not (RAW_DIR / SEALED).exists():
        raise SystemExit("The test is reserved first: crawl test, then reserve.")
    target, pieces = RAW_DIR / f"crawl_{part}.parquet", RAW_DIR / "crawl" / part
    if target.exists():
        raise SystemExit(f"{target.name} exists already.")
    pieces.mkdir(parents=True, exist_ok=True)
    index = Crawl(part)

    def fetch(item: tuple[str, str, int]) -> pd.DataFrame:
        pool, key, number = item
        path = pieces / f"{number:07}-{pool.replace(' ', '-')}-{re.sub(r'[^a-z0-9]', '', key)}.parquet"
        if not path.exists():
            index.read(pool, key, number).to_parquet(path)
        return pd.read_parquet(path)

    plan = index.plan()
    print(f"{part}: {len(plan)} blocks of {index.name}", flush=True)
    frames = []
    with ThreadPoolExecutor(2) as pool:
        for number, frame in enumerate(pool.map(fetch, plan), 1):
            frames.append(frame)
            if number % 100 == 0:
                print(f"  {number} blocks", flush=True)
    frame = pd.concat(frames, ignore_index=True)
    frame.to_parquet(target)
    print(f"  {len(frame):,} links", flush=True)


# ---------------------------------------------------------------------------
# What is known from earlier
# ---------------------------------------------------------------------------

def _cached(name: str, make) -> pd.DataFrame:
    path = RAW_DIR / "read" / f"{name}.parquet"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        make().to_parquet(path)
    return pd.read_parquet(path)


def wikidata_sites() -> pd.DataFrame:
    """Every official website in the file: entity, link, host and registered domain."""
    def read() -> pd.DataFrame:
        text = (v3.FILES / "wikidata_p856.tsv").read_text(encoding="utf-8", errors="replace")
        found = re.findall(r"^<[^>]*/(Q\d+)>\t<(https?://[^>\s]+)>$", text, re.M)
        frame = pd.DataFrame(found, columns=["entity", "url"]).drop_duplicates()
        frame["host"] = frame["url"].map(_host)
        frame = frame[frame["host"] != ""].reset_index(drop=True)
        names = {host: v2.registered_domain(host) for host in frame["host"].unique()}
        return frame.assign(domain=frame["host"].map(names))
    return _cached("wikidata_sites", read)


def _host(url: str) -> str:
    rest = url.split("://", 1)[-1]
    return re.split(r"[/?#\\]", rest, maxsplit=1)[0].rpartition("@")[2].split(":")[0].strip(".").lower()


def cited_domains() -> set[str]:
    """Registered domains of every link in the Wikipedia files, not only of the sample used for training."""
    def read() -> pd.DataFrame:
        hosts: set[str] = set()
        for wiki in v3.WIKIS:
            with gzip.open(v3.FILES / f"wikipedia_{wiki}.sql.gz") as file:
                for line in file:
                    if line.startswith((b"INSERT", b"(")):
                        for index, _ in v3._WIKI_ROW.findall(line):
                            name = index.decode("utf-8", "replace").split("://", 1)[-1].split(":")[0].strip(".")
                            hosts.add(".".join(reversed(name.split("."))).lower())
        return pd.DataFrame({"domain": sorted({v2.registered_domain(host) for host in hosts if host})})
    return set(_cached("wikipedia_domains", read)["domain"])


def majestic_domains(first: int | None = None) -> set[str]:
    return set(pd.read_csv(v3.FILES / "majestic_million.csv", usecols=["Domain"], nrows=first)["Domain"].str.lower())


def known_sites() -> set[str]:
    """Registered domains in the lists of well-known sites that were downloaded for version 3."""
    return set(wikidata_sites()["domain"]) | cited_domains() | majestic_domains()


def earlier() -> dict[str, set[str]]:
    """
    Every domain, customer site and link in earlier data.  Of the sealed test of version 3
    only the names are read.
    """
    def read() -> pd.DataFrame:
        crawled = [pd.read_parquet(path, columns=["url"]) for path in sorted((v3.RAW_DIR / "crawl").glob("*.parquet"))]
        parts = [v3.describe_all(pd.concat(crawled, ignore_index=True).drop_duplicates("url")), v3.test_names(),
                 *(pd.read_parquet(v3.RAW_DIR / name, columns=["domain", "site", "key"])
                   for name in (v3.DATASET_30, v3.DATASET)),
                 v3.phishing_rows(), v3.phishing_database_rows(), v3.wikidata_rows(), v3.wikipedia_rows()]
        return pd.concat([part[["domain", "site", "key"]] for part in parts]).drop_duplicates()
    rows = _cached("earlier", read)
    return {"domains": set(rows["domain"]) | v3.earlier_domains() | v3.studied_domains() | v3.listed_sites(),
            "sites": set(rows["site"]) | v3._earlier_sites(), "keys": set(rows["key"])}


def bad() -> dict[str, set[str]]:
    lists = pd.concat([v3.phishing_rows()[["site", "key"]], v3.phishing_database_rows()[["site", "key"]]])
    return {"domains": v3.listed_as_bad(), "sites": set(lists["site"]), "keys": set(lists["key"])}


def add_unit(rows: pd.DataFrame) -> pd.DataFrame:
    """``unit`` and ``place``: ordinary, shared hosting, shared file or short link.  See the top."""
    hosts = rows["key"].str.split("/").str[0]
    files = hosts.map(lambda host: on_host(host, FILE_HOSTS)).astype(bool)
    short = rows["clean"].map(lambda url: platform(read_link(url)) == "short").astype(bool)
    place = np.select([short, files, rows["shared"].astype(bool)], ["short link", "shared file", "shared hosting"],
                      "ordinary")
    unit = np.select([short | files, rows["shared"].astype(bool)], [rows["key"], rows["site"]], rows["domain"])
    return rows.assign(place=place, unit=unit)


def is_new(rows: pd.DataFrame, known: dict[str, set[str]]) -> pd.Series:
    """True where the unit of the row is not in ``known``."""
    seen = np.select([rows["place"] == "ordinary", rows["place"] == "shared hosting"],
                     [rows["domain"].isin(known["domains"]), rows["site"].isin(known["sites"])],
                     rows["key"].isin(known["keys"]))
    # The start page of a hosting service is not the site of a customer
    return ~pd.Series(seen.astype(bool), index=rows.index) & ~((rows["place"] == "shared hosting")
                                                              & (rows["site"] == rows["domain"]))


def crawl_rows(part: str) -> pd.DataFrame:
    frame = pd.read_parquet(RAW_DIR / f"crawl_{part}.parquet").drop_duplicates("url")
    return add_unit(v3.describe_all(frame.assign(source="common_crawl")))


# ---------------------------------------------------------------------------
# The genuine side of the test
# ---------------------------------------------------------------------------

def genuine_short(rows: pd.DataFrame, official: set[str]) -> pd.DataFrame:
    """Short links whose target, as the index recorded it, is on an official site."""
    short = rows[(rows["pool"] == "short links") & (rows["place"] == "short link") & (rows["kind"] == "path")]
    target = short["redirect"].map(v2.describe_url)
    good = target.map(lambda found: found is not None and found[2] in official
                      and not v3.customer_site(found[1].split("/")[0], found[2])[1]).astype(bool)
    return take(short[good], WANTED["short links"], SERVICE_CAP)


def choose_reserved(rows: pd.DataFrame, known: dict, listed: dict, famous: set[str], official: set[str]) -> pd.DataFrame:
    """The five pools.  A unit is in one pool only; the random pool chooses first."""
    rows = rows[is_new(rows, known) & is_new(rows, listed)]
    short = genuine_short(rows, official)

    pages = rows[~rows["pool"].eq("short links") & ~rows["place"].eq("short link")]
    pages = pages.assign(registered=pages["domain"], domain=pages["unit"])          # one page for each unit
    fame = (pages["place"] == "ordinary") & pages["registered"].isin(famous)
    chance = v3.one_page_each(pages[pages["pool"] == "random"], 0.5)
    unknown = take(chance[~fame[chance.index]], WANTED["random"], 1)
    famed = take(chance[fame[chance.index]], WANTED["random, known sites"], 1)
    used = set(chance["unit"])
    hosted = pages[(pages["place"] == "shared hosting") & (pages["kind"] == "homepage")
                   & pages["pool"].eq("shared hosting") & ~pages["unit"].isin(used)].drop_duplicates("unit")
    hosted = hosted.assign(order=("host:" + hosted["key"]).map(order_of)).sort_values("order")
    hosted = hosted[hosted.groupby("registered").cumcount() < HOST_CAP].head(WANTED["shared hosting"])
    endings = pages[(pages["pool"] == "favoured endings") & (pages["place"] == "ordinary") & ~fame
                    & ~pages["unit"].isin(used)]
    endings = take(v3.one_page_each(endings, 0.5), WANTED["favoured endings"], 1)
    pools = {"random": unknown, "random, known sites": famed, "shared hosting": hosted,
             "favoured endings": endings, "short links": short.assign(domain=short["unit"])}
    return pd.concat([part.assign(group=name) for name, part in pools.items()], ignore_index=True)


SEALED_COLUMNS = ["clean", "label", "domain", "date", "kind", "source", "pool", "key", "site", "shared", "scheme",
                  "lang", "url", "place", "group", *v3.TAGS]


def reserve() -> None:
    path = RAW_DIR / SEALED
    if path.exists() or (RAW_DIR / DATASET).exists():
        raise SystemExit("The test is reserved once, before any training row is chosen.")
    listed = bad()
    official = set(wikidata_sites()["domain"]) - listed["domains"]
    rows = choose_reserved(crawl_rows("test"), earlier(), listed, known_sites(), official)
    # ``pool`` of the sealed file is the group; the pool of the crawl says which blocks a row came from
    rows = v3.add_tags(rows.assign(label=0))[SEALED_COLUMNS]
    rows.to_parquet(path)
    path.chmod(0o444)
    report = {"reserved": datetime.now(tz=timezone.utc).isoformat(timespec="seconds"),
              "plan": "data/processed/url_test_plan_everyday.json", "crawl": v3.CRAWLS["test"],
              "blocks_read": len(list((RAW_DIR / "crawl" / "test").glob("*.parquet"))),
              "crawl_file_sha256": v3._sha256(RAW_DIR / "crawl_test.parquet"),
              "file": SEALED, "sha256": v3._sha256(path),
              "groups": {name: {"links": len(part), "units": int(part["domain"].nunique()),
                                "homepages": int((part["kind"] == "homepage").sum()),
                                "places": {place: int(count) for place, count in part["place"].value_counts().items()}}
                         for name, part in rows.groupby("group")}}
    RESERVED.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=1))


def reserved_names() -> pd.DataFrame:
    """What other steps may know of the sealed rows: names only."""
    return pd.read_parquet(RAW_DIR / SEALED, columns=["domain", "site", "key", "group"])


# ---------------------------------------------------------------------------
# Version 3.2 of the training and validation rows
# ---------------------------------------------------------------------------

NAME_SETS = ("SEALED_lookalikes", "SEALED_similar_names", "dev_lookalikes", "dev_similar_names")
# Rows of one hosting service, and of one kind, in each set
SERVICE_ROWS = {"train": 1200, "validation": 300}
PHISHING_SITES = {"train": 12_000, "validation": 2_500}


def not_for_training() -> dict[str, set[str]]:
    """Names of every test, old and new, and of the sets for tuning the lookalike rule."""
    names, reserved = v3.test_names(), reserved_names()
    imitations = set()
    for name in NAME_SETS:
        imitations |= set(pd.read_parquet(RAW_DIR / f"{name}.parquet", columns=["domain"])["domain"])
    ordinary = names[names["group"] == "headline"]
    return {"domains": set(ordinary["domain"]) | set(reserved["domain"]) | imitations | v3.studied_domains()
                       | v3.listed_sites(),
            "sites": set(names["site"]) | set(reserved["site"]), "keys": set(names["key"]) | set(reserved["key"]),
            "families": set(names.loc[names["label"] == 1, "domain"].map(v3.family_of))}


def one_of_each_kind(rows: pd.DataFrame) -> pd.DataFrame:
    """A homepage and one other page of every site, where the crawl has them."""
    rows = rows.assign(order=("each:" + rows["key"]).map(order_of)).sort_values("order")
    return rows.drop_duplicates(["unit", "kind"]).drop(columns="order")


def few_of_each_service(rows: pd.DataFrame, part: str) -> pd.DataFrame:
    rows = rows.assign(order=("service:" + rows["key"]).map(order_of)).sort_values("order")
    return rows[rows.groupby(["service", "kind"]).cumcount() < SERVICE_ROWS[part]].drop(columns="order")


def genuine_more(part: str, base: pd.DataFrame, never: dict, listed: dict) -> pd.DataFrame:
    """Sites on favoured endings and on shared hosting, from the new blocks and from unused rows of the old ones."""
    old = [v3.crawl_rows(part)]
    if part == "train":
        rows = pd.read_parquet(v3.RAW_DIR / "crawl" / "train_new_endings.parquet").drop_duplicates("url")
        old.append(v3.describe_all(rows.assign(source="common_crawl")))
    rows = pd.concat([crawl_rows(part), *(add_unit(frame) for frame in old)], ignore_index=True).drop_duplicates("key")
    other = base[base["set"] != part]
    rows = rows[is_new(rows, never) & is_new(rows, listed) & ~rows["key"].isin(base["key"])
                & ~rows["domain"].isin(set(other["domain"])) & ~rows["unit"].isin(set(other["domain"]))
                | (rows["place"] == "shared hosting") & is_new(rows, never) & is_new(rows, listed)
                & ~rows["key"].isin(base["key"]) & ~rows["site"].isin(set(other["site"]))]
    endings = rows[(rows["place"] == "ordinary") & v3.ending_of(rows["domain"]).isin(v3.training_endings())]
    hosted = rows[rows["place"] == "shared hosting"].assign(service=lambda some: some["domain"])
    return pd.concat([one_of_each_kind(endings).assign(pool="favoured endings"),
                      few_of_each_service(one_of_each_kind(hosted), part).assign(pool="shared hosting")])


def phishing_more(part: str, base: pd.DataFrame, never: dict, taken: set[str]) -> pd.DataFrame:
    """Phishing on shared hosting, at most two links of a customer site.  Validation takes sites first listed in its period."""
    rows = v3.phishing_rows()
    first = rows.groupby("site")["date"].transform("min").map(v3.period_of)
    rows = rows[(first == part) & (rows["date"].map(v3.period_of) == part)]
    if part == "train":
        rows = pd.concat([rows, v3.phishing_database_rows()], ignore_index=True).drop_duplicates("key")
    rows = add_unit(rows)
    rows = rows[(rows["place"] == "shared hosting") & (rows["site"] != rows["domain"])]
    family = rows["site"].map(v3.family_of)
    rows = rows[~rows["site"].isin(never["sites"] | taken | set(base["site"])) & ~rows["key"].isin(base["key"])
                & ~family.isin(never["families"])]
    if part == "validation":        # training gives way, but the rows of version 3.1 stay where they are
        trained = base[(base["set"] == "train") & (base["label"] == 1)]
        rows = rows[~rows["site"].map(v3.family_of).isin(set(trained["domain"].map(v3.family_of)))
                    & ~rows["site"].isin(set(v3.phishing_database_rows()["site"]))]
    rows = rows.assign(service=rows["domain"], domain=rows["site"])
    rows = few_of_each_service(take(rows, cap=2, families=True), part)
    return take(rows, PHISHING_SITES[part], 2).assign(label=1, pool="shared hosting")


def natural_shared(base: pd.DataFrame, never: dict, listed: dict) -> pd.DataFrame:
    """
    Shared hosting and shared files as often as they occur in the random blocks of the
    validation crawl.  Version 3 left them out; the new test has them in its random pool.
    """
    rows = add_unit(v3.crawl_rows("validation"))
    rows = rows[(rows["pool"] == "random") & (rows["place"] != "short link")]
    rows = rows.assign(registered=rows["domain"], domain=rows["unit"])
    ordinary = rows[rows["place"] == "ordinary"]
    used = base[(base["set"] == "validation") & (base["pool"] == "random")]
    share = len(set(used["domain"])) / ordinary["domain"].nunique()
    rows = rows[rows["place"].isin(["shared hosting", "shared file"])].assign(domain=lambda some: some["registered"])
    rows = rows[is_new(rows, never) & is_new(rows, listed)].assign(domain=lambda some: some["unit"])
    rows = v3.one_page_each(rows, 0.6)
    return take(rows, round(share * len(rows)), 1).assign(pool="random", label=0)


def build() -> None:
    path = RAW_DIR / DATASET
    if path.exists():
        raise SystemExit(f"{DATASET} exists already.")
    if not (RAW_DIR / SEALED).exists():
        raise SystemExit("The test is reserved first.")
    base = pd.read_parquet(v3.RAW_DIR / v3.DATASET)
    never, listed = not_for_training(), bad()
    parts = [base]
    natural = natural_shared(base, never, listed)
    parts.append(natural.assign(set="validation"))
    taken = set(natural["unit"])
    for part in ("validation", "train"):
        genuine = genuine_more(part, base, never, listed)
        genuine = genuine[~genuine["unit"].isin(taken)]
        phishing = phishing_more(part, base, never, taken)
        found = pd.concat([genuine.assign(label=0, domain=genuine["unit"]), phishing], ignore_index=True)
        if part == "train":         # and to every family of phishing names in validation, old rows and new
            valid = pd.concat([base[base["set"] == "validation"], parts[-1]])
            families = set(valid.loc[valid["label"] == 1, "domain"].map(v3.family_of))
            found = found[(found["label"] == 0) | ~found["domain"].map(v3.family_of).isin(families)]
        taken |= set(found["unit"])
        parts.append(found.assign(set=part))
    more = pd.concat(parts[1:], ignore_index=True)
    more = v3.add_tags(more.assign(lang=more["lang"].fillna(""), date=more["date"].fillna("")))
    frame = pd.concat([base, more[list(base.columns)]], ignore_index=True)
    both = frame.groupby("key")["label"].transform("nunique") > 1
    new = pd.Series(range(len(frame))) >= len(base)
    frame = frame[~(both & new)].drop_duplicates("key").reset_index(drop=True)
    if not frame.iloc[:len(base)].reset_index(drop=True).equals(base.reset_index(drop=True)):
        raise SystemExit("The rows of version 3.1 have changed.")
    frame.to_parquet(path)
    rows = frame.iloc[len(base):]
    crawled = crawl_rows("validation")
    crawled = crawled[is_new(crawled, never) & is_new(crawled, listed) & ~crawled["key"].isin(frame["key"])]
    short = genuine_short(crawled, set(wikidata_sites()["domain"]) - listed["domains"])
    short.assign(label=0, domain=short["unit"])[["clean", "label", "domain", "kind", "key"]].to_parquet(RAW_DIR / SHORT_DEV)
    manifest = {
        "built": datetime.now(tz=timezone.utc).date().isoformat(),
        "why": "Version 3.1 saw few genuine homepages on the endings that phishing favours, and no genuine "
               "customer sites on shared hosting from the crawl.",
        "changed": "Rows were added. Every row of version 3.1 is there, unchanged and in the same set.",
        "first_builds": ["data/processed/url_dataset_v3.json", "data/processed/url_dataset_v3.1.json"],
        "crawls": {part: {"name": v3.CRAWLS[part],
                          "new_blocks": len(list((RAW_DIR / "crawl" / part).glob("*.parquet"))),
                          "sha256": v3._sha256(RAW_DIR / f"crawl_{part}.parquet")} for part in ("train", "validation")},
        "settings": {"blocks": BLOCKS, "hosting": HOSTING, "endings": v3.training_endings(),
                     "rows_of_one_service": SERVICE_ROWS, "phishing_on_shared_hosting": PHISHING_SITES},
        "reserved_first": "data/processed/url_reserved_everyday.json",
        "dataset": {"file": DATASET, "sha256": v3._sha256(path), "rows": len(frame), "rows_added": len(rows)},
        "added": {f"{part}, {pool}, {'phishing' if label else 'genuine'}, {kind}": len(some)
                  for (part, pool, label, kind), some in rows.groupby(["set", "pool", "label", "kind"])},
        "short_links_for_validation": {"file": SHORT_DEV, "links": len(short), "sha256": v3._sha256(RAW_DIR / SHORT_DEV)},
        "counts": {part: {**v3.tally(some), "by_source": {name: v3.tally(few) for name, few in some.groupby("source")}}
                   for part, some in frame.groupby("set")},
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"dataset": manifest["dataset"], "added": manifest["added"]}, indent=1))


def load(part: str) -> pd.DataFrame:
    if part not in ("train", "validation"):
        raise ValueError("Only train and validation can be read.  The test is used once, by its own script.")
    return pd.read_parquet(RAW_DIR / DATASET, filters=[("set", "==", part)]).reset_index(drop=True)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def leakage(frame: pd.DataFrame, base: pd.DataFrame, never: dict) -> dict:
    train, valid = (frame[frame["set"] == part] for part in ("train", "validation"))
    new = frame[~frame["key"].isin(base["key"])]
    ordinary, hosted = new[~new["shared"]], new[new["shared"]]
    families = {part: set(rows.loc[rows["label"] == 1, "domain"].map(v3.family_of))
                for part, rows in (("train", train), ("validation", valid))}
    return {
        "domains in training and validation": len(set(train["domain"]) & set(valid["domain"])),
        "customer sites in training and validation": len(
            set(train.loc[train["shared"] & (train["site"] != train["domain"]) | train["domain"].eq(train["site"]), "site"])
            & set(valid.loc[valid["shared"] & (valid["site"] != valid["domain"]) | valid["domain"].eq(valid["site"]), "site"])),
        "links in both sets": len(set(train["key"]) & set(valid["key"])),
        "new rows on a domain of any test or name set": int(ordinary["domain"].isin(never["domains"]).sum()),
        "new rows on a customer site of any test": int(hosted["site"].isin(never["sites"]).sum()),
        "links of any test in training or validation": int(frame["key"].isin(never["keys"]).sum()),
        "links with both labels": int((frame.groupby("key")["label"].nunique() > 1).sum()),
        "repeated links": int(frame["key"].duplicated().sum()),
        "phishing families in training and validation": len(families["train"] & families["validation"]),
    }


def check() -> None:
    frame, base = pd.read_parquet(RAW_DIR / DATASET), pd.read_parquet(v3.RAW_DIR / v3.DATASET)
    if v3._sha256(RAW_DIR / DATASET) != json.loads(MANIFEST.read_text(encoding="utf-8"))["dataset"]["sha256"]:
        raise SystemExit("The dataset file is not the one that was built.")
    overlaps, limit = leakage(frame, base, not_for_training()), v3.v2_shortcut_limit()
    traits = v3.shortcuts(frame)
    report = {"limit": limit, "traits_alone_auc": traits, "leakage": overlaps,
              "problems": [name for name, count in overlaps.items() if count],
              "traits_over_the_limit": [name for name, found in traits.items()
                                        if max(found["validation"], found["new sources only"]) >= limit]}
    SHORTCUTS.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=1))
    if report["problems"]:
        raise SystemExit("Leakage: " + "; ".join(report["problems"]))


def supply() -> None:
    """New phishing links for each day, as the rules of the test would count them, over the last 60 days."""
    rows = add_unit(v3.phishing_rows())
    rows = rows[rows["place"] != "short link"]
    first = rows.groupby("unit")["date"].transform("min")
    start = (pd.Timestamp(rows["date"].max()[:10]) - pd.Timedelta(days=60)).date().isoformat()
    end = rows["date"].max()[:10]
    family = rows["unit"].map(v3.family_of)
    rows = rows[(first >= start) & (rows.groupby(family)["date"].transform("min") >= start) & (rows["date"] < end)]
    rows = take(rows.assign(domain=rows["unit"]), families=True)
    days = (pd.Timestamp(end) - pd.Timestamp(start)).days
    report = {"days": days, "from": start, "before": end}
    for name, mask in {"all": rows["key"].notna(), "homepages": rows["kind"] == "homepage",
                       "with a path": rows["kind"] == "path", "shared hosting": rows["place"] == "shared hosting",
                       "CERT Polska": rows["source"] == "cert_polska", "TweetFeed": rows["source"] == "tweetfeed"}.items():
        report[name] = {"links": int(mask.sum()), "for_each_day": round(float(mask.sum()) / days, 1)}
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Data for the test of everyday links and for version 3.2.")
    parser.add_argument("command", choices=["crawl", "reserve", "build", "check", "supply"])
    parser.add_argument("part", nargs="?", choices=BLOCKS)
    chosen = parser.parse_args()
    if (chosen.command == "crawl") != bool(chosen.part):
        parser.error("crawl needs test, train or validation; the other commands need nothing.")
    {"crawl": lambda: crawl(chosen.part), "reserve": reserve, "build": build, "check": check, "supply": supply}[
        chosen.command]()
