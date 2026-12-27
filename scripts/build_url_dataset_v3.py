"""
scripts/build_url_dataset_v3.py
===============================
Builds the data for version 3 of the link model.

    python scripts/build_url_dataset_v3.py download   # files of the sources
    python scripts/build_url_dataset_v3.py crawl      # links from Common Crawl's index
    python scripts/build_url_dataset_v3.py finish-crawl  # only if the crawl was cut off
    python scripts/build_url_dataset_v3.py build      # reserve the test, then split and count
    python scripts/build_url_dataset_v3.py crawl-endings  # version 3.1, see below
    python scripts/build_url_dataset_v3.py build-3.1      # version 3.1 of the training rows
    python scripts/build_url_dataset_v3.py check          # shortcuts and leakage of 3.1

SAFETY: every link is handled as text.  Nothing here opens, resolves or looks up
a link from the data.  The only hosts contacted are the data providers.

Sources and what the owner decided are in data/link_sources_v3.json.  A source
whose licence is not plainly clear has a switch in SWITCHES; without the owner's
decision it must stay off.

Order of work
-------------
  1. The new test is reserved first: phishing listed from TEST_FROM on, genuine
     pages from new blocks of the newest crawl.  Its domains are in no earlier
     data of any kind.  Its rows go to a file of their own, which load() refuses.
  2. Validation, then training, take what is left.  A registered domain belongs to
     one set only.  Domains that trained version 2.1 never enter validation.

Version 3.1
-----------
The first data set took ENDINGS from the phishing lists of November and December,
which is the period of the test, and used them for the training rows as well.  In
3.1 the training rows use training_endings(), counted on phishing listed before
VALIDATION_FROM.  Only the genuine training rows of the pool "same endings" differ
from the first data set.  Validation and the sealed test are the same rows.

How the classes are made comparable
-----------------------------------
  * ``clean`` is the text for the model: https for every row, without www., last
    slash, query and fragment.  The lists of phishing links do not say reliably
    whether a site used http, so the scheme must not separate the classes.
    ``url`` keeps the link as the source gave it.
  * ``kind`` says whether a row is a homepage or a page with a path.  In the test
    both halves count the same (``weight``), for both classes.
  * A part of the genuine rows is taken from the endings that phishing uses most
    (``pool`` = "same endings"), so that .shop alone does not give the answer.
  * Sites that customers make on shared hosting are not in the headline test.
    They have a group of their own, where each customer site counts as a site.
"""

import argparse
import bisect
import gzip
import hashlib
import io
import json
import random
import re
import sys
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import tldextract

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.feature_extractor import _FREE_HOSTING_PLATFORMS
from backend.utils.helpers import extract_hostname
from scripts import build_url_dataset as v2
from scripts import fresh_test_sites

RAW_DIR   = PROJECT_ROOT / "data" / "raw" / "url_v3"
FILES     = RAW_DIR / "downloads"
MANIFEST_31  = PROJECT_ROOT / "data" / "processed" / "url_dataset_v3.1.json"
SHORTCUTS_31 = PROJECT_ROOT / "data" / "processed" / "url_shortcut_check_v3.1.json"
MANIFEST  = PROJECT_ROOT / "data" / "processed" / "url_dataset_v3.json"
SHORTCUTS = PROJECT_ROOT / "data" / "processed" / "url_shortcut_check_v3.json"
DATASET_30 = "dataset_v3.parquet"           # the first training and validation rows
DATASET   = "dataset_v3.1.parquet"          # the ones in use, see "Version 3.1"
TEST      = "SEALED_new_test_v3.parquet"    # the new test: used once, after v3 is locked

SEED = 42

# ── Decisions of the owner ───────────────────────────────────────────────────
# Sources with unclear terms.  "sets" says where their rows may be used.
SWITCHES = {
    "phreshphish": {"on": True, "sets": ("train", "validation"), "decided": "2026-12-27"},
    "common_crawl": {"on": True, "sets": ("train", "validation", "test"), "decided": "2026-12-27"},
    "phishing_database": {"on": True, "sets": ("train",), "decided": "2026-12-27"},
}
CLEAR_SOURCES = ("tweetfeed", "cert_polska", "wikipedia", "wikidata")

# ── Periods ──────────────────────────────────────────────────────────────────
VALIDATION_FROM = "2026-09-01"
TEST_FROM       = "2026-11-01"
CRAWLS = {"train": "CC-MAIN-2026-34", "validation": "CC-MAIN-2026-43", "test": "CC-MAIN-2026-51"}

# ── Sizes ────────────────────────────────────────────────────────────────────
RANDOM_BLOCKS = {"train": 1000, "validation": 300, "test": 700}
ENDING_BLOCKS = {"train": 8, "validation": 3, "test": 5}     # for each ending
WIKIS = ("simple", "yo", "ig", "sw", "ha", "hi", "id", "pt", "ar")
# The endings that phishing used most in the lists of November and December 2026.
# That is the period of the test, so they must not shape training: it uses
# training_endings().  The rows of validation and of the test were chosen with this
# list before that was noticed, and stay as they are.
ENDINGS = tuple("shop sbs cfd store top digital casa pro cyou click cc lat live online bond lol "
                "info icu rest site pics space xyz vip club buzz help life tech cloud app dev".split())
# How training_endings() counts: the last two months before validation, as many
# months as the list above, and as many endings
ENDINGS_FROM = "2026-07-01"
NOT_COUNTED  = ("com", "net", "org")        # used by everybody
OPEN_COUNTRY = ("cc",)                      # the country ending that the list above has too
NEW_ENDING_BLOCKS = 4                       # as many as were read on average for the other endings

PLATFORMS = ("dev,pages,", "dev,workers,", "app,vercel,", "com,weebly,", "io,github,", "io,gitbook,",
             "io,webflow,", "app,netlify,", "app,web,", "com,firebaseapp,", "com,blogspot,",
             "com,wixsite,", "com,wordpress,", "app,typedream,", "org,duckdns,", "site,framer,")
SHORTENERS = {"bit.ly": "ly,bit)", "tinyurl.com": "com,tinyurl)", "ow.ly": "ly,ow)",
              "goo.gl": "gl,goo)", "is.gd": "gd,is)", "cutt.ly": "ly,cutt)", "t.ly": "ly,t)",
              "rb.gy": "gy,rb)", "rebrand.ly": "ly,rebrand)", "tiny.cc": "cc,tiny)"}

# Hosting that gives every customer a name, beside what the public suffix list marks
PLATFORM_DOMAINS = _FREE_HOSTING_PLATFORMS | {
    "gitbook.io", "typedream.app", "duckdns.org", "weeblysite.com", "framer.site", "framer.app",
    "r2.dev", "workers.dev", "ct.ws", "eu.cc", "myshopify.com", "godaddysites.com", "wixstudio.com",
    "wixstudio.io", "site123.me", "mystrikingly.com", "carrd.co", "tumblr.com", "jimdofree.com",
    "jimdosite.com", "ukit.me", "tilda.ws", "square.site", "webnode.page", "webador.com", "hostfree.pw",
    "rf.gd", "great-site.net", "my-board.org", "zapto.org", "ddns.net", "hopto.org", "serveo.net",
    "trycloudflare.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "appspot.com",
    "lovable.app", "replit.app", "surge.sh", "onrender.com", "fly.dev", "herokuapp.com", "netlify.com"}
# Hosts where the page belongs to whoever wrote the file, not to the site
FILE_HOSTS = ("docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", "dropbox.com",
              "1drv.ms", "sharepoint.com", "wetransfer.com", "mediafire.com", "forms.office.com")

PHISHING_CAP = 3            # rows per registered domain
FAMILY_CAP  = 3            # rows of one family of phishing names, see family_of
OLD_CAP      = 100          # PhreshPhish keeps the cap it had for version 2.1
TARGETS = {
    "cert_polska": {"train": 15_000, "validation": 3_500, "test": 3_000},
    "phishing_database": {"path": 45_000, "homepage": 10_000},
    "crawl": {"train": 60_000, "validation": 14_000, "test": 8_000},
    "wiki": {"path": 25_000, "homepage": 40_000},
    "tweetfeed_homepage": 15_000,
    "login": 6_000,
    "group": 1_500,
}

_with_platforms = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None,
                                        include_psl_private_domains=True)
LOGIN_RE = re.compile(r"(?:log|sign)[-_]?(?:in|on)\b|/(?:account|auth|sso|portal|wp-login)\b", re.I)


# ---------------------------------------------------------------------------
# Reading links
# ---------------------------------------------------------------------------

def describe(url: str) -> dict | None:
    """Everything the later steps need to know about one link, or None if it is unusable."""
    found = v2.describe_url(url)
    if found is None:
        return None
    host = extract_hostname(url)
    key, domain = found[1], found[2]
    site, shared = customer_site(host, domain)
    return {"clean": f"https://{key}", "key": key, "domain": domain, "site": site, "shared": shared,
            "kind": "path" if "/" in key else "homepage", "scheme": url.split(":", 1)[0].lower()}


def customer_site(host: str, domain: str) -> tuple[str, bool]:
    """``shop.name.pages.dev`` -> (``name.pages.dev``, True); an ordinary site stays as it is."""
    found = _with_platforms.extract_str(host)
    if found.is_private:
        return (f"{found.domain}.{found.suffix}" if found.domain else host), True
    if domain in PLATFORM_DOMAINS:
        customer = v2._suffixes.extract_str(host).subdomain.rpartition(".")[2]
        return (f"{customer}.{domain}" if customer else domain), True
    return domain, False


def describe_all(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.reset_index(drop=True)        # joined by row number, so the numbers must be unique
    found = frame["url"].map(describe)
    usable = found.notna()
    details = pd.DataFrame(found[usable].tolist(), index=frame.index[usable])
    return frame[usable].join(details)


def on_host(host: str, hosts) -> bool:
    return any(host == name or host.endswith("." + name) for name in hosts)


def family_of(domain: str) -> str:
    """
    ``page2708.shop`` and ``page-2808.help`` are one family: the same letters in the
    name, whatever the digits, hyphens and ending.  A short name without digits, or
    one without letters, says too little and stands for itself.
    """
    label = domain.partition(".")[0]
    letters = re.sub(r"[\d-]", "", label)
    return letters if len(letters) >= 4 or (letters and letters != label) else domain


def order_of(text: str) -> str:
    """
    A fixed random order that does not depend on the other rows.  Callers put a word
    of their own in front, so that two choices in a row are independent.
    """
    return hashlib.sha256(f"{SEED}:{text}".encode()).hexdigest()


def allowed(source: str, part: str) -> bool:
    if source in SWITCHES:
        return SWITCHES[source]["on"] and part in SWITCHES[source]["sets"]
    return source in CLEAR_SOURCES


# ---------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------

def addresses() -> dict[str, str]:
    index = "https://data.commoncrawl.org/cc-index/collections"
    return {
        "tweetfeed_master.tar.gz": "https://github.com/0xDanielLopez/TweetFeed/archive/refs/heads/master.tar.gz",
        "tweetfeed_year.csv": "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/year.csv",
        "certpl_1.csv": "https://hole.cert.pl/domains/v2/domains.csv",
        "certpl_actions_2026.log": "https://hole.cert.pl/domains/v2/actions_2026.log",
        "majestic_million.csv": "https://downloads.majestic.com/majestic_million.csv",
        "tw165_a.csv": "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
                       "033197D4-70F4-45EB-9FB8-6D83532B999A/resource/A00B1802-6A4A-42B4-B842-B66A2D937DAE/download",
        "tw165_b.csv": "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
                       "29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/BECF1C5E-CD72-4505-B32B-C26C9352099C/download",
        **{f"wikipedia_{wiki}.sql.gz": f"https://dumps.wikimedia.org/{wiki}wiki/latest/{wiki}wiki-latest-externallinks.sql.gz"
           for wiki in WIKIS},
        **({f"cluster-{crawl[8:]}.idx": f"{index}/{crawl}/indexes/cluster.idx"
            for crawl in (CRAWLS["train"], CRAWLS["validation"])} if SWITCHES["common_crawl"]["on"] else {}),
    }


def download() -> None:
    """Fetch what is missing.  A file that is there is never fetched again: the lists change every hour."""
    FILES.mkdir(parents=True, exist_ok=True)
    for name, address in addresses().items():
        path = FILES / name
        if not path.exists():
            unfinished = path.with_name(name + ".part")
            request = urllib.request.Request(address, headers={"User-Agent": "url-dataset-builder"})
            with urllib.request.urlopen(request, timeout=120) as response, unfinished.open("wb") as file:
                while part := response.read(1 << 20):
                    file.write(part)
            unfinished.replace(path)
            print(f"  {name}: {path.stat().st_size:,} bytes", flush=True)
            time.sleep(2)
    wikidata = FILES / "wikidata_p856.tsv"
    if not wikidata.exists():
        print("  wikidata_p856.tsv: ask https://query.wikidata.org/sparql for "
              "SELECT ?s ?url WHERE { ?s wdt:P856 ?url } as tab-separated values. "
              "The service stops after about a minute, so the file is a part of the 2.5 million.")


# ---------------------------------------------------------------------------
# Common Crawl: links from the index, never page contents
# ---------------------------------------------------------------------------

class Crawl:
    """One monthly crawl.  See v2.CrawlIndex for the layout of the index."""

    def __init__(self, part: str) -> None:
        self.part, self.name = part, CRAWLS[part]
        path = v2.RAW_DIR / "cluster.idx" if self.name == v2.CRAWL else FILES / f"cluster-{self.name[8:]}.idx"
        self.lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        self.used = set(random.Random(v2.SEED).sample(range(len(self.lines)), v2.CRAWL_BLOCKS)
                        if self.name == v2.CRAWL else ())        # read for the check of version 2

    def span(self, key: str) -> range:
        """Numbers of the blocks that can hold keys starting with ``key``."""
        first = max(bisect.bisect_left(self.lines, key) - 1, 0)
        return range(first, bisect.bisect_left(self.lines, key + "~"))

    def plan(self) -> list[tuple[str, str, int]]:
        """(pool, key prefix, block) of every block to read."""
        chance = random.Random(f"{SEED}:{self.name}")
        free = [number for number in range(len(self.lines)) if number not in self.used]
        plan = [("random", "", number) for number in chance.sample(free, RANDOM_BLOCKS[self.part])]
        groups = [("same endings", f"{ending},", ENDING_BLOCKS[self.part]) for ending in ENDINGS]
        if self.part == "test":
            groups += [("shared hosting", key, 4) for key in PLATFORMS]
            groups += [("short links", key, 3) for key in SHORTENERS.values()]
        for pool, key, wanted in groups:
            blocks = [number for number in self.span(key) if number not in self.used]
            plan += [(pool, key, number) for number in chance.sample(blocks, min(wanted, len(blocks)))]
        chance.shuffle(plan)            # so that an interrupted run is still a fair sample
        return plan

    def read(self, pool: str, key: str, number: int) -> pd.DataFrame:
        """At most two homepages and four other pages of every site in the block."""
        _, file, offset, length, _ = self.lines[number].split("\t")
        address = f"https://data.commoncrawl.org/cc-index/collections/{self.name}/indexes/{file}"
        block = gzip.decompress(v2._get(address, int(offset), int(length)))
        time.sleep(0.5)
        rows, seen = [], {}
        captures = block.decode("utf-8", "replace").splitlines()
        random.Random(f"{SEED}:{self.name}:{number}").shuffle(captures)
        for capture in captures:
            name, stamp, details = capture.split(" ", 2)
            if not name.startswith(key):
                continue
            details = json.loads(details)
            redirect = details.get("redirect", "")
            page = details.get("status") == "200" and details.get("mime-detected") == "text/html"
            if not (redirect if pool == "short links" else page):
                continue
            home = name.endswith(")/")
            place = (name.split(")")[0], home)
            seen[place] = seen.get(place, 0) + 1
            if pool != "short links" and seen[place] > (2 if home else 4):
                continue
            rows.append({"url": details["url"], "date": f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}",
                         "lang": details.get("languages", ""), "redirect": redirect, "pool": pool})
        return pd.DataFrame(rows, columns=["url", "date", "lang", "redirect", "pool"], dtype="string")


def crawl() -> None:
    if not SWITCHES["common_crawl"]["on"]:
        raise SystemExit("Common Crawl is switched off.")
    folder = RAW_DIR / "crawl"
    folder.mkdir(parents=True, exist_ok=True)
    for part in ("test", "validation", "train"):
        target = folder / f"{part}.parquet"
        if target.exists():
            continue
        index = Crawl(part)
        pieces = folder / part
        pieces.mkdir(exist_ok=True)

        def fetch(item: tuple[str, str, int]) -> pd.DataFrame:
            pool, key, number = item
            path = pieces / f"{number:07}-{pool.replace(' ', '-')}-{re.sub(r'[^a-z]', '', key)}.parquet"
            if not path.exists():
                index.read(pool, key, number).to_parquet(path)
            return pd.read_parquet(path)

        plan = index.plan()
        print(f"{part}: {len(plan)} blocks of {index.name}", flush=True)
        with ThreadPoolExecutor(2) as pool:
            frame = pd.concat(pool.map(fetch, plan), ignore_index=True)
        frame.to_parquet(target)
        print(f"  {len(frame):,} links", flush=True)


def finish_crawl() -> None:
    """
    Use the blocks that were read when the service cannot be reached any more.  The
    plan is in random order, so any beginning of it is a fair sample.
    """
    for part in CRAWLS:
        target, pieces = RAW_DIR / "crawl" / f"{part}.parquet", sorted((RAW_DIR / "crawl" / part).glob("*.parquet"))
        if not target.exists() and pieces:
            pd.concat([pd.read_parquet(path) for path in pieces], ignore_index=True).to_parquet(target)
            print(f"{part}: finished with {len(pieces)} blocks")


def blocks_read() -> dict[str, int]:
    return {part: len(list((RAW_DIR / "crawl" / part).glob("*.parquet"))) for part in CRAWLS}


# ---------------------------------------------------------------------------
# Reading the sources
# ---------------------------------------------------------------------------

def _cached(name: str, make) -> pd.DataFrame:
    """Reading and taking apart a source is slow, so the result is kept."""
    path = RAW_DIR / "read" / f"{name}.parquet"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        make().to_parquet(path)
    return pd.read_parquet(path)


def phishing_rows() -> pd.DataFrame:
    """Dated phishing links of TweetFeed and CERT Polska, earliest copy first."""
    return _cached("phishing", _read_phishing)


def _read_phishing() -> pd.DataFrame:
    frame = pd.concat([_read_tweetfeed(), _read_cert_polska()], ignore_index=True)
    frame = describe_all(frame).sort_values(["date", "url"], kind="stable")
    known = set(pd.read_csv(FILES / "majestic_million.csv", usecols=["Domain"], nrows=100_000)["Domain"])
    # A list entry for the front page of a well-known site is a mistake or a hacked site
    mistaken = (frame["kind"] == "homepage") & frame["domain"].isin(known) & ~frame["shared"]
    return frame[~mistaken].drop_duplicates("key").reset_index(drop=True)


def _read_tweetfeed() -> pd.DataFrame:
    names = ["date", "user", "type", "value", "tags", "post"]
    parts = [pd.read_csv(FILES / "tweetfeed_year.csv", header=None, names=names, dtype=str)]
    with tarfile.open(FILES / "tweetfeed_master.tar.gz") as archive:     # read in memory, nothing is unpacked
        for member in archive:
            if re.search(r"/20\d\d/\d{6}/\d{8}\.csv$", member.name) and member.size:
                parts.append(pd.read_csv(io.BytesIO(archive.extractfile(member).read()), header=None,
                                         names=names, dtype=str, on_bad_lines="skip"))
    frame = pd.concat(parts, ignore_index=True)
    tagged = frame["tags"].fillna("").str.contains("#phishing", case=False)
    frame = frame[tagged & frame["type"].isin(["url", "domain"]) & frame["value"].notna()]
    bare = ~frame["value"].str.contains("://", regex=False)
    # Who posted it and where is personal data and is not kept
    return pd.DataFrame({"url": ("https://" + frame["value"]).where(bare, frame["value"]),
                         "date": frame["date"].str.replace(" ", "T"), "source": "tweetfeed"})


def _read_cert_polska() -> pd.DataFrame:
    listed = pd.read_csv(FILES / "certpl_1.csv", sep="\t", dtype=str)
    now = listed.rename(columns={"AdresDomeny": "host", "DataWpisu": "date"})
    log = pd.read_json(FILES / "certpl_actions_2026.log", lines=True, dtype=str, convert_dates=False)
    log = log.rename(columns={"DomainAddress": "host", "ActionTime": "date"})
    removed = set(listed.loc[listed["DataWykreslenia"].notna(), "AdresDomeny"])
    removed |= set(log.loc[log["ActionType"] == "unblock", "host"])
    frame = pd.concat([now, log[log["ActionType"] == "block"]])[["host", "date"]].dropna()
    frame = frame[~frame["host"].isin(removed)].sort_values("date").drop_duplicates("host")
    return pd.DataFrame({"url": "https://" + frame["host"], "date": frame["date"].str[:19],
                         "source": "cert_polska"})


def phishing_database_rows() -> pd.DataFrame:
    def read() -> pd.DataFrame:
        links = v2._read_phishing_database(v2.RAW_DIR / "phishing_database.tar.gz")
        return describe_all(pd.DataFrame({"url": links, "date": "", "source": "phishing_database"}))
    return _cached("phishing_database", read)


def listed_as_bad() -> set[str]:
    """Registered domains on any list of phishing or fraud: never used as genuine."""
    fraud = [pd.read_csv(FILES / "tw165_a.csv", dtype=str).iloc[:, 1],
             pd.read_csv(FILES / "tw165_b.csv", dtype=str).iloc[:, 1]]
    hosts = pd.concat(fraud).dropna().str.strip().str.split("://").str[-1].str.split("/").str[0]
    names = {v2.registered_domain(host.lower().split(":")[0]) for host in hosts.unique()}
    names |= set(phishing_rows()["domain"])
    if SWITCHES["phishing_database"]["on"]:
        names |= set(phishing_database_rows()["domain"])
    return names


def earlier_domains() -> set[str]:
    """Every registered domain in the data of version 2 and 2.1, used or not."""
    names = v2.earlier_domains()
    names |= {site for groups in (fresh_test_sites.NIGERIAN, fresh_test_sites.OTHER)
              for _, sites in groups.values() for site in sites}
    names |= set(pd.read_parquet(v2.RAW_DIR / "fresh_test.parquet", columns=["domain"])["domain"])

    def read() -> pd.DataFrame:
        links = pd.concat([pd.read_parquet(v2.RAW_DIR / name, columns=["url"])["url"]
                           for name in ("phreshphish.parquet", "common_crawl.parquet")])
        found = links.map(v2.describe_url).dropna().map(lambda item: item[2])
        return pd.DataFrame({"domain": sorted(set(found))})
    return names | set(_cached("earlier", read)["domain"])


def wikidata_rows() -> pd.DataFrame:
    """Official websites.  One row for each registered domain and kind."""
    def read() -> pd.DataFrame:
        text = (FILES / "wikidata_p856.tsv").read_text(encoding="utf-8", errors="replace")
        links = sorted(set(re.findall(r"^<[^>]*>\t<(https?://[^>\s]+)>$", text, re.M)))
        frame = pd.DataFrame({"url": links, "date": "", "source": "wikidata"})
        frame = describe_all(frame.sample(min(400_000, len(frame)), random_state=SEED))
        return frame.drop_duplicates(["domain", "kind"])
    return _cached("wikidata", read)


_WIKI_ROW = re.compile(rb"\(\d+,\d+,'((?:[^'\\]|\\.)*)',(?:'((?:[^'\\]|\\.)*)'|NULL)\)")


def wikipedia_rows() -> pd.DataFrame:
    """Links that articles cite.  At most four for each host and file."""
    def read() -> pd.DataFrame:
        parts = []
        for wiki in WIKIS:
            kept: dict[str, dict[str, str]] = {}
            with gzip.open(FILES / f"wikipedia_{wiki}.sql.gz") as file:
                for line in file:
                    if line.startswith((b"INSERT", b"(")):
                        for index, path in _WIKI_ROW.findall(line):
                            _keep(kept, index, path)
            links = [link for host in kept.values() for link in host.values()]
            parts.append(pd.DataFrame({"url": links, "date": "", "source": "wikipedia", "lang": wiki}))
            print(f"  wikipedia {wiki}: {len(links):,} links", flush=True)
        frame = pd.concat(parts, ignore_index=True).drop_duplicates("url")
        frame = describe_all(frame.sample(min(500_000, len(frame)), random_state=SEED))
        return frame
    return _cached("wikipedia", read)


def _keep(kept: dict, index: bytes, path: bytes) -> None:
    """``https://org.example.www.`` and ``/page`` -> https://www.example.org/page"""
    found = re.fullmatch(r"(https?)://(.*?)\.?(:\d+)?", index.decode("utf-8", "replace"))
    if not found or found[2].startswith(("org.archive.web", "org.toolforge", "org.wmflabs")):
        return
    links = kept.setdefault(found[2], {})
    link = (f"{found[1]}://{'.'.join(reversed(found[2].split('.')))}{found[3] or ''}"
            + re.sub(r"\\(.)", r"\1", path.decode("utf-8", "replace")))
    links[hashlib.md5(link.encode()).hexdigest()] = link
    # Shared files are rare and wanted; the same links are kept whatever the order is
    if len(links) > (400 if on_host(".".join(reversed(found[2].split("."))), FILE_HOSTS) else 4):
        del links[max(links)]


def ending_of(domains: pd.Series) -> pd.Series:
    return domains.str.rsplit(".", n=1).str[-1]


def training_endings() -> tuple[str, ...]:
    """The endings that phishing used most just before VALIDATION_FROM, most used first."""
    rows = phishing_rows()
    rows = rows[(rows["date"] < VALIDATION_FROM) & ~rows["shared"]].sort_values("date").drop_duplicates("domain")
    found = ending_of(rows.loc[rows["date"] >= ENDINGS_FROM, "domain"])
    usual = found.isin(NOT_COUNTED) | (found.str.len().eq(2) & ~found.isin(OPEN_COUNTRY))
    found = found[~usual & found.str.fullmatch("[a-z]+")]
    counts = found.value_counts().rename_axis("ending").reset_index(name="names")
    return tuple(counts.sort_values(["names", "ending"], ascending=[False, True])["ending"].head(len(ENDINGS)))


def crawl_endings() -> None:
    """Blocks of the training crawl for the endings that only training_endings() has."""
    if not allowed("common_crawl", "train"):
        raise SystemExit("Common Crawl is switched off.")
    index, folder = Crawl("train"), RAW_DIR / "crawl" / "train_new_endings"
    folder.mkdir(parents=True, exist_ok=True)
    parts = []
    for ending in [name for name in training_endings() if name not in ENDINGS]:
        blocks = list(index.span(f"{ending},"))
        chosen = random.Random(f"{SEED}:3.1:{ending}").sample(blocks, min(NEW_ENDING_BLOCKS, len(blocks)))
        for number in chosen:
            path = folder / f"{number:07}-{ending}.parquet"
            if not path.exists():
                index.read("same endings", f"{ending},", number).to_parquet(path)
            parts.append(pd.read_parquet(path))
        print(f"  .{ending}: {len(chosen)} of {len(blocks)} blocks", flush=True)
    pd.concat(parts, ignore_index=True).to_parquet(RAW_DIR / "crawl" / "train_new_endings.parquet")


def crawl_rows(part: str) -> pd.DataFrame:
    frame = pd.read_parquet(RAW_DIR / "crawl" / f"{part}.parquet").drop_duplicates("url")
    return describe_all(frame.assign(source="common_crawl"))


# ---------------------------------------------------------------------------
# Splitting
# ---------------------------------------------------------------------------

COLUMNS = ["clean", "label", "set", "domain", "date", "kind", "source", "pool", "key", "site",
           "shared", "scheme", "lang", "url"]
# Parts of the results that are reported separately.  They describe a row and chose none.
TAGS = ["http_page", "login_page", "company_name", "country_ending"]


def add_tags(frame: pd.DataFrame) -> pd.DataFrame:
    """
    ``http_page`` is known only for sources that opened the page.  ``company_name``
    is a plain test for a listed company's name on a site that is not the company's.
    """
    hosts = frame["key"].str.split("/").str[0]
    paths = "/" + frame["key"].str.partition("/")[2]
    opened = frame["source"].isin(["common_crawl", "phreshphish"])
    names, own = _companies()
    letters = hosts.str.translate(str.maketrans("013457", "oleast", "-"))
    named = letters.str.contains("|".join(map(re.escape, names))) & ~hosts.map(lambda host: on_host(host, own))
    return frame.assign(http_page=opened & frame["scheme"].eq("http"),
                        login_page=paths.str.contains(LOGIN_RE), company_name=named.astype(bool),
                        country_ending=frame["domain"].str.rsplit(".", n=1).str[-1].str.fullmatch(r"[a-z]{2}"))


def _companies() -> tuple[list[str], list[str]]:
    listed = json.loads((PROJECT_ROOT / "backend/message_checks/companies.json").read_text(encoding="utf-8"))
    names, own = set(), set()
    for company in listed["companies"]:
        own |= set(company["domains"])
        if not company.get("exact_case"):           # names that are also words
            names |= {re.sub(r"[^a-z0-9]", "", name.lower()) for name in [company["name"], *company.get("also", [])]}
    return sorted(name for name in names if len(name) >= 6), sorted(own)


def listed_sites() -> set[str]:
    """The ordinary sites that were named for earlier tests stay out of everything."""
    return {site.removeprefix("www.") for groups in (v2.ORDINARY_SITES, v2.SPARE_SITES)
            for names in groups.values() for site in names} | {
        site for groups in (fresh_test_sites.NIGERIAN, fresh_test_sites.OTHER)
        for _, names in groups.values() for site in names}


def studied_domains() -> set[str]:
    """Names whose registration was looked up to choose signals: not for any set."""
    path = RAW_DIR / "lookups" / "sample.parquet"
    return set(pd.read_parquet(path, columns=["domain"])["domain"]) if path.exists() else set()


def ordinary_hosting(frame: pd.DataFrame) -> pd.Series:
    """Rows on a site of its own: no shared hosting, shared files or short links."""
    hosts = frame["key"].str.split("/").str[0]
    special = hosts.map(lambda host: on_host(host, FILE_HOSTS) or on_host(host, SHORTENERS))
    return ~frame["shared"] & ~special.astype(bool)


def take(frame: pd.DataFrame, size: int | None = None, cap: int = PHISHING_CAP,
         families: bool = False) -> pd.DataFrame:
    """At most ``cap`` rows for each domain (and each family of names), then ``size`` rows, in a fixed random order."""
    frame = frame.assign(order=("take:" + frame["key"]).map(order_of)).sort_values("order")
    frame = frame[frame.groupby("domain").cumcount() < cap]
    if families:
        frame = frame[frame.groupby(frame["domain"].map(family_of)).cumcount() < FAMILY_CAP]
    return frame.head(size if size is not None else len(frame)).drop(columns="order")


def one_page_each(frame: pd.DataFrame, homepages: float) -> pd.DataFrame:
    """One row for each domain; ``homepages`` is the wanted share of homepages."""
    frame = frame.assign(order=("page:" + frame["key"]).map(order_of)).sort_values("order")
    has_home = set(frame.loc[frame["kind"] == "homepage", "domain"])
    has_path = set(frame.loc[frame["kind"] == "path", "domain"])
    # Few sites have their homepage in the blocks, so those sites supply it first
    wanted, both = int(homepages * frame["domain"].nunique()), sorted(has_home & has_path, key=lambda name: order_of(f"home:{name}"))
    use_home = (has_home - has_path) | set(both[:max(wanted - len(has_home - has_path), 0)])
    right = (frame["kind"] == "homepage") == frame["domain"].isin(use_home)
    return frame[right].drop_duplicates("domain").drop(columns="order")


def half_and_half(frame: pd.DataFrame) -> pd.Series:
    """Weights that give homepages and other pages the same total, for each class."""
    size = frame.groupby(["label", "kind"])["key"].transform("size")
    return frame.groupby("label")["key"].transform("size") / 2 / size


def period_of(date: str) -> str:
    return "test" if date >= TEST_FROM else "validation" if date >= VALIDATION_FROM else "train"


def reserve_test(earlier: set[str], bad: set[str], counts: dict) -> pd.DataFrame:
    """The headline rows and the separate groups of the new test."""
    phishing = phishing_rows()
    off_limits = earlier | studied_domains()
    databank = set(phishing_database_rows()["domain"]) if SWITCHES["phishing_database"]["on"] else set()
    first = phishing.groupby("domain")["date"].transform("min")
    family = phishing["domain"].map(family_of)
    first_family = phishing.groupby(family)["date"].transform("min")
    old = old_rows()
    known = {family_of(name) for name in databank | set(old.loc[old["label"] == 1, "domain"])}
    new = phishing[(first >= TEST_FROM) & (first_family >= TEST_FROM) & ~family.isin(known)
                   & ~phishing["domain"].isin(off_limits | databank)]
    new = new[ordinary_hosting(new)]
    lists = [take(rows, TARGETS["cert_polska"]["test"] if source == "cert_polska" else None, families=True)
             for source, rows in new.groupby("source")]
    headline = [pd.concat(lists).assign(label=1, pool="list")]
    if allowed("common_crawl", "test"):
        crawled = crawl_rows("test")
        genuine = crawled[ordinary_hosting(crawled) & ~crawled["domain"].isin(off_limits | bad)
                          & crawled["pool"].isin(["random", "same endings"])]
        genuine = one_page_each(genuine, 0.5)
        endings = take(genuine[genuine["pool"] == "same endings"], int(TARGETS["crawl"]["test"] * 0.3))
        chance = take(genuine[genuine["pool"] == "random"], TARGETS["crawl"]["test"] - len(endings))
        headline.append(pd.concat([chance, endings]).assign(label=0))
    frame = pd.concat(headline, ignore_index=True).assign(group="headline")
    frame["weight"] = half_and_half(frame)
    groups = _separate_groups(earlier, bad)
    counts["test"] = {"headline": tally(frame), "groups": {
        name: tally(rows) for name, rows in groups.groupby("group")}}
    return pd.concat([frame, groups.assign(weight=1.0)], ignore_index=True)


def _separate_groups(earlier: set[str], bad: set[str]) -> pd.DataFrame:
    """Shared hosting, short links and shared files, where many people share one domain."""
    phishing = phishing_rows()
    recent = phishing[phishing["date"] >= TEST_FROM]
    before = set(phishing.loc[phishing["date"] < TEST_FROM, "site"]) | _earlier_sites()
    bad_sites = set(phishing["site"]) | set(phishing_database_rows()["site"])
    hosts = recent["key"].str.split("/").str[0]
    parts = [take(recent[recent["shared"] & ~recent["site"].isin(before)]
                  .assign(domain=lambda rows: rows["site"]), TARGETS["group"], 2)
             .assign(label=1, group="shared hosting"),
             recent[hosts.map(lambda host: on_host(host, SHORTENERS)).astype(bool)]
             .assign(label=1, group="short links"),
             recent[hosts.map(lambda host: on_host(host, FILE_HOSTS)).astype(bool)]
             .assign(label=1, group="shared files")]
    if allowed("common_crawl", "test"):
        crawled = crawl_rows("test")
        customers = crawled[crawled["shared"] & (crawled["site"] != crawled["domain"])
                            & ~crawled["site"].isin(before | bad_sites)]
        parts.append(take(customers.assign(domain=customers["site"]), TARGETS["group"], 2)
                     .assign(label=0, group="shared hosting"))
        short = crawled[crawled["pool"] == "short links"]
        target = short["redirect"].map(v2.describe_url)
        official = set(wikidata_rows()["domain"]) - bad
        good = target.map(lambda found: found is not None and found[2] in official
                          and customer_site(found[1].split("/")[0], found[2])[1] is False).astype(bool)
        parts.append(take(short[good & (short["kind"] == "path")], TARGETS["group"], TARGETS["group"])
                     .assign(label=0, group="short links"))
    cited = wikipedia_rows()
    hosts = cited["key"].str.split("/").str[0]
    files = cited[hosts.map(lambda host: on_host(host, FILE_HOSTS)).astype(bool) & (cited["kind"] == "path")]
    parts.append(take(files, TARGETS["group"], TARGETS["group"]).assign(label=0, group="shared files"))
    frame = pd.concat(parts, ignore_index=True)
    old_keys = set(phishing_database_rows()["key"]) | set(old_rows()["key"])
    frame = frame[~frame["key"].isin(old_keys)]
    return frame[frame.groupby("key")["label"].transform("nunique") == 1].drop_duplicates("key")


def _earlier_sites() -> set[str]:
    def read() -> pd.DataFrame:
        links = pd.concat([pd.read_parquet(v2.RAW_DIR / name, columns=["url"])["url"]
                           for name in ("phreshphish.parquet", "common_crawl.parquet")])
        return pd.DataFrame({"site": sorted(set(describe_all(links.to_frame())["site"]))})
    return set(_cached("earlier_sites", read)["site"]) | set(phishing_database_rows()["site"])


def old_rows() -> pd.DataFrame:
    """Training and validation of version 2.1, in their old split.  Its test rows are not read."""
    def read() -> pd.DataFrame:
        rows = pd.read_parquet(v2.RAW_DIR / "dataset.parquet", filters=[("set", "in", ["train", "validation"])])
        raw = pd.read_parquet(v2.RAW_DIR / "phreshphish.parquet", columns=["url", "date"]).sort_values("date")
        links = {}
        wanted = set(rows["clean"])
        for url in raw["url"]:
            found = v2.describe_url(url)
            if found and found[0] in wanted:
                links.setdefault(found[0], url)
        rows = rows[["label", "set", "date", "lang", "clean"]].assign(source="phreshphish", pool="old")
        rows["url"], rows["date"] = rows.pop("clean").map(links), rows["date"].astype(str)
        return describe_all(rows).drop_duplicates("key")
    return _cached("old", read)


def build_training(test: pd.DataFrame, bad: set[str], counts: dict) -> pd.DataFrame:
    """Validation and training from everything that the test did not take."""
    old = old_rows() if allowed("phreshphish", "train") else old_rows().head(0)
    old_set = old.drop_duplicates("domain").set_index("domain")["set"]
    headline = test[test["group"] == "headline"]
    never = set(headline["domain"]) | studied_domains() | listed_sites()
    test_families = set(headline.loc[headline["label"] == 1, "domain"].map(family_of))

    phishing = phishing_rows()
    # A family of names belongs to the period in which its first name was listed
    first = phishing.groupby(phishing["domain"].map(family_of))["date"].transform("min")
    # A platform shared by many people has no first day of its own, so it follows the old split
    home = phishing["domain"].map(old_set)
    home = home.where(home.notna(), first.map(period_of).where(~phishing["shared"], "train"))
    phishing = phishing[(home == phishing["date"].map(period_of)) & ~phishing["domain"].isin(never)
                        & ~phishing["domain"].map(family_of).isin(test_families)]
    phishing = phishing.assign(label=1, pool="list", set=home)

    def of(part: str, source: str, kind: str | None = None) -> pd.DataFrame:
        rows = phishing[(phishing["set"] == part) & (phishing["source"] == source)]
        return rows if kind is None else rows[rows["kind"] == kind]

    validation = [old[old["set"] == "validation"], take(of("validation", "tweetfeed"), families=True),
                  take(of("validation", "cert_polska"), TARGETS["cert_polska"]["validation"], families=True)]
    trained = old[(old["set"] == "train") & (old["label"] == 1)]["domain"].map(family_of)
    validation[1:] = [rows[~rows["domain"].map(family_of).isin(set(trained))] for rows in validation[1:]]
    validation.append(_genuine_crawl("validation", never | bad | set(old_set.index), 0.6))
    validation = pd.concat(validation, ignore_index=True).assign(set="validation")

    never |= set(validation["domain"])
    families = set(validation.loc[validation["label"] == 1, "domain"].map(family_of))
    recent = of("train", "tweetfeed", "homepage")
    training = [old[old["set"] == "train"], take(of("train", "tweetfeed", "path"), families=True),
                take(recent[recent["date"] >= "2025"], TARGETS["tweetfeed_homepage"], families=True),
                take(of("train", "cert_polska"), TARGETS["cert_polska"]["train"], families=True)]
    if allowed("phishing_database", "train"):
        checked = set(pd.read_parquet(v2.RAW_DIR / "separate_check.parquet", columns=["domain"])["domain"])
        rows = phishing_database_rows()
        rows = rows[~rows["domain"].isin(checked | set(old_set.index)) & ~rows["domain"].map(family_of).isin(test_families)]
        rows = rows.assign(label=1, pool="list")
        training += [take(rows[rows["kind"] == kind], size, 2, True)
                     for kind, size in TARGETS["phishing_database"].items()]
    training.append(_genuine_crawl("train", never | bad, 0.6, 2))
    for source, kind, rows in (("wikipedia", "path", wikipedia_rows()), ("wikidata", "homepage", wikidata_rows())):
        rows = rows[(rows["kind"] == kind) & ordinary_hosting(rows) & ~rows["domain"].isin(bad)]
        training.append(take(rows.assign(label=0, pool="cited"), TARGETS["wiki"][kind], 1))
        # Genuine login and account pages are rare in a random choice
        logins = rows[rows["clean"].str.split("/", n=3).str[3].fillna("").radd("/").str.contains(LOGIN_RE)]
        training.append(take(logins.assign(label=0, pool="login pages"), TARGETS["login"], 2))
    training = pd.concat(training, ignore_index=True).assign(set="train")
    # Training gives way to every domain and every phishing family that validation or the test has
    training = training[~training["domain"].isin(never) & ~(
        (training["label"] == 1) & training["domain"].map(family_of).isin(families | test_families))]

    frame = pd.concat([validation, training], ignore_index=True)
    frame = frame[~frame["domain"].isin(listed_sites())]
    both = frame.groupby("key")["label"].transform("nunique") > 1
    counts["dropped_conflicting_label"] = int(both.sum())
    frame = frame[~both].drop_duplicates("key").reset_index(drop=True)
    for part in ("train", "validation"):
        rows = frame[frame["set"] == part]
        counts[part] = {**tally(rows), "by_source": {
            source: tally(some) for source, some in rows.groupby("source")}}
    return frame


def replace_same_endings(old: pd.DataFrame, new: pd.DataFrame, endings: tuple[str, ...],
                         never: set[str]) -> pd.DataFrame:
    """
    The first data set with another choice of endings: genuine training rows of the
    pool "same endings" leave when their ending is not in ``endings``, and ``new``
    rows come in by the rules of the first build.  Every other row stays.
    """
    pool = (old["set"] == "train") & (old["pool"] == "same endings") & (old["label"] == 0)
    kept = old[~pool | ending_of(old["domain"]).isin(endings)]
    new = new[ordinary_hosting(new) & ~new["domain"].isin(never | set(old["domain"]))
              & ~new["key"].isin(old["key"]) & ending_of(new["domain"]).isin(set(endings) - set(ENDINGS))]
    chosen = one_page_each(new, 0.6)
    others = new[~new["key"].isin(chosen["key"]) & (new["kind"] == "path")]
    added = take(pd.concat([chosen, take(others, cap=1)]), cap=2).drop_duplicates("key")
    added = add_tags(added.assign(label=0, set="train"))
    return pd.concat([kept, added[list(old.columns)]], ignore_index=True)


def _genuine_crawl(part: str, never: set[str], homepages: float, pages: int = 1) -> pd.DataFrame:
    if not allowed("common_crawl", part):
        return pd.DataFrame(columns=COLUMNS)
    rows = crawl_rows(part)
    rows = rows[ordinary_hosting(rows) & ~rows["domain"].isin(never)]
    chosen = one_page_each(rows, homepages)
    if pages > 1:
        others = rows[~rows["key"].isin(chosen["key"]) & (rows["kind"] == "path")]
        chosen = pd.concat([chosen, take(others, cap=pages - 1)])
    return take(chosen, TARGETS["crawl"][part], pages).assign(label=0)


def tally(rows: pd.DataFrame) -> dict:
    found = {}
    for name, value in (("phishing", 1), ("genuine", 0)):
        part = rows[rows["label"] == value]
        dates = part.loc[part["date"].fillna("") != "", "date"].str[:10]
        found[name] = {"links": len(part), "domains": int(part["domain"].nunique()),
                       "homepages": int((part["kind"] == "homepage").sum()),
                       "with_path": int((part["kind"] == "path").sum()),
                       "dates": f"{dates.min()} to {dates.max()}" if len(dates) else "not dated"}
    return found


def load(part: str) -> pd.DataFrame:
    """Rows for training or for choosing.  The test is never given out here."""
    if part not in ("train", "validation"):
        raise ValueError("Only train and validation can be read. The new test is used once, by its own script.")
    # Version 3.1: the first file (DATASET_30) has training rows chosen with a list from the test period
    return pd.read_parquet(RAW_DIR / DATASET, filters=[("set", "==", part)]).reset_index(drop=True)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def traits(rows: pd.DataFrame) -> pd.DataFrame:
    """
    Simple traits of a link, one column each.  The first block reads the link as the
    source gave it, the second the text that the model gets.
    """
    rest = rows["url"].str.split("://", n=1).str[1]
    clean = rows["clean"].str.removeprefix("https://")
    host = clean.str.split("/").str[0]
    return pd.DataFrame({
        "source link: https": rows["scheme"].eq("https"),
        "source link: www": rest.str.lower().str.startswith("www."),
        "source link: ends with a slash": rest.str.split(r"[?#]", regex=True).str[0].str.endswith("/"),
        "source link: has a query": rest.str.contains("?", regex=False),
        "source link: has a fragment": rest.str.contains("#", regex=False),
        "is a homepage": rows["kind"].eq("homepage"),
        "length": clean.str.len(),
        "length of the site name": host.str.len(),
        "length of the path": clean.str.len() - host.str.len(),
        "dots in the site name": host.str.count(r"\."),
        "hyphens in the site name": host.str.count("-"),
        "digits in the site name": host.str.count(r"\d"),
        "capital letters in the path": clean.str.contains("[A-Z]"),
        "codes such as %20": clean.str.contains("%", regex=False),
        "shared hosting": rows["shared"],
    }).astype(float)


def _auc(labels, values, weights=None) -> float:
    from sklearn.metrics import roc_auc_score
    found = float(roc_auc_score(labels, values, sample_weight=weights))
    return round(max(found, 1 - found), 4)


def _rate_by_group(fit: pd.DataFrame, use: pd.DataFrame, names: list[str]) -> pd.Series:
    """Share of phishing of each combination in ``fit``, given to the rows of ``use``."""
    totals = fit.groupby(names).agg(bad=("w_bad", "sum"), all=("w", "sum"))
    share = (totals["bad"] + 1e-4) / (totals["all"] + 2e-4)
    return use[names].merge(share.rename("share"), left_on=names, right_index=True, how="left")["share"].fillna(0.5)


def _equal_weights(frame: pd.DataFrame) -> pd.Series:
    """In each set both classes and both kinds count the same: homepages meet homepages, paths meet paths."""
    return 1 / frame.groupby(["set", "label", "kind"])["key"].transform("size")


def shortcuts(frame: pd.DataFrame) -> dict:
    """Every simple trait alone: learned on training, measured on validation."""
    table = traits(frame)
    table["ending"] = frame["domain"].str.rsplit(".", n=1).str[-1]
    table["w"] = _equal_weights(frame)
    table["w_bad"] = table["w"] * frame["label"]
    fit, use = table[frame["set"] == "train"], table[frame["set"] == "validation"]
    labels, new = frame.loc[use.index, "label"], ~frame.loc[use.index, "source"].eq("phreshphish")
    new_weights = _equal_weights(frame.loc[use.index][new])
    combined = {"https + www + path together, as the source gave them":
                    ["source link: https", "source link: www", "is a homepage"],
                "ending of the site name": ["ending"]}
    found = {}
    for name in [name for name in table if name not in ("ending", "w", "w_bad")] + list(combined):
        if name in combined:
            values = _rate_by_group(fit, use, combined[name])
            values.index = use.index
        else:
            values = use[name]
        found[name] = {"validation": _auc(labels, values, use["w"]),
                       "new sources only": _auc(labels[new], values[new], new_weights),
                       "model sees it": not name.startswith(("source link", "https +"))}
    return dict(sorted(found.items(), key=lambda item: -item[1]["validation"]))


def sources_apart(frame: pd.DataFrame) -> dict:
    """
    Can a small letter model tell which list a link came from, inside one class and kind?
    1.0 is always, 0.5 is never.  Domains used to learn are not used to measure.
    """
    from sklearn.feature_extraction.text import HashingVectorizer
    from sklearn.linear_model import LogisticRegression

    found = {}
    for name, value, kind in (("phishing", 1, "homepage"), ("phishing", 1, "path"),
                              ("genuine", 0, "homepage"), ("genuine", 0, "path")):
        rows = frame[(frame["set"] == "train") & (frame["label"] == value) & (frame["kind"] == kind)]
        name = f"{name}, {kind}"
        rows = rows.groupby("source").sample(n=8000, replace=True, random_state=SEED).drop_duplicates("key")
        # With the plain name this would be the hash that split the old data
        learn = ("learn:" + rows["domain"]).map(order_of) < "a"
        texts = HashingVectorizer(analyzer="char", ngram_range=(1, 3), n_features=2 ** 16).transform(
            rows["clean"].str.removeprefix("https://"))
        found[name] = {}
        for source in sorted(rows["source"].unique()):
            target = rows["source"].eq(source).to_numpy()
            model = LogisticRegression(max_iter=300, class_weight="balanced").fit(texts[learn.to_numpy()], target[learn])
            found[name][source] = _auc(target[~learn], model.decision_function(texts[~learn.to_numpy()]))
    return found


def leakage(frame: pd.DataFrame, test: pd.DataFrame, earlier: set[str]) -> dict:
    """Overlaps between the sets.  The test is only compared by name; nothing scores it."""
    train, valid = (frame[frame["set"] == part] for part in ("train", "validation"))
    headline, groups = test[test["group"] == "headline"], test[test["group"] != "headline"]
    seen = pd.concat([train, valid])
    # Neighbours of a genuine name such as hotel-1 and hotel-2 are different firms
    families = {name: set(rows.loc[rows["label"] == 1, "domain"].map(family_of))
                for name, rows in (("train", train), ("validation", valid), ("test", headline))}
    return {
        "domains in training and validation": len(set(train["domain"]) & set(valid["domain"])),
        "domains in training and the headline test": len(set(train["domain"]) & set(headline["domain"])),
        "domains in validation and the headline test": len(set(valid["domain"]) & set(headline["domain"])),
        "headline test domains in any earlier data": len(set(headline["domain"]) & earlier),
        "headline test domains on both sides": int((headline.groupby("domain")["label"].nunique() > 1).sum()),
        "names in the registration study and any set":
            len(studied_domains() & (set(seen["domain"]) | set(headline["domain"]))),
        "domains that trained version 2.1 in validation":
            len(set(old_rows().query("set == 'train'")["domain"]) & set(valid["domain"])),
        "same link in the test and in training or validation": len(set(test["key"]) & set(seen["key"])),
        "customer sites of the shared hosting group in training or validation":
            len(set(groups.loc[groups["group"] == "shared hosting", "domain"]) & set(seen["site"])),
        "links with both labels": int((pd.concat([seen, test]).groupby("key")["label"].nunique() > 1).sum()),
        "repeated links": int(seen["key"].duplicated().sum() + test["key"].duplicated().sum()),
        "phishing families in training and validation": len(families["train"] & families["validation"]),
        "phishing families in training and the test": len(families["train"] & families["test"]),
        "phishing families in validation and the test": len(families["validation"] & families["test"]),
        "test rows from Phishing.Database or PhreshPhish":
            int(test["source"].isin(["phishing_database", "phreshphish"]).sum()),
    }


MAY_OVERLAP = ()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while part := file.read(1 << 20):
            digest.update(part)
    return digest.hexdigest()


def build() -> None:
    test_path = RAW_DIR / TEST
    if test_path.exists():
        raise SystemExit(f"{TEST} exists. The new test is reserved once and is not chosen again.")
    counts: dict = {}
    earlier, bad = earlier_domains(), listed_as_bad()
    test = reserve_test(earlier, bad, counts)
    frame = build_training(test, bad, counts)
    test["set"] = "test"
    # A customer site or a file that training already has is not new
    seen = set(frame["key"]) | set(frame["site"])
    known = (test["group"] != "headline") & (test["key"].isin(seen) | (test["shared"] & test["site"].isin(seen)))
    test = test[~known]
    counts["test"]["groups"] = {name: tally(rows) for name, rows in test.groupby("group") if name != "headline"}

    frame, test = add_tags(frame), add_tags(test)
    headline = test[test["group"] == "headline"]
    counts["tags"] = {part: {tag: {"phishing": int(rows.loc[rows["label"] == 1, tag].sum()),
                                   "genuine": int(rows.loc[rows["label"] == 0, tag].sum())} for tag in TAGS}
                      for part, rows in [*frame.groupby("set"), ("headline test", headline)]}
    frame[[*COLUMNS, *TAGS]].to_parquet(RAW_DIR / DATASET_30)
    test[[*COLUMNS, *TAGS, "group", "weight"]].reset_index(drop=True).to_parquet(test_path)
    test_path.chmod(0o444)
    files = sorted(path for path in FILES.iterdir() if path.is_file() and path.suffix != ".part")
    manifest = {
        "built": datetime.now(tz=timezone.utc).date().isoformat(),
        "sources": "data/link_sources_v3.json",
        "switches": SWITCHES, "crawls": CRAWLS,
        "periods": {"validation_from": VALIDATION_FROM, "test_from": TEST_FROM},
        "settings": {"seed": SEED, "phishing_cap": PHISHING_CAP, "family_cap": FAMILY_CAP, "targets": TARGETS,
                     "random_blocks": RANDOM_BLOCKS, "blocks_for_each_ending": ENDING_BLOCKS, "endings": ENDINGS},
        "files": {path.name: {"bytes": path.stat().st_size, "sha256": _sha256(path)} for path in files},
        "crawl_files": {part: _sha256(RAW_DIR / "crawl" / f"{part}.parquet") for part in CRAWLS
                        if (RAW_DIR / "crawl" / f"{part}.parquet").exists()},
        "crawl_blocks_read": blocks_read(),
        "dataset": {"file": DATASET_30, "sha256": _sha256(RAW_DIR / DATASET_30)},
        "test": {"file": TEST, "sha256": _sha256(test_path),
                 "headline": "homepages and pages with a path count half each, for both classes (column weight)"},
        "counts": counts,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(counts, indent=1))


def test_names() -> pd.DataFrame:
    """What the leakage check needs of the sealed rows: names and labels, no text for a model."""
    return pd.read_parquet(RAW_DIR / TEST, columns=["key", "domain", "site", "label", "group", "source"])


def build_31() -> None:
    """Version 3.1: the first data set with training endings from before VALIDATION_FROM."""
    path, first = RAW_DIR / DATASET, json.loads(MANIFEST.read_text(encoding="utf-8"))
    if path.exists():
        raise SystemExit(f"{DATASET} exists already.")
    for name in ("dataset", "test"):
        if _sha256(RAW_DIR / first[name]["file"]) != first[name]["sha256"]:
            raise SystemExit(f"The {name} file of the first build has changed.")
    old = pd.read_parquet(RAW_DIR / DATASET_30)
    names, endings = test_names(), training_endings()
    never = (set(names.loc[names["group"] == "headline", "domain"]) | listed_as_bad()
             | studied_domains() | listed_sites())
    source = RAW_DIR / "crawl" / "train_new_endings.parquet"
    new = describe_all(pd.read_parquet(source).drop_duplicates("url").assign(source="common_crawl"))
    frame = replace_same_endings(old, new, endings, never)
    frame.to_parquet(path)

    def pool(rows: pd.DataFrame) -> pd.DataFrame:
        return rows[(rows["set"] == "train") & (rows["pool"] == "same endings")]

    before, after = pool(old), pool(frame)
    manifest = {
        "built": datetime.now(tz=timezone.utc).date().isoformat(),
        "why": "The first training rows used endings counted on phishing of November and December 2026, "
               "which is the period of the test.",
        "changed": "Only genuine training rows of the pool 'same endings'.",
        "first_build": "data/processed/url_dataset_v3.json",
        "training_endings": {"counted_on": f"phishing first listed from {ENDINGS_FROM} and before {VALIDATION_FROM}",
                             "list": endings, "new": [name for name in endings if name not in ENDINGS],
                             "gone": [name for name in ENDINGS if name not in endings]},
        "crawl_file": {"file": f"crawl/{source.name}", "sha256": _sha256(source),
                       "blocks": len(list((RAW_DIR / "crawl" / "train_new_endings").glob("*.parquet")))},
        "same_endings_rows": {"before": len(before), "removed": int((~before["key"].isin(after["key"])).sum()),
                              "added": int((~after["key"].isin(before["key"])).sum()), "after": len(after)},
        "validation_rows_sha256": {"first": rows_sha256(old[old["set"] == "validation"]),
                                   "now": rows_sha256(frame[frame["set"] == "validation"])},
        "other_training_rows_sha256": {
            "first": rows_sha256(old[(old["set"] == "train") & (old["pool"] != "same endings")]),
            "now": rows_sha256(frame[(frame["set"] == "train") & (frame["pool"] != "same endings")])},
        "dataset": {"file": DATASET, "sha256": _sha256(path)},
        "test": {**first["test"], "note": "The same sealed file as in the first build."},
        "counts": {part: {**tally(rows), "by_source": {name: tally(some) for name, some in rows.groupby("source")}}
                   for part, rows in frame.groupby("set")},
    }
    MANIFEST_31.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({name: manifest[name] for name in manifest if name != "counts"}, indent=1))


def rows_sha256(rows: pd.DataFrame) -> str:
    """Checksum of the rows themselves, in their order and with every column."""
    text = rows.reset_index(drop=True).to_json(orient="split", index=False, date_format="iso")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check() -> None:
    manifest = json.loads(MANIFEST_31.read_text(encoding="utf-8"))
    for name in ("dataset", "test"):
        if _sha256(RAW_DIR / manifest[name]["file"]) != manifest[name]["sha256"]:
            raise SystemExit(f"The {name} file is not the one that was built.")
    frame, test = pd.read_parquet(RAW_DIR / DATASET), test_names()
    overlaps = leakage(frame, test, earlier_domains())
    pool = frame[(frame["set"] == "train") & (frame["pool"] == "same endings")]
    overlaps["training rows of the pool 'same endings' on other endings"] = int(
        (~ending_of(pool["domain"]).isin(training_endings())).sum())
    report = {
        "limit": v2_shortcut_limit(),
        "traits_alone_auc": shortcuts(frame),
        "telling_the_sources_apart_auc": sources_apart(frame),
        "leakage": overlaps,
        "problems": [name for name, count in overlaps.items() if count and name not in MAY_OVERLAP],
    }
    report["traits_over_the_limit"] = [name for name, found in report["traits_alone_auc"].items()
                                       if max(found["validation"], found["new sources only"]) >= report["limit"]]
    SHORTCUTS_31.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=1))
    if report["problems"]:
        raise SystemExit("Leakage: " + "; ".join(report["problems"]))


def v2_shortcut_limit() -> float:
    from scripts.train_xgboost import SHORTCUT_LIMIT
    return SHORTCUT_LIMIT


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build the data for version 3 of the link model.")
    commands = {"download": download, "crawl": crawl, "finish-crawl": finish_crawl, "build": build,
                "crawl-endings": crawl_endings, "build-3.1": build_31, "check": check}
    parser.add_argument("command", choices=commands)
    commands[parser.parse_args().command]()
