"""
scripts/build_url_dataset.py
============================
Builds the URL dataset for the XGBoost model from real, public sources.

    python scripts/build_url_dataset.py download   # the three sources
    python scripts/build_url_dataset.py pages      # 50 ordinary pages
    python scripts/build_url_dataset.py build      # clean, split and count
    python scripts/build_url_dataset.py fresh-pages  # ordinary pages for the test of v2.1
    python scripts/build_url_dataset.py fresh      # rows for the test of v2.1, no download

SAFETY: every URL is handled as text.  Nothing here opens, resolves or looks up
a URL from the data.  The only hosts contacted are the three data providers.

Sources
-------
  PhreshPhish         Phishing and legitimate URLs, July 2024 to December 2025.
                      Used for training, validation and testing.  Only the
                      small columns are read; the page HTML is not downloaded.
  Phishing.Database   Phishing links.  Used only as a separate check.
  Common Crawl        Ordinary web pages, December 2026.  Used only as a
                      separate check, and for one random page of each of the
                      50 sites in ORDINARY_SITES.

Files
-----
  data/raw/url_v2/                 Raw and cleaned URLs.  Never commit these.
  data/processed/url_dataset_v2.json  Sources, dates, checksums and counts.

Cleaning
--------
  * URLs become the text the model sees (helpers.sanitise_url).
  * Two rows are the same URL when they differ only in http/https, "www." or the
    query, because the model does not see the query (see extract_model_features).
  * A URL found with both labels is dropped completely.
  * At most DOMAIN_CAP rows per registered domain and label are kept per set, so
    one large host cannot decide the result.

Split
-----
  A registered domain (public suffix list, ICANN part) belongs to exactly one
  set, chosen by a hash of its name.  The source is also divided by time: its
  test part is newer than its training part.  Our test set takes only the newer
  part, and training and validation only the older part.
"""

import argparse
import bisect
import gzip
import hashlib
import json
import random
import sys
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import fsspec
import pandas as pd
import pyarrow.parquet as pq
import tldextract

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.utils.helpers import extract_hostname, sanitise_url

from scripts import fresh_test_sites

RAW_DIR  = PROJECT_ROOT / "data" / "raw" / "url_v2"
MANIFEST = PROJECT_ROOT / "data" / "processed" / "url_dataset_v2.json"
FRESH_MANIFEST = PROJECT_ROOT / "data" / "processed" / "url_fresh_test_v2.1.json"

SEED = 42

# ── Sources ──────────────────────────────────────────────────────────────────
PHRESH_REPO     = "phreshphish/phreshphish"
PHRESH_REVISION = "eca603e0ecd4f698f8d4d226c088659e72681239"
PHRESH_COLUMNS  = ["url", "label", "date", "lang", "target"]
PHISHDB_URL     = "https://phish.co.za/latest/ALL-phishing-links.tar.gz"
CRAWL           = "CC-MAIN-2026-51"
CRAWL_INDEX     = f"https://data.commoncrawl.org/cc-index/collections/{CRAWL}/indexes/"
CRAWL_BLOCKS    = 400       # random blocks of the URL index, 3,000 captures each

# ── Dataset ──────────────────────────────────────────────────────────────────
SPLIT_SHARES  = (("train", 0.60), ("validation", 0.15), ("test", 0.25))
DOMAIN_CAP    = 100         # rows per registered domain, label and set
EXTERNAL_CAP  = 2           # the same for the separate check
EXTERNAL_SIZE = 20_000      # rows per label in the separate check

# Chosen before any model was trained; the last spare sites were added before any
# model had scored a page of this list.  Their domains are removed from all the
# other data.  The spare sites, in this order, replace sites that have no pages in
# Common Crawl.
ORDINARY_SITES = {
    "Nigerian bank": [
        "gtbank.com", "zenithbank.com", "accessbankplc.com", "ubagroup.com",
        "firstbanknigeria.com", "fcmb.com", "sterling.ng", "unionbankng.com",
        "fidelitybank.ng", "wemabank.com"],
    "Nigerian university": [
        "futminna.edu.ng", "unilag.edu.ng", "ui.edu.ng", "unn.edu.ng", "abu.edu.ng",
        "oauife.edu.ng", "uniben.edu", "covenantuniversity.edu.ng", "lasu.edu.ng",
        "uniport.edu.ng"],
    "Nigerian news": [
        "punchng.com", "vanguardngr.com", "premiumtimesng.com", "guardian.ng",
        "thisdaylive.com", "dailytrust.com", "channelstv.com", "thecable.ng"],
    "Other Nigerian": [
        "jumia.com.ng", "nairaland.com", "cbn.gov.ng", "nimc.gov.ng", "jamb.gov.ng",
        "konga.com"],
    "International news": ["bbc.co.uk", "theguardian.com", "aljazeera.com", "apnews.com"],
    "Other international": [
        "wikipedia.org", "github.com", "stackoverflow.com", "python.org", "mozilla.org",
        "www.gov.uk", "who.int", "mit.edu", "ox.ac.uk", "archive.org", "w3.org", "www.nhs.uk"],
}
SPARE_SITES = {
    "Nigerian bank": ["polarisbanklimited.com", "kuda.com", "providusbank.com", "keystonebankng.com"],
    "Nigerian university": ["unilorin.edu.ng", "buk.edu.ng", "futa.edu.ng", "unijos.edu.ng"],
    "Nigerian news": ["businessday.ng", "tribuneonlineng.com", "thenationonlineng.net",
                      "saharareporters.com", "dailypost.ng", "leadership.ng", "independent.ng",
                      "legit.ng", "nannews.ng"],
    "Other Nigerian": ["nitda.gov.ng", "ncc.gov.ng", "nnpcgroup.com"],
    "International news": ["dw.com", "france24.com", "voanews.com"],
    "Other international": ["nasa.gov", "debian.org", "un.org"],
}

# The packaged copy of the public suffix list: no download, same result each time
_suffixes = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


# ---------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------

def _retry(action, attempts: int = 6):
    """Run a download again after a dropped connection."""
    for attempt in range(1, attempts + 1):
        try:
            return action()
        except Exception as exc:  # noqa: BLE001 - every library has its own network errors
            if attempt == attempts or getattr(exc, "code", None) == 404:
                raise
            print(f"  retry {attempt}: {type(exc).__name__}", flush=True)
            time.sleep(2 ** attempt)


def _get(url: str, start: int | None = None, length: int = 0) -> bytes:
    """Download a file, or ``length`` bytes of it from ``start``."""
    request = urllib.request.Request(url, headers={"User-Agent": "url-dataset-builder"})
    if start is not None:
        request.add_header("Range", f"bytes={start}-{start + length - 1}")

    def read() -> bytes:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.read()

    return _retry(read)


def _piece(name: str, read) -> pd.DataFrame:
    """Download one piece, or take it from an earlier run that was interrupted."""
    path = RAW_DIR / "pieces" / f"{name}.parquet"
    if not path.exists():
        frame = _retry(read)
        path.parent.mkdir(parents=True, exist_ok=True)
        unfinished = path.with_suffix(".tmp")
        frame.to_parquet(unfinished)
        unfinished.replace(path)
        print(f"  {name}: {len(frame):,} rows", flush=True)
    return pd.read_parquet(path)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _record(path: Path, rows: int, **details) -> dict:
    return {
        "file": path.name, "rows": rows, "sha256": _sha256(path),
        "downloaded": datetime.now(tz=timezone.utc).date().isoformat(), **details,
    }


def download_phreshphish() -> dict:
    """Read only the small columns of every file at one fixed revision."""
    listing = json.loads(_get(
        f"https://huggingface.co/api/datasets/{PHRESH_REPO}/tree/{PHRESH_REVISION}/data?limit=1000"))
    names = sorted(Path(item["path"]).name for item in listing if item["type"] == "file")

    def read(name: str) -> pd.DataFrame:
        address = (f"https://huggingface.co/datasets/{PHRESH_REPO}/resolve/"
                   f"{PHRESH_REVISION}/data/{name}")
        with fsspec.open(address, block_size=2 ** 17).open() as file:
            frame = pq.ParquetFile(file).read(columns=PHRESH_COLUMNS).to_pandas()
        return frame.assign(part=name.split("-")[0])

    with ThreadPoolExecutor(6) as pool:
        frame = pd.concat(pool.map(
            lambda name: _piece(f"{PHRESH_REVISION[:8]}-{name.split('.')[0]}", lambda: read(name)),
            names), ignore_index=True)
    path = RAW_DIR / "phreshphish.parquet"
    frame.to_parquet(path)
    return _record(path, len(frame), source=f"https://huggingface.co/datasets/{PHRESH_REPO}",
                   revision=PHRESH_REVISION, licence="CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), for anti-phishing research only",
                   collected=f"{frame['date'].min()} to {frame['date'].max()}")


def download_phishing_database() -> dict:
    path = RAW_DIR / "phishing_database.tar.gz"
    path.write_bytes(_get(PHISHDB_URL))
    return _record(path, len(_read_phishing_database(path)), licence="MIT; some entries may be subject to third-party terms",
                   source="https://github.com/Phishing-Database/Phishing.Database",
                   collected="not stated")


def _read_phishing_database(path: Path) -> list[str]:
    with tarfile.open(path) as archive:       # read in memory, nothing is unpacked
        members = [member for member in archive.getmembers() if member.isfile()]
        text = archive.extractfile(members[0]).read().decode("utf-8", "replace")
    return [line.strip() for line in text.splitlines() if line.strip()]


def download_common_crawl() -> dict:
    """The HTML pages in random blocks of the URL index."""
    index = CrawlIndex()
    chosen = random.Random(SEED).sample(index.lines, CRAWL_BLOCKS)

    def read(number: int) -> pd.DataFrame:
        return pd.DataFrame({"url": index.pages(chosen[number])}, dtype="string")

    with ThreadPoolExecutor(6) as pool:
        frame = pd.concat(pool.map(
            lambda number: _piece(f"{CRAWL}-{SEED}-block{number:03}", lambda: read(number)),
            range(CRAWL_BLOCKS)), ignore_index=True)
    path = RAW_DIR / "common_crawl.parquet"
    frame.to_parquet(path)
    return _record(path, len(frame), source=f"https://commoncrawl.org, {CRAWL}",
                   licence="https://commoncrawl.org/terms-of-use; only counts, scores and site names are published",
                   collected="2026-12-01 to 2026-12-14")


class CrawlIndex:
    """
    Common Crawl's URL index, read in small parts.

    ``cluster.idx`` is a sorted text file (113 MB) with one line per block of
    3,000 captures.  A line holds the first key of its block and where the block
    is.  Keys are reversed host names: ``uk,co,bbc)/news``.
    """

    PART = 2_000_000

    def __init__(self) -> None:
        path = RAW_DIR / "cluster.idx"
        if not path.exists():
            self._download(path)
        self.lines = path.read_text(encoding="utf-8", errors="replace").splitlines()

    def _download(self, path: Path) -> None:
        address = CRAWL_INDEX + "cluster.idx"
        request = urllib.request.Request(address, method="HEAD",
                                         headers={"User-Agent": "url-dataset-builder"})
        size = int(_retry(lambda: urllib.request.urlopen(request, timeout=60))
                   .headers["Content-Length"])

        def read(start: int) -> bytes:
            part = RAW_DIR / "pieces" / f"{CRAWL}-cluster-{start:010}"
            if not part.exists():
                data = _get(address, start, self.PART)
                if len(data) != min(self.PART, size - start):
                    raise ValueError("The server sent an incomplete part of cluster.idx.")
                part.parent.mkdir(parents=True, exist_ok=True)
                part.write_bytes(data)
            return part.read_bytes()

        with ThreadPoolExecutor(6) as pool:
            path.write_bytes(b"".join(pool.map(read, range(0, size, self.PART))))

    def pages(self, line: str, first: str = "", last: str = "~") -> list[str]:
        """HTML pages with status 200 in the block of this line, by key range."""
        _, file, offset, length, _ = line.split("\t")
        block = gzip.decompress(_get(CRAWL_INDEX + file, int(offset), int(length)))
        urls = set()
        for capture in block.decode("utf-8", "replace").splitlines():
            key, _, details = capture.split(" ", 2)
            if first <= key < last:
                details = json.loads(details)
                if details.get("status") == "200" and details.get("mime-detected") == "text/html":
                    urls.add(details["url"])
        return sorted(urls)


def collect_ordinary_pages() -> None:
    """One random page of every ordinary site, from the crawl's index server."""
    path = RAW_DIR / "ordinary_pages.csv"
    if not path.exists():
        pd.DataFrame(_choose_ordinary_pages()).to_csv(path, index=False)
    rows = pd.read_csv(path)
    manifest = _load_manifest()
    manifest["ordinary_pages"] = _record(path, len(rows), source=f"Common Crawl index, {CRAWL}",
                                         sites=rows["site"].tolist())
    _save_manifest(manifest)


def _choose_ordinary_pages() -> list[dict]:
    index = CrawlIndex()

    def choose(group: str) -> list[dict]:
        rows, spares = [], list(SPARE_SITES[group])
        for site in ORDINARY_SITES[group]:
            while (url := _random_page(index, site)) is None:
                print(f"  {site}: no pages in {CRAWL}, using a spare site", flush=True)
                site = spares.pop(0)
            rows.append({"group": group, "site": site, "url": url})
            print(f"  {site}: {url}", flush=True)
        return rows

    with ThreadPoolExecutor(len(ORDINARY_SITES)) as pool:
        return [row for rows in pool.map(choose, ORDINARY_SITES) for row in rows]


def _random_page(index: CrawlIndex, site: str) -> str | None:
    """A random page of the site and its subdomains, or None if none is found."""
    chance = random.Random(f"{SEED}:{site}")
    key = ",".join(reversed(site.removeprefix("www.").split(".")))
    # "com,site)" is the site, "com,site," its subdomains, "com,site-" another site.
    # www.gov.uk and www.nhs.uk are registered names, so only they are meant.
    first, last = f"{key})", f"{key}*" if site.startswith("www.") else f"{key}-"
    # The site can begin inside the block before the first line with its key
    start = max(bisect.bisect_left(index.lines, first) - 1, 0)
    lines = index.lines[start:bisect.bisect_left(index.lines, last)]
    for line in chance.sample(lines, min(len(lines), 12)):
        if urls := index.pages(line, first, last):
            return chance.choice(urls)
    return None


# ---------------------------------------------------------------------------
# Cleaning and splitting
# ---------------------------------------------------------------------------

def registered_domain(host: str) -> str:
    """
    ``shop.example.co.uk`` -> ``example.co.uk``; an address stays as it is.

    Blogger uses one name under dozens of endings (blogspot.hu, blogspot.kr), so
    all of them count as one domain.
    """
    found = _suffixes.extract_str(host)
    if found.domain == "blogspot":
        return "blogspot.com"
    return f"{found.domain}.{found.suffix}" if found.domain and found.suffix else host


def describe_url(url: str) -> tuple[str, str, str] | None:
    """Return (text the model sees, key for duplicates, registered domain)."""
    if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
        return None
    try:
        clean = sanitise_url(url)
        host = extract_hostname(clean)
    except ValueError:
        return None
    key = clean.split("://", 1)[1].split("?", 1)[0].rstrip("/").removeprefix("www.")
    return clean, key, registered_domain(host)


def set_of_domain(domain: str) -> str:
    """The same domain always gets the same set."""
    position = int(hashlib.sha256(f"{SEED}:{domain}".encode()).hexdigest()[:12], 16) / 16 ** 12
    for name, share in SPLIT_SHARES:
        if position < share:
            return name
        position -= share
    return SPLIT_SHARES[-1][0]


def clean_rows(frame: pd.DataFrame, counts: dict) -> pd.DataFrame:
    """Add clean, key and domain; drop unusable, conflicting and repeated URLs."""
    counts["rows"] = _by_label(frame)
    described = frame["url"].map(describe_url)
    frame = frame[described.notna()].copy()
    frame[["clean", "key", "domain"]] = pd.DataFrame(
        described[described.notna()].tolist(), index=frame.index)
    counts["usable_url"] = _by_label(frame)

    conflicting = frame.groupby("key")["label"].transform("nunique") > 1
    counts["dropped_conflicting_label"] = _by_label(frame[conflicting])
    frame = frame[~conflicting]

    unique = frame.drop_duplicates("key")
    counts["dropped_duplicate"] = _by_label(frame[~frame.index.isin(unique.index)])
    counts["unique"] = _by_label(unique)
    return unique


def drop_ordinary_sites(frame: pd.DataFrame, counts: dict) -> pd.DataFrame:
    sites = {site for groups in (ORDINARY_SITES, SPARE_SITES)
             for names in groups.values() for site in names}
    ordinary = frame["domain"].isin(sites)
    counts["dropped_ordinary_site"] = _by_label(frame[ordinary])
    return frame[~ordinary].copy()


def cap_domains(frame: pd.DataFrame, cap: int, groups: list[str]) -> pd.DataFrame:
    """Keep at most ``cap`` random rows of each group."""
    shuffled = frame.sample(frac=1, random_state=SEED)
    return shuffled[shuffled.groupby(groups).cumcount() < cap]


def _by_label(frame: pd.DataFrame) -> dict:
    return {"phishing": int((frame["label"] == 1).sum()),
            "legitimate": int((frame["label"] == 0).sum())}


def build_main(counts: dict) -> pd.DataFrame:
    """Training, validation and test rows from PhreshPhish."""
    frame = pd.read_parquet(RAW_DIR / "phreshphish.parquet")
    frame["label"] = frame["label"].map({"phish": 1, "benign": 0})
    if frame["label"].isna().any():
        raise ValueError("PhreshPhish contains an unknown label.")
    # Oldest first, so the earliest copy of a repeated URL is the one kept
    frame = frame.sort_values(["date", "url"], kind="stable").reset_index(drop=True)
    frame = clean_rows(frame, counts)

    frame = drop_ordinary_sites(frame, counts)
    frame["set"] = frame["domain"].map(set_of_domain)
    newer = frame["part"] == "test"
    in_period = newer == (frame["set"] == "test")
    counts["dropped_wrong_period_for_its_set"] = _by_label(frame[~in_period])
    frame = frame[in_period]
    counts["before_domain_cap"] = {
        name: _by_label(rows) for name, rows in frame.groupby("set")}
    frame = cap_domains(frame, DOMAIN_CAP, ["set", "domain", "label"])
    counts["final"] = {
        name: {**_by_label(rows), "domains": int(rows["domain"].nunique()),
               "dates": f"{rows['date'].min()} to {rows['date'].max()}"}
        for name, rows in frame.groupby("set")}
    return frame.reset_index(drop=True)


def build_external(main_domains: set[str], main_keys: set[str], counts: dict) -> pd.DataFrame:
    """Separate check: other sources, without any domain found in PhreshPhish."""
    phishing = pd.DataFrame(
        {"url": _read_phishing_database(RAW_DIR / "phishing_database.tar.gz"), "label": 1})
    crawl = pd.read_parquet(RAW_DIR / "common_crawl.parquet", columns=["url"]).assign(label=0)
    frame = clean_rows(pd.concat([phishing, crawl], ignore_index=True), counts)

    frame = drop_ordinary_sites(frame, counts)
    seen = frame["domain"].isin(main_domains) | frame["key"].isin(main_keys)
    counts["dropped_domain_in_main_source"] = _by_label(frame[seen])
    frame = cap_domains(frame[~seen], EXTERNAL_CAP, ["domain", "label"])
    counts["after_domain_cap"] = _by_label(frame)
    frame = pd.concat([
        rows.sample(min(EXTERNAL_SIZE, len(rows)), random_state=SEED)
        for _, rows in frame.groupby("label")])
    counts["final"] = {**_by_label(frame), "domains": int(frame["domain"].nunique())}
    return frame.reset_index(drop=True)


# ---------------------------------------------------------------------------
# Fresh test of model v2.1
# ---------------------------------------------------------------------------

def earlier_domains() -> set[str]:
    """Every domain in training, validation or an earlier test."""
    domains = {site for groups in (ORDINARY_SITES, SPARE_SITES)
               for names in groups.values() for site in names}
    for name in ("dataset.parquet", "separate_check.parquet"):
        domains |= set(pd.read_parquet(RAW_DIR / name, columns=["domain"])["domain"])
    return domains


def build_fresh_rows(counts: dict) -> pd.DataFrame:
    """
    Unused rows of the newer part of PhreshPhish, on domains never used before.

    They were left out of the first dataset because the hash of their domain
    belongs to training or validation, which take only the older part.
    """
    frame = pd.read_parquet(RAW_DIR / "phreshphish.parquet")
    frame["label"] = frame["label"].map({"phish": 1, "benign": 0})
    frame = frame.sort_values(["date", "url"], kind="stable").reset_index(drop=True)
    frame = clean_rows(frame, counts)
    listed = {site for groups in (fresh_test_sites.NIGERIAN, fresh_test_sites.OTHER)
              for _, names in groups.values() for site in names}
    frame = frame[(frame["part"] == "test") & ~frame["domain"].isin(earlier_domains() | listed)]
    counts["unused"] = _by_label(frame)
    frame = cap_domains(frame, DOMAIN_CAP, ["domain", "label"])
    counts["final"] = {**_by_label(frame), "domains": int(frame["domain"].nunique()),
                       "dates": f"{frame['date'].min()} to {frame['date'].max()}"}
    return frame.reset_index(drop=True)


def fresh() -> None:
    counts: dict = {}
    frame = build_fresh_rows(counts)
    path = RAW_DIR / "fresh_test.parquet"
    frame[["clean", "key", "domain", "label", "date"]].to_parquet(path)
    manifest = _load_manifest(FRESH_MANIFEST)
    manifest["rows"] = {"source": f"https://huggingface.co/datasets/{PHRESH_REPO}",
                        "revision": PHRESH_REVISION, "sha256": _sha256(path), "counts": counts}
    _save_manifest(manifest, FRESH_MANIFEST)
    print(json.dumps(counts, indent=2))


def collect_fresh_pages() -> None:
    """One random page of every new ordinary site."""
    path = RAW_DIR / "fresh_pages.csv"
    if not path.exists():
        index, earlier = CrawlIndex(), earlier_domains()
        groups = [(region, group, wanted, names)
                  for region, listed in (("Nigerian", fresh_test_sites.NIGERIAN),
                                         ("Other", fresh_test_sites.OTHER))
                  for group, (wanted, names) in listed.items()]

        def choose(item: tuple) -> list[dict]:
            region, group, wanted, names = item
            rows = []
            for site in names:
                if len(rows) < wanted and site not in earlier and (url := _random_page(index, site)):
                    rows.append({"region": region, "group": group, "site": site, "url": url})
            print(f"  {group}: {len(rows)} of {wanted}", flush=True)
            return rows

        with ThreadPoolExecutor(6) as pool:
            chosen = [row for rows in pool.map(choose, groups) for row in rows]
        pd.DataFrame(chosen).to_csv(path, index=False)
    rows = pd.read_csv(path)
    manifest = _load_manifest(FRESH_MANIFEST)
    manifest["pages"] = _record(
        path, len(rows), source=f"Common Crawl index, {CRAWL}",
        licence="https://commoncrawl.org/terms-of-use; only scores and site names are published",
        sites={region: part["site"].tolist() for region, part in rows.groupby("region")})
    _save_manifest(manifest, FRESH_MANIFEST)
    print({region: len(names) for region, names in manifest["pages"]["sites"].items()})


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def _load_manifest(path: Path | None = None) -> dict:
    path = path or MANIFEST
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _save_manifest(manifest: dict, path: Path | None = None) -> None:
    (path or MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def download() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    manifest = _load_manifest()
    manifest["sources"] = {
        "phreshphish": download_phreshphish(),
        "phishing_database": download_phishing_database(),
        "common_crawl": download_common_crawl(),
    }
    _save_manifest(manifest)
    print(json.dumps(manifest["sources"], indent=2))


def build() -> None:
    manifest = _load_manifest()
    for source in manifest["sources"].values():
        if _sha256(RAW_DIR / source["file"]) != source["sha256"]:
            raise ValueError(f"{source['file']} has changed since it was downloaded.")

    counts: dict = {"main": {}, "separate_check": {}}
    main = build_main(counts["main"])
    # Every domain of the source counts, also those not used in any set
    everything = pd.read_parquet(RAW_DIR / "phreshphish.parquet", columns=["url"])["url"]
    described = everything.map(describe_url).dropna()
    external = build_external({item[2] for item in described}, {item[1] for item in described},
                              counts["separate_check"])

    columns = ["clean", "key", "domain", "label"]
    main[[*columns, "set", "date", "lang", "target"]].to_parquet(RAW_DIR / "dataset.parquet")
    external[columns].to_parquet(RAW_DIR / "separate_check.parquet")

    manifest["settings"] = {
        "seed": SEED, "split_shares": dict(SPLIT_SHARES), "domain_cap": DOMAIN_CAP,
        "separate_check_domain_cap": EXTERNAL_CAP,
        "separate_check_rows_per_label": EXTERNAL_SIZE,
        "tldextract": tldextract.__version__,
    }
    manifest["counts"] = counts
    _save_manifest(manifest)
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build the URL dataset.")
    commands = {"download": download, "pages": collect_ordinary_pages, "build": build,
                "fresh-pages": collect_fresh_pages, "fresh": fresh}
    parser.add_argument("command", choices=commands)
    commands[parser.parse_args().command]()
