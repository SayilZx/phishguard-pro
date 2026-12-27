"""
scripts/build_name_sets.py
==========================
Two sets of names for rule e of data/processed/url_test_plan_everyday.json, and a smaller
pair for tuning.  It was added to this folder only when the lookalike rule was
finished, because whoever wrote that rule was not to know how the sealed set was made.

    python scripts/build_name_sets.py

Everything is text.  No name that is made here is ever opened or looked up.

Clear lookalikes: made from distinctive names of companies in both lists (6 to 18 letters,
not marked as an ordinary word, not in the computer's word list).  Six kinds, equally many:
  digit     one or two letters written as a digit: micros0ft
  pair      rn for m, vv for w: rnicrosoft
  slip      one letter twice, missing, or swapped with its neighbour
  foreign   one to three letters of another alphabet, written as xn--
  pressed   the name and a pressing word, joined or with a hyphen
  front     an address of the company in front of a made-up site
Endings are mixed and a third has a path.  A name is dropped if its registered domain is in
Wikidata, Wikipedia, Majestic, any crawl row or a company list.  A slip is dropped as well
if some known site has that spelling under another ending: then it is no clear imitation.

Genuine similar names: homepages in Wikidata whose name contains a company name of 5
letters or more, or is close to one (one letter for names of 5 or 6, two for longer ones).
Left out: addresses of listed companies, the exact company name with another ending (often
its own national site), sites that Wikidata gives to the company itself, sites on any list
of phishing, and sites that a model was trained, chosen or tested on.

Companies (for lookalikes) and sites (for similar names) are divided between the sealed
set and the one for tuning by a hash of their name.
"""

import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import idna

from scripts import build_everyday_data as everyday
from scripts import build_url_dataset_v3 as v3
from scripts.company_evidence import ask, letters

v2, RAW_DIR = v3.v2, everyday.RAW_DIR
SEED = "everyday names"
MADE, SIMILAR, SHARE_FOR_TUNING = 1020, 2000, 0.3
PER_NAME = 12                               # similar names for one company name
WORDS = {word.strip().lower() for word in open("/usr/share/dict/words", encoding="utf-8")}
ENDINGS = ("com com com com net org co info online site shop store xyz top live app click pro "
           "io me us co.uk com.ng ng de in ru cc support help").split()
PRESSING = ("login signin secure security verify verification account accounts update confirm billing "
            "support alert unlock recovery payment refund auth customer service helpdesk").split()
PATHS = ("login", "signin", "account/verify", "secure/login.php", "update", "verify.html", "en/account",
         "index.php", "customer/confirm", "payment", "auth/session", "track/parcel", "invoice", "webapps/home")
SITE_WORDS = ("cloud data web net site page team host mail zone care hub info desk plus link point store "
              "check portal access center").split()
DIGITS = {"o": "0", "l": "1", "i": "1", "e": "3", "s": "5", "a": "4", "t": "7", "b": "8"}
FOREIGN = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "y": "у", "i": "і", "s": "ѕ", "j": "ј",
           "u": "υ", "n": "ո", "h": "һ", "d": "ԁ", "g": "ɡ", "k": "к", "v": "ν", "l": "ӏ", "w": "ԝ", "q": "ԛ"}
KINDS = ("digit", "pair", "slip", "foreign", "pressed", "front")


def companies() -> list[dict]:
    paths = ("backend/message_checks/companies.json", "backend/link_rules/companies_more.json")
    return [company for path in paths
            for company in json.loads((PROJECT_ROOT / path).read_text(encoding="utf-8"))["companies"]]


def for_tuning(text: str) -> bool:
    return int(v3.order_of(f"{SEED}:{text}")[:8], 16) / 16 ** 8 < SHARE_FOR_TUNING


# ---------------------------------------------------------------------------
# Clear lookalikes
# ---------------------------------------------------------------------------

def imitation(kind: str, name: str, address: str, chance: random.Random) -> str | None:
    """The site name (without an ending, except for ``front``), or None if this kind does not fit the name."""
    if kind == "digit":
        places = [at for at, letter in enumerate(name) if letter in DIGITS]
        chosen = chance.sample(places, min(len(places), chance.choice((1, 1, 2))))
        return "".join(DIGITS[letter] if at in chosen else letter for at, letter in enumerate(name)) if chosen else None
    if kind == "pair":
        places = [at for at, letter in enumerate(name) if letter in "mw"]
        if not places:
            return None
        at = chance.choice(places)
        return name[:at] + {"m": "rn", "w": "vv"}[name[at]] + name[at + 1:]
    if kind == "slip":
        at, how = chance.randrange(1, len(name) - 1), chance.choice(("twice", "missing", "swapped"))
        if how == "twice":
            return name[:at] + name[at] + name[at:]
        if how == "missing":
            return name[:at] + name[at + 1:]
        return name[:at] + name[at + 1] + name[at] + name[at + 2:]
    if kind == "foreign":
        places = [at for at, letter in enumerate(name) if letter in FOREIGN]
        chosen = chance.sample(places, min(len(places), chance.choice((1, 2, 3))))
        text = "".join(FOREIGN[letter] if at in chosen else letter for at, letter in enumerate(name))
        try:
            return idna.encode(text).decode() if chosen else None
        except idna.IDNAError:
            return None
    if kind == "pressed":
        word, joint = chance.choice(PRESSING), chance.choice(("", "-", "-"))
        return joint.join((name, word) if chance.random() < 0.65 else (word, name))
    site = chance.choice(("", "-")).join(chance.sample(SITE_WORDS, 2)) + chance.choice(("", str(chance.randrange(10, 999))))
    return f"{address}.{site}"


def lookalikes(known: set[str], labels: set[str], tuning: bool, size: int) -> pd.DataFrame:
    chance = random.Random(f"{SEED}:{tuning}")
    names = {}
    for company in companies():
        if company.get("exact_case") or not company["domains"]:
            continue
        for name in {letters(name.removesuffix(".com")) for name in (company["name"], *company.get("also", []))}:
            if re.fullmatch("[a-z]{6,18}", name) and name not in WORDS and for_tuning(company["name"]) == tuning:
                names.setdefault(name, (company["name"], sorted(company["domains"])))
    rows, seen = [], set()
    for kind in KINDS:
        found, tries = 0, 0
        while found < size // len(KINDS) and tries < 200_000:
            tries += 1
            name = chance.choice(sorted(names))
            company, domains = names[name]
            label = imitation(kind, name, chance.choice(domains), chance)
            if label is None or label == name:
                continue
            host = f"{label}.{chance.choice(ENDINGS)}"
            domain = v2.registered_domain(host)
            spelled = domain.partition(".")[0]
            if domain in known or domain in seen or (kind == "slip" and (spelled in labels or spelled in WORDS)):
                continue
            seen.add(domain)
            path = "/" + chance.choice(PATHS) if chance.random() < 1 / 3 else ""
            rows.append({"clean": f"https://{host}{path}", "domain": domain, "group": kind, "company": company,
                         "kind": "path" if path else "homepage"})
            found += 1
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# Genuine similar names
# ---------------------------------------------------------------------------

def distance(one: str, two: str) -> int:
    """How many letters have to be added, removed or changed."""
    row = list(range(len(two) + 1))
    for at, letter in enumerate(one, 1):
        before, row[0] = row[0], at
        for other, right in enumerate(two, 1):
            before, row[other] = row[other], min(row[other] + 1, row[other - 1] + 1, before + (letter != right))
    return row[-1]


def similar(used: set[str], bad: set[str]) -> pd.DataFrame:
    """Every similar name with the company name it resembles, before any is chosen."""
    listed = {domain for company in companies() for domain in [*company["domains"], *company.get("unconfirmed", [])]}
    names = {}
    for company in companies():
        for name in {letters(name.removesuffix(".com")) for name in (company["name"], *company.get("also", []))}:
            if re.fullmatch("[a-z]{5,18}", name):
                names.setdefault(name, company["name"])
    sites = everyday.wikidata_sites()
    home = sites["url"].str.fullmatch(r"https?://[^/?#]+/?")
    own = sites["host"].str.removeprefix("www.") == sites["domain"]
    sites = sites[home & own & ~sites["domain"].isin(listed | used | bad)].drop_duplicates("domain")
    sites = sites[~sites["domain"].isin(v3.PLATFORM_DOMAINS)]
    sites["label"] = sites["domain"].str.partition(".")[0].str.replace("-", "")
    sites = sites[sites["label"].str.fullmatch("[a-z0-9]{4,30}") & ~sites["label"].isin(names)].reset_index(drop=True)
    letters_in = np.stack([sites["label"].str.count(letter).to_numpy(np.int8) for letter in "abcdefghijklmnopqrstuvwxyz"], 1)
    size, labels, found = sites["label"].str.len().to_numpy(), sites["label"].tolist(), []
    for name, company in names.items():
        allowed = 1 if len(name) < 7 else 2
        count = np.array([name.count(letter) for letter in "abcdefghijklmnopqrstuvwxyz"], np.int8)
        near = np.flatnonzero((np.abs(size - len(name)) <= allowed)
                              & (np.abs(letters_in - count).sum(1, dtype=np.int16) <= 2 * allowed))
        found += [(at, company, name, "near") for at in near if distance(labels[at], name) <= allowed]
    pattern = re.compile("(?=(" + "|".join(sorted(names, key=len, reverse=True)) + "))")
    for at, label in enumerate(labels):
        for name in set(pattern.findall(label)):
            found.append((at, names[name], name, "contains"))
    frame = pd.DataFrame(found, columns=["at", "company", "name", "group"]).drop_duplicates("at")
    return frame.join(sites[["entity", "domain"]], on="at").drop(columns="at")


def owned(frame: pd.DataFrame) -> pd.Series:
    """True where Wikidata names the company as owner, parent, operator, maker or developer of the site's entity."""
    entities, owners = sorted(set(frame["entity"])), {}
    for start in range(0, len(entities), 300):
        wanted = " ".join(f"wd:{entity}" for entity in entities[start:start + 300])
        for row in ask(f"""SELECT ?i ?label WHERE {{ VALUES ?i {{ {wanted} }}
                ?i wdt:P127|wdt:P749|wdt:P137|wdt:P178|wdt:P176|wdt:P112|wdt:P361 ?o .
                ?o rdfs:label ?label FILTER(lang(?label) = "en") }}"""):
            owners.setdefault(row["i"].rsplit("/", 1)[1], set()).add(letters(row["label"]))
    return pd.Series([any(name in owner for owner in owners.get(entity, ()))
                      for entity, name in zip(frame["entity"], frame["name"])], index=frame.index)


def choose_similar(frame: pd.DataFrame, size: int) -> pd.DataFrame:
    """Half of each group if there are enough, and few for one company name."""
    frame = frame.assign(order=[v3.order_of(f"{SEED}:{domain}") for domain in frame["domain"]]).sort_values("order")
    frame = frame[frame.groupby(["name", "group"]).cumcount() < PER_NAME]
    half = frame.groupby("group").head(size // 2)
    rest = frame[~frame["domain"].isin(half["domain"])].head(size - len(half))
    rows = pd.concat([half, rest])
    return rows.assign(clean="https://" + rows["domain"], kind="homepage")[["clean", "domain", "group", "company", "kind"]]


def main() -> None:
    targets = {name: RAW_DIR / f"{name}.parquet" for name in
               ("SEALED_lookalikes", "SEALED_similar_names", "dev_lookalikes", "dev_similar_names")}
    for path in targets.values():
        if path.exists():
            raise SystemExit(f"{path.name} exists already.")
    listed = {domain for company in companies() for domain in [*company["domains"], *company.get("unconfirmed", [])]}
    rows = everyday.earlier()
    famous = everyday.known_sites()
    crawled = set(everyday.crawl_rows("test")["domain"])
    known = famous | rows["domains"] | crawled | listed
    labels = {domain.partition(".")[0] for domain in known}
    used = v3.earlier_domains() | set(v3.test_names()["domain"]) | v3.studied_domains() | v3.listed_sites()
    for name in (v3.DATASET_30, v3.DATASET):
        used |= set(pd.read_parquet(v3.RAW_DIR / name, columns=["domain"])["domain"])
    bad = v3.listed_as_bad()
    names = similar(used, bad)
    before = len(names)
    names = names[~owned(names)]
    tuning = names["domain"].map(for_tuning)
    sets = {"SEALED_lookalikes": lookalikes(known, labels, False, MADE),
            "dev_lookalikes": lookalikes(known, labels, True, 480),
            "SEALED_similar_names": choose_similar(names[~tuning], SIMILAR),
            "dev_similar_names": choose_similar(names[tuning], SIMILAR)}
    print(f"similar names found: {before}, of the company itself: {before - len(names)}")
    for name, frame in sets.items():
        frame.reset_index(drop=True).to_parquet(targets[name])
        if name.startswith("SEALED"):
            targets[name].chmod(0o444)
        print(name, len(frame), dict(Counter(frame["group"])), f"{frame['company'].nunique()} companies",
              dict(Counter(frame["kind"])), v3._sha256(targets[name]))


if __name__ == "__main__":
    main()
