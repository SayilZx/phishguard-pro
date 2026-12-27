"""
scripts/study_url_mistakes.py
=============================
Groups the mistakes of URL model 2.1 in plain words.

    python scripts/study_url_mistakes.py

Reads the training and validation rows only; test rows are never loaded.  The
rows are scored exactly as the app scores a link.  The honest rates are those of
the validation set, because the model was fitted on the training rows.  They are
still a little kind: the cut-offs were chosen on the same validation rows.

Two kinds of mistake, each at both levels of the app:

    missed         phishing that is not MEDIUM_RISK or higher / not HIGH_RISK
    wrongly flagged   genuine links that are MEDIUM_RISK or higher / HIGH_RISK

A link can be in several groups, so the groups do not add up to 100%.  "main
reason" puts every mistake into exactly one.

Writes data/processed/url_weak_points_v2.1.json: counts and site names, no links.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.feature_extractor import FEATURE_NAMES
from backend.url_extractor.link_signals import owners, read_link, signal_features
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM, load_cutoffs, model_checksum
from scripts.url_metrics import feature_frame

DATASET = PROJECT_ROOT / "data" / "raw" / "url_v2" / "dataset.parquet"
MODEL   = PROJECT_ROOT / "models" / "xgboost_url_classifier.json"
OUTPUT  = PROJECT_ROOT / "data" / "processed" / "url_weak_points_v2.1.json"
EXAMPLES = 6

# Endings that are cheap to register and rare among genuine links, from general knowledge
CHEAP_ENDINGS = frozenset("""
    top xyz shop icu cyou click buzz cfd sbs vip best bond lol site online store live club link info
    help digital pro life world space website fun work cc cn ru tk ml ga cf gq pw su mom rest quest
    beauty hair skin monster autos boats homes one asia today support wang win bid loan men ink
""".split())
COMMON_ENDINGS = frozenset("com org net edu gov mil int".split())
LOGIN_WORDS_RE = re.compile(r"log-?in|sign-?in|account|verif|secur|auth|passw|update|confirm|bank", re.I)
SCAM_CALL_RE = re.compile(r"robinhood|coinbase|customer-?(?:service|support|care)|speak-?to|phone-?number", re.I)


def app_scores(urls: pd.Series) -> np.ndarray:
    """The score the app gives for every link."""
    model, cutoffs = xgb.Booster(), load_cutoffs(MODEL)
    model.load_model(str(MODEL))
    raw = model.predict(xgb.DMatrix(feature_frame(urls), feature_names=FEATURE_NAMES))
    return np.array([cutoffs.convert(float(value)) for value in raw])


def load_rows() -> pd.DataFrame:
    """Training and validation rows with the score the app would give."""
    rows = pd.read_parquet(DATASET, filters=[("set", "in", ["train", "validation"])])
    if set(rows["set"]) - {"train", "validation"}:
        raise ValueError("Only training and validation rows may be studied.")
    rows["score"] = app_scores(rows["clean"])
    return rows.reset_index(drop=True)


def _target_in_address(row) -> bool:
    """The company that the page imitates, as the source names it, can be read in the site name."""
    words = re.findall(r"[a-z]{4,}", str(row.target or "").lower())
    words = [word for word in words if word not in ("other", "bank", "union", "credit", "unknown", "company")]
    return any(word in row.host for word in words)


def groups(rows: pd.DataFrame) -> pd.DataFrame:
    """One yes/no column per group.  The column names are the words for the report."""
    parts = [read_link(url) for url in rows["clean"]]
    signs = pd.DataFrame([signal_features(url) for url in rows["clean"]], index=rows.index)
    rows["host"] = [part.host for part in parts]
    path = pd.Series([part.path.strip("/") for part in parts], index=rows.index)
    ending = rows["host"].str.rsplit(".", n=1).str[-1]
    is_ip = signs["ip_address"] == 1
    place = {kind.removeprefix("platform_"): signs[kind] == 1 for kind in signs if kind.startswith("platform_")}
    copies = [name for name in signs if name.startswith("lookalike_") and name != "lookalike_path"]
    names = signs["names_in_front"]

    return pd.DataFrame({
        "homepage (no path)": path == "",
        "deep page (a path)": path != "",
        "short path (up to 10 characters)": path.str.len().between(1, 10),
        "long path (over 60 characters)": path.str.len() > 60,
        "http": rows["clean"].str.startswith("http://"),
        "starts with www": rows["host"].str.startswith("www."),
        "https without www": rows["clean"].str.startswith("https") & ~rows["host"].str.startswith("www."),
        "link had a query": rows["clean"].str.contains("?", regex=False),
        "short link": place["short"],
        "page anyone can make (site builder)": place["builder"],
        "page anyone can make (cloud hosting, public file network)": place["cloud"] | place["ipfs"],
        "shared file or form": place["file"] | place["form"],
        "free name for a home computer": place["tunnel"],
        "user page on a well-known service (video, social)": place["social"],
        "name under a private ending such as sa.com": place["resold"],
        "imitates a listed company in the site name": signs[copies].max(axis=1) == 1,
        "imitated company (by the source) readable in the site name":
            pd.Series([_target_in_address(row) for row in rows.itertuples()], index=rows.index),
        "bare IP address": is_ip,
        "cheap or rarely seen ending (.top, .shop, .xyz)": ending.isin(CHEAP_ENDINGS) & ~is_ip,
        "country ending": (ending.str.len() == 2) & ~ending.isin(CHEAP_ENDINGS),
        ".com, .org, .net, .edu, .gov": ending.isin(COMMON_ENDINGS),
        "one or more names in front of the site": names >= 1,
        "three or more names in front of the site": names >= 3,
        "hyphens in the site name (2 or more)": signs["hyphens_in_name"] >= 2,
        "digits in the site name": signs["digits_in_name"] > 0,
        "login or account words": rows["clean"].str.contains(LOGIN_WORDS_RE),
        "page not in English": rows["lang"].notna() & (rows["lang"] != "en"),
        "Japanese page": rows["lang"] == "ja",
        "advert for a false support phone line": rows["clean"].str.contains(SCAM_CALL_RE),
        "site has links of both labels in the data": rows.groupby("domain")["label"].transform("nunique") == 2,
        # Nothing in the address differs from an ordinary small business
        "nothing to see: ordinary name and ending, homepage": (
            (path == "") & ~ending.isin(CHEAP_ENDINGS) & ~is_ip & (names == 0)
            & (signs["hyphens_in_name"] == 0) & (signs["digits_in_name"] == 0)
            & (signs[copies].max(axis=1) == 0) & (signs[[c for c in signs if c.startswith("platform_")]].max(axis=1) == 0)),
        "on a listed company's own site": pd.Series(
            [bool(owners(host)) for host in rows["host"]], index=rows.index) & ~pd.concat(place, axis=1).any(axis=1),
    })


# The first that fits is the main reason
MAIN_REASONS = {
    1: ("on a listed company's own site", "bare IP address", "short link",
        "page anyone can make (site builder)", "page anyone can make (cloud hosting, public file network)",
        "shared file or form", "user page on a well-known service (video, social)",
        "free name for a home computer", "name under a private ending such as sa.com",
        "imitates a listed company in the site name",
        "imitated company (by the source) readable in the site name", "advert for a false support phone line",
        "nothing to see: ordinary name and ending, homepage",
        "cheap or rarely seen ending (.top, .shop, .xyz)",
        "deep page (a path)", "homepage (no path)"),
    0: ("http", "page anyone can make (site builder)", "page anyone can make (cloud hosting, public file network)",
        "shared file or form", "user page on a well-known service (video, social)",
        "on a listed company's own site",
        "imitates a listed company in the site name", "cheap or rarely seen ending (.top, .shop, .xyz)",
        "login or account words", "digits in the site name", "hyphens in the site name (2 or more)",
        "one or more names in front of the site", "homepage (no path)", "deep page (a path)"),
}


def http_effect(rows: pd.DataFrame) -> dict:
    """How many warnings about http links come from "http" alone: the same links scored as https."""
    plain = rows[rows["clean"].str.startswith("http://")]
    changed = app_scores("https" + plain["clean"].str.removeprefix("http"))
    return {name: {"http_links": int(mask.sum()),
                   "medium_or_high": round(float((plain["score"][mask] >= MEDIUM_FROM).mean()), 4),
                   "medium_or_high_if_https": round(float((changed[mask] >= MEDIUM_FROM).mean()), 4),
                   "high": round(float((plain["score"][mask] > HIGH_ABOVE).mean()), 4),
                   "high_if_https": round(float((changed[mask] > HIGH_ABOVE).mean()), 4)}
            for name, mask in (("genuine", plain["label"] == 0), ("phishing", plain["label"] == 1))}


def describe(rows: pd.DataFrame, found: pd.DataFrame, label: int, wrong: pd.Series) -> dict:
    """Every group among the mistakes ``wrong`` of one label."""
    of_label = rows["label"] == label
    mistakes = int((wrong & of_label).sum())
    report = {}
    for name in found:
        inside = found[name] & of_label
        bad = inside & wrong
        if inside.sum() == 0:
            continue
        report[name] = {
            "rows": int(inside.sum()), "mistakes": int(bad.sum()),
            "share_of_all_mistakes": round(float(bad.sum() / mistakes), 4),
            "rate_inside_group": round(float(bad.sum() / inside.sum()), 4),
            "sites": int(rows.loc[bad, "domain"].nunique()),
            "example_sites": rows.loc[bad, "domain"].value_counts().head(EXAMPLES).index.tolist()}
    return {"rows": int(of_label.sum()), "mistakes": mistakes,
            "rate": round(mistakes / int(of_label.sum()), 4),
            "sites": int(rows.loc[wrong & of_label, "domain"].nunique()),
            "groups": dict(sorted(report.items(), key=lambda item: -item[1]["mistakes"])),
            "main_reason": main_reasons(found[wrong & of_label], label)}


def main_reasons(found: pd.DataFrame, label: int) -> dict:
    """Each mistake counted once, under the first reason that fits."""
    names = MAIN_REASONS[label]
    first = np.select([found[name] for name in names], names, default="other")
    return {name: {"mistakes": int(count), "share": round(count / len(found), 4)}
            for name, count in pd.Series(first).value_counts().items()}


def main() -> None:
    rows = load_rows()
    found = groups(rows)
    report = {"model": "2.1", "model_sha256": model_checksum(MODEL),
              "note": "Rates of the training set are too good, because the model was fitted on it. "
                      "A link can be in several groups; main_reason counts each mistake once."}
    for name in ("validation", "train"):
        here = rows["set"] == name
        part, inside = rows[here], found[here]
        report[name] = {
            "missed_below_medium": describe(part, inside, 1, part["score"] < MEDIUM_FROM),
            "missed_not_high": describe(part, inside, 1, part["score"] <= HIGH_ABOVE),
            "wrongly_medium_or_high": describe(part, inside, 0, part["score"] >= MEDIUM_FROM),
            "wrongly_high": describe(part, inside, 0, part["score"] > HIGH_ABOVE)}
    report["http_effect_validation"] = http_effect(rows[rows["set"] == "validation"])
    OUTPUT.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report["http_effect_validation"], indent=1))
    for title, part in report["validation"].items():
        print(f"\n{title}: {part['mistakes']:,} of {part['rows']:,} ({part['rate']:.1%})")
        for name, values in part["groups"].items():
            print(f"  {values['mistakes']:>5}  {values['share_of_all_mistakes']:>6.1%} of mistakes  "
                  f"{values['rate_inside_group']:>6.1%} of {values['rows']:>6,}  {name}")
        print("  main reason:", {name: values["share"] for name, values in part["main_reason"].items()})


if __name__ == "__main__":
    main()
