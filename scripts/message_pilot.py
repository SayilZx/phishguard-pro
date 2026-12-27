"""
scripts/message_pilot.py
========================
Step A of the scam-message model: is the SMS data worth training on?

    python scripts/message_pilot.py prepare    # clean, mask, group and split
    python scripts/message_pilot.py baselines  # shortcut checks and baselines

This is a pilot.  Nothing here can switch the Message check on.

SAFETY: messages are handled as text only.  No link in a message is opened, and
no message text is printed or written outside data/raw/ (never committed).

Sources (data/raw/messages_v1/)
-------------------------------
  imc25            Reported SMS scams.  Scam side of train, validation and test.
  uci              Ordinary SMS only.  Its spam is not called a scam.
  stop_arnaque     Held out.  Counted here, never scored.
  ncsu             Held out.  Counted here, never scored.
  financial_scams  Held out.  Not needed here.

The test set and the held-out sources stay closed: `load` refuses them.
"""

import argparse
import ast
import hashlib
import html
import json
import re
import sys
import unicodedata
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.nlp_engine.preprocessor import clean_text, is_english

RAW_DIR  = PROJECT_ROOT / "data" / "raw" / "messages_v1"
PREPARED = RAW_DIR / "prepared.parquet"
RESULTS  = PROJECT_ROOT / "data" / "processed" / "message_pilot_v1.json"

SEED = 42
SIMILAR = 0.80          # shared character n-grams or shared words: the same message reworded
BRAND_CAP = 0.05        # largest share of the scam rows one brand may have
MIN_WORDS = 3
NEW_FROM = "2023-01-01"  # scams dated from here on go to the closed test set
OPEN_SETS = ("train", "tune", "cutoff")
GATE_AUC = 0.90         # a shortcut this good stops the plan
FALSE_ALARM_LIMITS = {"medium": 0.05, "high": 0.01}
LEFT_OUT_TYPES = ("spam", "wrong number", "others")

SOURCES = {
    "imc25": ("imc25/final_dataset_output.csv", "CC BY 4.0",
              "https://github.com/reportsmishing/Smishing-Dataset-IMC25",
              "a6175560b57387199871e51fbef6bc523d2516b4"),
    "uci": ("uci/sms_spam_collection.zip", "CC BY 4.0",
            "https://archive.ics.uci.edu/dataset/228/sms+spam+collection", None),
    "stop_arnaque": ("stop_arnaque/messages.csv", "CC BY 4.0",
                     "https://github.com/kadian-arch/stop-arnaque-237",
                     "76bcf425360114654de6fe81e90f27b55b93ffb6"),
    "ncsu": ("ncsu/phishing_messages.csv", "MIT",
             "https://github.com/wspr-ncsu/sms-phishing",
             "a4f18cedc9909cbf8234eea3c2028080a1e95cd4"),
    "financial_scams": ("financial_scams/financial_scams.csv", "CC BY 4.0",
                        "https://data.mendeley.com/datasets/znsk27yk3h/2", "version 2"),
}

# ── Masking: the same for every source ───────────────────────────────────────
MASK = "\ue000"
_DAYS = (r"mon(?:day)?|tues?(?:day)?|wed(?:nesday)?|thur?s?(?:day)?|fri(?:day)?|sat(?:urday)?|"
         r"sun(?:day)?|today|tonight|tomorrow|tmr|yesterday|january|february|march|april|june|"
         r"july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept?|"
         r"oct|nov|dec")
_MASKS = [re.compile(pattern, flags) for pattern, flags in (
    (r"<\s*(?:https?://|www\.)[^<>]*>|<[^<>\s]+@[^<>\s]+>", re.I),     # <link>, <address>
    (r"<(?:[A-Z_#]+|fone no)>", 0),                                     # <URL>, <#>
    (r"\[(?:[A-Za-z]*url[^\]]*|redacted|[A-Z][A-Z_]+(?::[^\]]*)?|hxxps?:[^\]]*)\]", re.I),
    (r"(?:h(?:tt|xx)ps?\b|\bwww\b)\S*", re.I),                        # also broken links
    (r"\S+@\S+\.\w+", 0),
    (r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|co|uk|in|ly|me|cc|gd|us|io|xyz|top|online|site|"
     r"link|club|app|biz|tv|mobi)\b(?:/\S*)?", re.I),
    (r"[£$€₹]\s?\S*\d\S*", 0),
    (r"\S*\d\S*", 0),                                                   # numbers and codes
    (rf"\b(?:{_DAYS})\b", re.I),                                        # IMC25 masks dates
)]
_NAMES_FILE = Path("/usr/share/dict/propernames")
# First names that are also everyday words stay
_NOT_NAMES = set("will mark bill may rose grace hope art rich guy pat jack drew sue rob dick "
                 "frank grant miles case dawn eve faith joy june april summer penny ray gay".split())


def _names() -> set:
    if not _NAMES_FILE.exists():
        raise SystemExit(f"Name list missing: {_NAMES_FILE}")
    return {name.lower() for name in _NAMES_FILE.read_text().split()} - _NOT_NAMES


def mask(text: str, names: set) -> str:
    """Clean text with every link, address, number, date and listed first name as MASK."""
    text = unicodedata.normalize("NFKC", html.unescape(html.unescape(text)))
    for pattern in _MASKS:
        text = pattern.sub(f" {MASK} ", text)
    text = re.sub(r"\b[A-Z][a-z]+\b",
                  lambda word: MASK if word[0].lower() in names else word[0], text)
    text = clean_text(text, lowercase=False)
    return re.sub(rf"{MASK}(?:[\s.,:;/()-]*{MASK})+", MASK, text).strip()


def without_masks(text: str) -> str:
    return " ".join(text.replace(MASK, " ").lower().split())


def neutral_masks(text: str) -> str:
    return " ".join(text.replace(MASK, " maskeditem ").lower().split())


def _app_keyword_score():
    """The app's own keyword score.  Its module needs torch, so only that part is read."""
    path = PROJECT_ROOT / "backend" / "nlp_engine" / "distilbert_classifier.py"
    wanted = {"_BASELINE_PHISHING_WORDS", "_BASELINE_PATTERN", "_BASELINE_SCORE_MAP",
              "_keyword_score"}
    found = []
    for node in ast.parse(path.read_text()).body:
        target = getattr(node, "target", None) or (getattr(node, "targets", None) or [None])[0]
        if getattr(node, "name", None) in wanted or getattr(target, "id", None) in wanted:
            found.append(node)
    if len(found) != len(wanted):
        raise SystemExit("The app's keyword score was not found")
    space = {"re": re}
    exec(compile(ast.Module(found, type_ignores=[]), str(path), "exec"), space)
    return space["_keyword_score"]


# ── Reading ──────────────────────────────────────────────────────────────────
def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_uci() -> pd.DataFrame:
    with zipfile.ZipFile(RAW_DIR / SOURCES["uci"][0]) as archive:
        lines = archive.read("SMSSpamCollection").decode("utf-8").split("\n")
    rows = pd.DataFrame([line.split("\t", 1) for line in lines if line], columns=["kind", "text"])
    rows["role"] = rows.kind.map({"ham": "main", "spam": "probe"})
    rows["label"] = 0
    return rows


def read_imc25() -> pd.DataFrame:
    rows = pd.read_csv(RAW_DIR / SOURCES["imc25"][0], dtype=str)
    rows = rows[rows.language == "English"].copy()
    # Most "times" are only a clock time; a date counts only with a four-digit year
    dated = rows.time.where(rows.time.fillna("").str.contains(r"\b20(?:1[5-9]|2[0-4])\b"))
    dated = dated.str.replace(r"\s[A-Z]{2,4}$", lambda m: m[0] if m[0].strip() in ("AM", "PM")
                              else "", regex=True)
    rows["date"] = pd.to_datetime(dated, errors="coerce", format="mixed", utc=True)
    rows["kind"] = rows.scam_type.fillna("unknown")
    rows["role"] = np.where(rows.kind.isin(LEFT_OUT_TYPES + ("unknown",)), "probe", "main")
    rows["label"] = 1
    return rows[["text", "kind", "role", "label", "date", "named_entity"]]


def read_held_out() -> pd.DataFrame:
    stop = pd.read_csv(RAW_DIR / SOURCES["stop_arnaque"][0], dtype=str)
    stop = stop[(stop.language == "en") & (stop.text_type == "verbatim")]
    stop = stop.assign(kind=stop.label, label=(stop.label == "scam").astype(int),
                       source="stop_arnaque")
    # The column titles of this file are shifted: the text is under "destination number"
    ncsu = pd.read_csv(RAW_DIR / SOURCES["ncsu"][0], dtype=str)["destination number"]
    ncsu = ncsu.drop_duplicates()
    ncsu = ncsu[[is_english(text)[0] for text in ncsu]]
    ncsu = pd.DataFrame({"text": ncsu, "kind": "scam", "label": 1, "source": "ncsu"})
    rows = pd.concat([stop[["text", "kind", "label", "source"]], ncsu])
    rows["role"] = "held_out"
    return rows


# ── Groups of near-identical messages ────────────────────────────────────────
def similar_groups(texts: pd.Series) -> np.ndarray:
    """One number per message; messages linked by either similarity share it."""
    grams = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2,
                            sublinear_tf=True, dtype=np.float32).fit_transform(texts)
    words = CountVectorizer(binary=True, token_pattern=r"\S+", dtype=np.float32).fit_transform(texts)
    size = np.asarray(words.sum(axis=1)).ravel()
    parent = list(range(len(texts)))

    def root(item):
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    for start in range(0, len(texts), 500):
        near = (grams[start:start + 500] @ grams.T).tocoo()
        keep = near.data >= SIMILAR
        pairs = [(near.row[keep], near.col[keep])]
        both = (words[start:start + 500] @ words.T).tocoo()          # shared words / all words
        keep = both.data >= SIMILAR * (size[both.row + start] + size[both.col] - both.data)
        pairs.append((both.row[keep], both.col[keep]))
        for rows, columns in pairs:
            for one, other in zip((rows + start).tolist(), columns.tolist()):
                if one < other and (first := root(one)) != (second := root(other)):
                    parent[second] = first
    return np.array([root(item) for item in range(len(texts))])


def _share(group_key: str) -> float:
    digest = hashlib.sha256(f"{SEED}:{group_key}".encode()).hexdigest()
    return int(digest[:12], 16) / 16 ** 12


def prepare() -> None:
    names = _names()
    rows = pd.concat([read_imc25().assign(source="imc25"), read_uci().assign(source="uci"),
                      read_held_out()], ignore_index=True)
    counts = {"english_rows_read": _count(rows)}
    rows["masked"] = [mask(text, names) for text in rows.text]
    rows["removed"] = rows.masked.map(without_masks)
    rows["neutral"] = rows.masked.map(neutral_masks)
    rows = rows[rows.removed.str.split().str.len() >= MIN_WORDS]
    counts["with_enough_words"] = _count(rows)
    rows = rows.sort_values("date", na_position="last", kind="stable")
    rows = rows.drop_duplicates(["source", "role", "removed"]).reset_index(drop=True)
    counts["exact_duplicates_removed"] = _count(rows)
    rows["group"] = similar_groups(rows.removed)

    # One message per group and source: near-copies add no new information
    first_seen = rows.groupby("group").date.transform("min")
    rows["first_seen"] = first_seen
    main = rows[rows.role == "main"]
    mixed = main.groupby("group").label.nunique()
    held = set(rows.group[rows.role == "held_out"])
    counts["main_groups_with_both_labels"] = int((mixed > 1).sum())
    counts["main_groups_also_in_held_out"] = len(set(main.group) & held)
    unusable = set(mixed.index[mixed > 1]) | held
    rows = rows[(rows.role == "held_out") | ~rows.group.isin(unusable)]
    rows = rows.drop_duplicates(["source", "role", "group"])
    counts["one_per_group"] = _count(rows)

    # No brand may dominate the scam side
    scams = rows[(rows.role == "main") & (rows.label == 1)]
    limit = int(BRAND_CAP * len(scams))
    order = scams.sample(frac=1, random_state=SEED)
    place = order.groupby(order.named_entity.fillna("").str.lower().str.strip()).cumcount()
    known = order.named_entity.notna()
    rows = rows.drop(order.index[(place >= limit) & known])
    counts["brand_limit_rows"] = limit
    counts["after_brand_limit"] = _count(rows)

    # Split; the message group decides, except that newer dated scams are test only
    keys = rows.groupby("group").removed.transform("min")
    share = keys.map(_share)
    rows["set"] = np.select([share < 0.6, share < 0.7, share < 0.8], ["train", "tune", "cutoff"],
                            "test")
    rows.loc[rows.first_seen >= pd.Timestamp(NEW_FROM, tz="UTC"), "set"] = "test"
    # Probe messages related to training text would flatter the probe
    main_groups = set(rows.group[rows.role == "main"])
    rows = rows[(rows.role != "probe") | ~rows.group.isin(main_groups)]
    rows.loc[rows.role != "main", "set"] = rows.role
    main = rows[rows.role == "main"]
    assert main.groupby("group").set.nunique().max() == 1
    assert not set(main.group) & held
    counts["sets"] = {name: {"scam": int(part.label.sum()), "ordinary": int((part.label == 0).sum())}
                      for name, part in main.groupby("set")}
    counts["test_scams_dated_2023_or_later"] = int(
        ((main.set == "test") & (main.first_seen >= NEW_FROM)).sum())
    counts["held_out_groups"] = _count(rows[rows.role == "held_out"])
    rows.drop(columns=["date", "named_entity"]).to_parquet(PREPARED, index=False)

    files = {name: {"source": page, "licence": licence, "revision": revision,
                    "sha256": _sha256(RAW_DIR / file) if (RAW_DIR / file).exists() else None}
             for name, (file, licence, page, revision) in SOURCES.items()}
    _save({"sources": files, "counts": counts,
           "settings": {"seed": SEED, "similar": SIMILAR, "brand_cap": BRAND_CAP,
                        "min_words": MIN_WORDS, "scams_dated_from_here_are_test_only": NEW_FROM,
                        "imc25_types_left_out": LEFT_OUT_TYPES}})


def _count(rows: pd.DataFrame) -> dict:
    return {" / ".join(map(str, key)): int(size)
            for key, size in rows.groupby(["source", "role", "label"]).size().items()}


def _save(new: dict) -> None:
    result = json.loads(RESULTS.read_text()) if RESULTS.exists() else {}
    result.update(new)
    RESULTS.write_text(json.dumps(result, indent=2, default=str) + "\n")
    print(json.dumps(new, indent=2, default=str))


# ── Shortcut checks and baselines ────────────────────────────────────────────
def load(name: str) -> pd.DataFrame:
    if name not in OPEN_SETS + ("probe",):
        raise SystemExit(f"The set '{name}' is closed until every choice is frozen.")
    return pd.read_parquet(PREPARED, filters=[("set", "==", name)])


# Fixed before any result was seen
TOPIC_WORDS = ("account bank banking card payment pay refund tax loan credit debit atm kyc pan "
               "parcel package delivery deliver shipping shipment courier post customs fee order "
               "government benefit grant claim fine toll hmrc irs dvla customer service bill sim "
               "network mobile recharge netflix paypal amazon apple verify verification suspended "
               "blocked locked update expire expired").split()


def length_only(rows):
    return np.column_stack([np.log1p(rows.removed.str.len()),
                            np.log1p(rows.removed.str.split().str.len())])


def style_only(rows):
    """Shape of the text the model would read: punctuation and word length, no words."""
    text = rows.removed
    size = text.str.len().clip(lower=1)
    marks = [text.str.count(re.escape(mark)) / size for mark in ".,!?:;'\"-/&*()+="]
    return np.column_stack([length_only(rows), *marks, text.str.count(r"\.\.") / size,
                            text.str.count(r"[^\x00-\x7f]") / size,
                            text.str.replace(" ", "").str.len() / text.str.split().str.len()])


def leftovers_only(rows):
    """How many items were masked, and where."""
    count = rows.masked.str.count(MASK)
    return np.column_stack([count, count / rows.removed.str.split().str.len(),
                            rows.masked.str.endswith(MASK), rows.masked.str.startswith(MASK)])


def topic_only(rows):
    return CountVectorizer(vocabulary=sorted(set(TOPIC_WORDS)), binary=True).transform(
        rows.removed).toarray()


def interval(labels, scores, repeats=1000):
    labels, scores = np.asarray(labels), np.asarray(scores)
    chance = np.random.default_rng(SEED)
    scam, ordinary = np.flatnonzero(labels == 1), np.flatnonzero(labels == 0)
    drawn = []
    for _ in range(repeats):
        pick = np.concatenate([chance.choice(scam, len(scam)), chance.choice(ordinary, len(ordinary))])
        drawn.append(roc_auc_score(labels[pick], scores[pick]))
    return {"auc": round(float(roc_auc_score(labels, scores)), 4),
            "low": round(float(np.quantile(drawn, .025)), 4),
            "high": round(float(np.quantile(drawn, .975)), 4)}


def share_flagged(scores, limit):
    """Share at or above a cut-off with its 95% Wilson interval."""
    count, hits, z = len(scores), int((scores >= limit).sum()), 1.96
    middle = (hits / count + z * z / 2 / count) / (1 + z * z / count)
    half = z * np.sqrt(hits / count * (1 - hits / count) / count + z * z / 4 / count ** 2) / (
        1 + z * z / count)
    return {"flagged": hits, "of": count, "share": round(hits / count, 4),
            "low": round(max(0.0, middle - half), 4), "high": round(min(1.0, middle + half), 4)}


def cut_off(ordinary_scores, limit):
    """Lowest cut-off with at most `limit` false alarms."""
    values = np.append(np.unique(ordinary_scores), np.nextafter(np.max(ordinary_scores), np.inf))
    return float(next(v for v in values if (ordinary_scores >= v).mean() <= limit))


def baselines() -> None:
    _keyword_score = _app_keyword_score()
    train, tune, cutoff, probe = (load(name) for name in (*OPEN_SETS, "probe"))
    result = {}

    shortcuts = {}
    for name, features in (("length", length_only), ("style", style_only),
                           ("masked_items", leftovers_only), ("topic_words", topic_only)):
        model = make_pipeline(StandardScaler(), LogisticRegression(
            class_weight="balanced", max_iter=5000)).fit(features(train), train.label)
        shortcuts[name] = interval(tune.label, model.predict_proba(features(tune))[:, 1])
    result["shortcuts_on_tune"] = shortcuts
    result["shortcut_gate"] = {
        "limit": GATE_AUC,
        "stopped_by": [name for name, value in shortcuts.items() if value["auc"] >= GATE_AUC]}

    trials = {}
    for scheme in ("removed", "neutral"):
        for strength in (0.3, 1, 3, 10):
            model = make_pipeline(
                TfidfVectorizer(ngram_range=(1, 2), min_df=3, sublinear_tf=True),
                LogisticRegression(C=strength, class_weight="balanced", max_iter=5000),
            ).fit(train[scheme], train.label)
            trials[scheme, strength] = (roc_auc_score(
                tune.label, model.predict_proba(tune[scheme])[:, 1]), model)
    (scheme, strength), (_, model) = max(trials.items(), key=lambda item: item[1][0])
    result["tfidf_trials_on_tune"] = {f"{s}, C={c}": round(v[0], 4) for (s, c), v in trials.items()}
    result["tfidf_chosen"] = {"masks": scheme, "C": strength}

    scorers = {
        "always_larger_class": lambda rows: np.full(len(rows), train.label.mean()),
        "keyword_score": lambda rows: np.array([_keyword_score(clean_text(t, lowercase=False))
                                                for t in rows.text]),
        "tfidf_logistic": lambda rows: model.predict_proba(rows[scheme])[:, 1],
    }
    ordinary = cutoff.label == 0
    result["baselines_on_cutoff"] = {}
    for name, score in scorers.items():
        values = score(cutoff)
        entry = {"auc": interval(cutoff.label, values)}
        for level, limit in FALSE_ALARM_LIMITS.items():
            edge = cut_off(values[ordinary], limit)
            entry[level] = {"cut_off": edge, "scams_caught": share_flagged(values[~ordinary], edge),
                            "false_alarms": share_flagged(values[ordinary], edge)}
        result["baselines_on_cutoff"][name] = entry
    keyword = scorers["keyword_score"](cutoff)
    result["keyword_score_at_app_bands"] = {
        band: {"scams_caught": share_flagged(keyword[~ordinary], edge),
               "false_alarms": share_flagged(keyword[ordinary], edge)}
        for band, edge in (("medium", 0.40), ("high", 0.7000001))}

    # Does it know scams, or only the source?  None of these rows was trained on.
    edge = result["baselines_on_cutoff"]["tfidf_logistic"]["medium"]["cut_off"]
    values = scorers["tfidf_logistic"](probe)
    result["source_probe_at_tfidf_medium"] = {
        f"{source} / {kind}": share_flagged(values[(probe.source == source) & (probe.kind == kind)],
                                           edge)
        for source, kind in probe.groupby(["source", "kind"]).groups}
    uci_spam = values[(probe.source == "uci")]
    result["uci_spam_vs_uci_ordinary_auc"] = interval(
        np.r_[np.ones(len(uci_spam)), np.zeros(ordinary.sum())],
        np.r_[uci_spam, scorers["tfidf_logistic"](cutoff)[ordinary]])

    words = model[0].get_feature_names_out()
    order = np.argsort(model[1].coef_[0])
    result["tfidf_strongest_words"] = {"scam": list(words[order[::-1][:30]]),
                                       "ordinary": list(words[order[:30]])}
    _save({"baselines": result})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("step", choices=("prepare", "baselines"))
    {"prepare": prepare, "baselines": baselines}[parser.parse_args().step]()
