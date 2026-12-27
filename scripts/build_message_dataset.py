"""
scripts/build_message_dataset.py
================================
Builds the email dataset for the message model from sources whose licence
clearly allows training and commercial use.

    python scripts/build_message_dataset.py download  # the licensed sources
    python scripts/build_message_dataset.py read      # take the text out and mask it
    python scripts/build_message_dataset.py prepare   # group, split and count

SAFETY: emails are untrusted text.  No link in an email is opened or looked up,
no attachment is read, and no email text is printed or written outside
data/raw/emails_v1/ (never committed).  Only masked text is kept after reading.

Sources (data/raw/emails_v1/)
-----------------------------
  nazario         Real phishing emails, 2005 to 2025.  Phishing side only.
  ephishgen       Made-up emails, phishing and ordinary.  Never counted as real.
  phishplens      Held out.  Real phishing, spam and ordinary email of a
                  university in Poland, plus ordinary emails written for the study.
  aigped          Held out.  AI-written phishing.

data/message_sources_v1.json lists every source that was looked at, also those
that were turned down, with the licence and the reason.

Sets
----
  train, tune, validation   Open.  Validation is for cut-offs only.
  test, phishplens, aigped  Closed.  `load` opens each of them once, and only
                            after the choices are frozen in FROZEN.
Labels: 1 phishing or fraud, 0 ordinary, -1 neither (plain spam).
"""

import argparse
import csv
import email
import email.errors
import email.header
import hashlib
import io
import json
import re
import sys
import urllib.request
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import datetime, timezone
from email import policy
from email.utils import getaddresses
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.nlp_engine.message_masking import KEEP_CHARS, MASK, mask_email, masking_checksum
from backend.nlp_engine.preprocessor import clean_text, is_english
from scripts.message_pilot import SEED, SIMILAR, _share, similar_groups

RAW_DIR = PROJECT_ROOT / "data" / "raw" / "emails_v1"
LICENCES = PROJECT_ROOT / "data" / "message_sources_v1.json"
RESULTS = PROJECT_ROOT / "data" / "processed" / "message_dataset_v1.json"
FROZEN  = PROJECT_ROOT / "data" / "processed" / "message_frozen_choices_v1.json"
OPENED  = PROJECT_ROOT / "data" / "processed" / "message_sets_opened_v1.json"

MIN_WORDS = 5
NEW_FROM = 2025          # phishing first seen from here on goes to the closed test set
WORKERS = 3
OPEN_SETS = ("train", "tune", "validation")
HELD_OUT = ("phishplens", "aigped")
CLOSED_SETS = ("test", *HELD_OUT)

_NAZARIO = "https://monkey.org/~jose/phishing/"
_NAZARIO_FILES = ("20051114.mbox phishing0.mbox phishing1.mbox phishing2.mbox phishing3.mbox "
                  "private-phishing4.mbox").split() + [f"phishing-{y}" for y in range(2015, 2026)]
SOURCES = {
    "nazario": ("CC BY 4.0", _NAZARIO, "files as listed on 27 December 2026",
                {name: _NAZARIO + name for name in ("README.txt", "LICENSE.txt", *_NAZARIO_FILES)}),
    "ephishgen": ("CC BY 4.0", "https://github.com/pajola/e-phishGen",
                  "ce620041d56b164d0152c8723ac6d77c5d1f0a94",
                  {"ephishLLM.json": "https://raw.githubusercontent.com/pajola/e-phishGen/"
                                     "ce620041d56b164d0152c8723ac6d77c5d1f0a94/ephishLLM.json"}),
    "phishplens": ("CC BY 4.0", "https://zenodo.org/records/23579138", "version 1.0",
                   {"PhishPLENS.zip": "https://zenodo.org/api/records/23579138/files/"
                                      "PhishPLENS.zip/content"}),
    "aigped": ("CC BY 4.0", "https://zenodo.org/records/25526721", "record 25526721",
               # Picked by checksum from the record's own file list
               {"generated_1.csv": "md5:d5706b65f13ec7c5c7a1e8c9ba96f741",
                "generated_2.csv": "md5:c0b6986ef3781463f42d2e7c38dd48be",
                "generated_3.csv": "md5:5a297a62de6c4caedc5033eee339e867",
                "readme.txt": "md5:b16f8a0091534a82905bcf1c0c6ca952"}),
}


# ── Download ─────────────────────────────────────────────────────────────────
def _links(page: str, files: dict) -> dict:
    """Files given by checksum get their link from the file list of the Zenodo record."""
    if not any(link.startswith("md5:") for link in files.values()):
        return files
    request = urllib.request.Request(
        page.replace("/records/", "/api/records/") + "/files",
        headers={"User-Agent": "Mozilla/5.0 (research)"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        listed = {entry["checksum"]: entry["links"]["content"]
                  for entry in json.load(answer)["entries"]}
    missing = [name for name, link in files.items() if link not in listed]
    if missing:
        raise SystemExit(f"Not in the record any more: {', '.join(missing)}")
    return {name: listed[link] for name, link in files.items()}


def _check(name: str) -> None:
    """Stop when a file that is named by its checksum has other content."""
    for file, link in SOURCES[name][3].items():
        if link.startswith("md5:") and hashlib.md5(
                (RAW_DIR / name / file).read_bytes()).hexdigest() != link[4:]:
            raise SystemExit(f"Wrong checksum: {name}/{file}")


def _fetch(job) -> None:
    link, path = job
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(link, headers={"User-Agent": "Mozilla/5.0 (research)"})
    part = path.with_name(path.name + ".part")
    with urllib.request.urlopen(request, timeout=300) as answer, open(part, "wb") as file:
        while block := answer.read(1 << 20):
            file.write(block)
    part.replace(path)


def download() -> None:
    jobs = [(link, RAW_DIR / name / file) for name, source in SOURCES.items()
            for file, link in _links(source[1], source[3]).items()]
    with ThreadPoolExecutor(WORKERS) as pool:
        list(pool.map(_fetch, jobs))
    for name in SOURCES:
        _check(name)


# ── Reading ──────────────────────────────────────────────────────────────────
def email_text(raw: bytes) -> str:
    """Subject and body.  The plain part is used when there is one; attachments are not read."""
    message = email.message_from_bytes(raw, policy=policy.compat32)
    found = {"text/plain": [], "text/html": []}
    for part in message.walk():
        kind = part.get_content_type()
        if kind not in found or part.get_filename() or part.is_multipart():
            continue
        content = part.get_payload(decode=True) or b""
        try:
            found[kind].append(content.decode(part.get_content_charset() or "utf-8", "replace"))
        except LookupError:                                          # unknown character set
            found[kind].append(content.decode("utf-8", "replace"))
    plain = "\n".join(found["text/plain"])
    # Tags go before the text is cut, or half a style block would be left as words
    enough = len(plain.split()) >= MIN_WORDS or not found["text/html"]
    body = plain if enough else " ".join(
        clean_text(re.sub(r"<style.*?(?:</style>|$)", " ", part, flags=re.S | re.I),
                   lowercase=False) for part in found["text/html"])
    try:
        subject = str(email.header.make_header(email.header.decode_header(
            str(message.get("Subject") or ""))))
    except (LookupError, ValueError, email.errors.HeaderParseError):
        subject = ""
    return f"{subject}\n{body}"


# The collector of nazario, whose name, handle and host stand in many of the emails
_COLLECTOR = re.compile(r"\w*(?:nazario|jose|monkey)\w*(?:\.org\b)?", re.I)


def _everyday_words() -> set:
    """Words written in lower case in the word list, so not names."""
    words = Path("/usr/share/dict/words").read_text().split()
    return {word for word in words if word.islower()}


def without_recipient(raw: bytes, text: str, everyday: set) -> str:
    """The email without the names and the domain of the people it was sent to."""
    message = email.message_from_bytes(raw, policy=policy.compat32)
    found = set()
    for header in ("To", "Cc", "Delivered-To", "X-Original-To", "Envelope-To"):
        for value in message.get_all(header, []):
            try:
                value = str(email.header.make_header(email.header.decode_header(str(value))))
            except (LookupError, ValueError, email.errors.HeaderParseError):
                continue
            for name, address in getaddresses([value]):
                local, _, domain = address.lower().partition("@")
                found |= {word for word in re.findall(r"[^\W\d_]{3,}", f"{name} {local}".lower())
                          if word not in everyday}
                found |= {item for item in (local, domain) if len(item) > 4 and item not in everyday}
    if not found:
        return text
    # A name is a whole word; a domain can be stuck to other characters
    listed = "|".join(re.escape(item) if "." in item
                      else rf"(?<![^\W_]){re.escape(item)}(?![^\W_])"
                      for item in sorted(found, key=len, reverse=True))
    return re.sub(listed, f" {MASK} ", text, flags=re.I)


def split_mbox(raw: bytes) -> list:
    """The emails of an mbox file.  Its From lines are not always ASCII, so mailbox fails."""
    parts = re.split(rb"(?:\A|\n)From [^\n]*\d\d:\d\d[^\n]*\n", raw)
    return [part for part in parts if part.strip()
            and b"FOLDER INTERNAL DATA" not in part[:2000]]


def read_nazario() -> pd.DataFrame:
    rows, everyday = [], _everyday_words()
    for name in _NAZARIO_FILES:
        year = re.fullmatch(r"phishing-(\d{4})", name)
        year = int(year[1]) if year else 2007            # the older files: 2007 or before
        rows += [(_COLLECTOR.sub(f" {MASK} ", without_recipient(raw, email_text(raw), everyday)),
                  year) for raw in split_mbox((RAW_DIR / "nazario" / name).read_bytes())]
    return pd.DataFrame(rows, columns=["text", "year"]).assign(
        role="main", label=1, real=True, kind="phishing", language="")


def read_ephishgen() -> pd.DataFrame:
    rows = pd.DataFrame(json.loads((RAW_DIR / "ephishgen" / "ephishLLM.json").read_text()))
    return pd.DataFrame({"text": rows.Subject.fillna("") + "\n" + rows.Body, "year": 2025,
                         "role": "main", "label": rows.type.astype(int), "real": False,
                         "kind": rows.type.map({0: "ordinary", 1: "phishing"}),
                         "language": rows.Language})


def read_phishplens() -> pd.DataFrame:
    rows, everyday = [], _everyday_words()
    with zipfile.ZipFile(RAW_DIR / "phishplens" / "PhishPLENS.zip") as archive:
        files = {name.split("/", 1)[0] + "/" + name.rsplit("/", 1)[-1]: name
                 for name in archive.namelist() if name.endswith(".eml")}
        for part in ("university", "private", "crafted"):
            table = archive.read(f"{part}/labels_{part}.csv").decode("utf-8-sig")
            for row in csv.DictReader(io.StringIO(table), dialect=csv.Sniffer().sniff(
                    table[:4000], ";,\t")):
                name = files.get(f"{part}/{row['file'].rsplit('/', 1)[-1].removesuffix('.eml')}.eml")
                if name is None:
                    raise SystemExit("PhishPLENS: a listed email is missing")
                raw = archive.read(name)
                rows.append((without_recipient(raw, email_text(raw), everyday), part,
                             row["classification"], row["language"]))
    rows = pd.DataFrame(rows, columns=["text", "part", "class", "language"])
    return pd.DataFrame({"text": rows.text, "year": 2024, "role": "phishplens",
                         "label": rows["class"].map({"phishing": 1, "ham": 0, "spam": -1}),
                         "real": rows.part != "crafted",
                         "kind": rows["class"].replace("ham", "ordinary"),
                         "language": rows.language})


def read_aigped() -> pd.DataFrame:
    _check("aigped")
    parts = [pd.read_csv(RAW_DIR / "aigped" / name, dtype=str)
             for name in SOURCES["aigped"][3] if name.endswith(".csv")]
    rows = pd.concat(parts, ignore_index=True)
    return pd.DataFrame({"text": rows.email_text, "year": 2026, "role": "aigped", "label": 1,
                         "real": False, "kind": "ai-written phishing",
                         "language": "en"})


READERS = {"nazario": read_nazario, "ephishgen": read_ephishgen, "phishplens": read_phishplens,
           "aigped": read_aigped}


def _read_one(name: str) -> None:
    rows = READERS[name]()
    rows["source"] = name
    unknown = rows.language == ""
    rows.loc[unknown, "language"] = ["en" if is_english(text)[0] else "other"
                                     for text in rows.text[unknown]]
    rows["masked"] = [mask_email(text) for text in rows.text]
    rows["masking"] = masking_checksum()
    rows.drop(columns="text").to_parquet(RAW_DIR / f"read_{name}.parquet", index=False)


def read() -> None:
    with ProcessPoolExecutor(WORKERS) as pool:
        list(pool.map(_read_one, READERS))


# ── Kinds of business email, by plain keyword rules ──────────────────────────
KINDS = {
    "invoice or payment": r"\b(?:invoices?|receipt|purchase order|payment due|remittance|billing)\b",
    "meeting": r"\b(?:meeting|agenda|calendar|conference call|schedule a call|reschedul\w+)\b",
    "HR or payroll": r"\b(?:human resources|\bhr\b|payroll|benefits enrol\w+|annual leave|"
                     r"onboarding|performance review)\b",
    "recruiter or job": r"\b(?:recruiter|recruitment|job offer|interview|your application|"
                        r"vacancy|candidates?|resume|hiring)\b",
    "account alert": r"\b(?:new sign-?in|log-?in attempt|password (?:reset|change|expir\w+)|"
                     r"account (?:alert|suspen\w+|locked|activity)|security alert)\b",
    "code": r"\b(?:verification code|one-time (?:code|password|passcode)|otp|security code)\b",
    "notice": r"\b(?:notice|notification|announcement|maintenance|reminder|policy update)\b",
}


def kind_counts(text: pd.Series) -> dict:
    """An email can count under more than one kind."""
    return {name: int(text.str.contains(rule, case=False, regex=True).sum())
            for name, rule in KINDS.items()}


# ── Grouping and splitting ───────────────────────────────────────────────────
def without_masks(text: pd.Series) -> pd.Series:
    return text.str.replace(MASK, " ").str.lower().str.split().str.join(" ")


def split(rows: pd.DataFrame, counts: dict) -> pd.DataFrame:
    """Keep one email per group and source, and give each group exactly one set."""
    main, held = rows[rows.role == "main"], rows[rows.role != "main"]
    mixed = main.groupby("group").label.nunique()
    mixed = set(mixed.index[mixed > 1])
    shared = set(main.group) & set(held.group)
    counts["groups_with_both_labels_removed"] = len(mixed)
    counts["groups_also_in_a_held_out_source_removed_from_training"] = len(shared)
    main = main[~main.group.isin(mixed | shared)].copy()
    first = main.groupby("group").year.transform("min")
    share = main.groupby("group").removed.transform("min").map(_share)
    main["set"] = "test"
    for name, low, high in (("train", 0, .6), ("tune", .6, .7), ("validation", .7, .8)):
        main.loc[(share >= low) & (share < high), "set"] = name
    main.loc[main.real & (first >= NEW_FROM), "set"] = "test"
    rows = pd.concat([main, held.assign(set=held.role)])
    # Within a source, one email per group; labels differ only in held-out sources
    rows = rows.sort_values("year", kind="stable").drop_duplicates(["source", "label", "group"])
    if rows[rows.role == "main"].groupby("group").set.nunique().max() > 1:
        raise SystemExit("A group is in two sets")
    return rows


def prepare() -> None:
    rows = pd.concat([pd.read_parquet(RAW_DIR / f"read_{name}.parquet") for name in READERS],
                     ignore_index=True)
    if set(rows.pop("masking")) != {masking_checksum()}:
        raise SystemExit("The masking changed after the emails were read: run the read step again.")
    counts = {"emails_read": _count(rows)}
    rows = rows[rows.language.eq("en") | rows.role.eq("phishplens")]
    rows["removed"] = without_masks(rows.masked)
    rows = rows[rows.removed.str.split().str.len() >= MIN_WORDS]
    counts["english_with_enough_words"] = _count(rows)
    rows = rows.drop_duplicates(["source", "label", "removed"]).reset_index(drop=True)
    counts["exact_copies_removed"] = _count(rows)
    cache = RAW_DIR / "groups.parquet"
    key = hashlib.sha256("\n".join(rows.removed).encode()).hexdigest()
    if cache.exists() and (saved := pd.read_parquet(cache)).key.iloc[0] == key:
        rows["group"] = saved.group.to_numpy()
    else:
        rows["group"] = similar_groups(rows.removed)
        pd.DataFrame({"group": rows.group, "key": key}).to_parquet(cache, index=False)
    rows = split(rows, counts)
    counts["one_per_group"] = _count(rows)
    counts["sets"] = {
        name: {f"{source} / {'real' if real else 'made up'} / {kind} / {language}": int(size)
               for (source, real, kind, language), size in part.assign(
                   language=part.language.where(part.language.isin(["en", "pl"]), "other"),
               ).groupby(["source", "real", "kind", "language"]).size().items()}
        for name, part in rows.groupby("set")}
    counts["ordinary_email_by_kind"] = {
        f"{source} / {'real' if real else 'made up'}": {"emails": len(part),
                                                      **kind_counts(part.removed)}
        for (source, real), part in rows[rows.label == 0].groupby(["source", "real"])}
    counts["phishing_by_kind"] = {
        source: {"emails": len(part), **kind_counts(part.removed)}
        for source, part in rows[rows.label == 1].groupby("source")}

    prepared = {}
    for name in (*OPEN_SETS, *CLOSED_SETS):
        path = RAW_DIR / f"set_{name}.parquet"
        rows[rows.set == name].drop(columns=["role", "removed"]).to_parquet(path, index=False)
        prepared[name] = _sha256(path)
    licences = json.loads(LICENCES.read_text())
    _write(RESULTS, {
        "sources": {name: {"licence": licence, "page": page, "revision": revision,
                           "files": {file: {"sha256": _sha256(RAW_DIR / name / file),
                                            "bytes": (RAW_DIR / name / file).stat().st_size}
                                     for file in files}}
                    for name, (licence, page, revision, files) in SOURCES.items()},
        "settings": {"seed": SEED, "similar": SIMILAR, "min_words": MIN_WORDS,
                     "kept_characters": KEEP_CHARS,
                     "masking_sha256": masking_checksum(), "phishing_from_here_is_test_only": NEW_FROM,
                     "kinds": KINDS},
        "counts": counts, "prepared_files_sha256": prepared,
        "licences_checked_on": licences["checked_on"], "licences": licences["sources"]})


def _count(rows: pd.DataFrame) -> dict:
    return {f"{source} / {label}": int(size)
            for (source, label), size in rows.groupby(["source", "label"]).size().items()}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write(path: Path, content: dict) -> None:
    path.write_text(json.dumps(content, indent=2, ensure_ascii=False) + "\n")


# ── Loading ──────────────────────────────────────────────────────────────────
def load(name: str) -> pd.DataFrame:
    """One set: masked, label, real, kind, language, source, year, group.

    A closed set opens once, after the frozen choices were written to FROZEN.
    The opening is recorded before the rows are returned.
    """
    if name not in OPEN_SETS + CLOSED_SETS:
        raise SystemExit(f"There is no set called '{name}'.")
    if name in CLOSED_SETS:
        if not FROZEN.exists():
            raise SystemExit(f"The set '{name}' is closed until every choice is frozen.")
        opened = json.loads(OPENED.read_text()) if OPENED.exists() else {}
        if name in opened:
            raise SystemExit(f"The set '{name}' was already used on {opened[name]['opened']}.")
        opened[name] = {"opened": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "frozen_choices_sha256": _sha256(FROZEN)}
        _write(OPENED, opened)
    return pd.read_parquet(RAW_DIR / f"set_{name}.parquet")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("step", choices=("download", "read", "prepare"))
    {"download": download, "read": read, "prepare": prepare}[parser.parse_args().step]()
