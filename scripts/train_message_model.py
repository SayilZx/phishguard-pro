"""
scripts/train_message_model.py
==============================
Fine-tunes DistilBERT on masked email and fits the TF-IDF baseline beside it.

    python scripts/train_message_model.py                 # real data, needs the gate
    python scripts/train_message_model.py --sample DIR    # invented rows only, all in DIR

It refuses to run on real data unless message_shortcut_check_v1.json says that
the shortcut gate passed, and it never replaces a model that is already there.
Only the training and tune sets are read here.  Cut-offs, tests and the approval
record belong to scripts/evaluate_message_model.py.

SAFETY: no message text is printed or written; only counts and scores are.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.nlp_engine.message_masking import masked_and_removed, masking_checksum, remove_masks
from scripts import build_message_dataset as dataset

BASE_MODEL = PROJECT_ROOT / "models" / "base" / "distilbert-base-uncased"
PROCESSED  = PROJECT_ROOT / "data" / "processed"

# Fixed before any real result was seen
SEED          = 42
MAX_TOKENS    = 256     # only the start of a longer message is read
BATCH_SIZE    = 32
LEARNING_RATE = 3e-5
WEIGHT_DECAY  = 0.01
WARM_UP       = 0.1     # share of the planned steps
MAX_EPOCHS    = 4
CHECKS_PER_EPOCH = 4
PATIENCE      = 4       # checks on tune without a better AUC
TFIDF_STRENGTHS = (0.3, 1, 3, 10)
TEXT_PREPARATION = masked_and_removed.__name__      # the app prepares messages with the same function
LABELS = {0: "legitimate", 1: "phishing"}

TRAINING_SETS = ("train", "tune")


@dataclass(frozen=True)
class Paths:
    """Every file these scripts read or write, for the real run or for a sample."""
    data: Path                  # folder with the set files
    dataset: Path               # committed description of the set files
    gate: Path
    model: Path
    baseline: Path              # beside the model: the app accepts only model files there
    choices: Path
    opened: Path                # which closed sets have been used
    results: Path
    approval: Path | None       # a sample never has one

    @property
    def is_sample(self) -> bool:
        return self.approval is None


REAL = Paths(data=dataset.RAW_DIR, dataset=dataset.RESULTS, gate=PROCESSED / "message_shortcut_check_v1.json",
             model=PROJECT_ROOT / "models" / "message_model_v1",
             baseline=PROJECT_ROOT / "models" / "message_model_v1_baseline",
             choices=dataset.FROZEN, opened=dataset.OPENED,
             results=PROCESSED / "message_evaluation_v1.json",
             approval=PROCESSED / "message_model_v1.json")


def sample_paths(folder: Path) -> Paths:
    folder = Path(folder).resolve()
    if folder.is_relative_to(PROJECT_ROOT):
        raise SystemExit("A sample run must stay outside the project folder.")
    return Paths(data=folder, dataset=folder / "no_dataset.json", gate=folder / "no_gate.json", model=folder / "message_model",
                 baseline=folder / "message_model_baseline",
                 choices=folder / "choices.json", opened=folder / "opened.json",
                 results=folder / "results.json", approval=None)


def gate_passed(path: Path) -> bool:
    """Anything but a clear yes counts as no."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))["gate"]["passed"] is True
    except (OSError, ValueError, KeyError, TypeError):
        return False


def require_gate(paths: Paths) -> None:
    """The gate must have passed, and for the very files that are there now."""
    if paths.is_sample:
        return
    if not gate_passed(paths.gate):
        raise SystemExit(f"Stopped: {paths.gate.name} does not say that the shortcut gate passed.")
    checked = json.loads(paths.gate.read_text(encoding="utf-8")).get("dataset_files_sha256") or {}
    now = data_checksums(paths)
    if any(name not in now or checked.get(name) != now[name] for name in dataset.OPEN_SETS):
        raise SystemExit("Stopped: the shortcut gate was checked on other prepared messages.")
    if masking_of(paths) != masking_checksum():
        raise SystemExit("Stopped: the prepared messages were not masked by the app's own masking "
                         "(backend/nlp_engine/message_masking.py), or by another version of it.")


def masking_of(paths: Paths) -> str | None:
    """Which masking the dataset was made with, from its committed description."""
    try:
        return json.loads(paths.dataset.read_text(encoding="utf-8"))["settings"]["masking_sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def load_set(paths: Paths, name: str) -> pd.DataFrame:
    """
    One set, with the text as the models read it: masked, and the masks taken out.

    The dataset's own `load` opens a closed set once and records it.  A sample uses
    the same code on its own folder.
    """
    kept = dataset.RAW_DIR, dataset.FROZEN, dataset.OPENED
    dataset.RAW_DIR, dataset.FROZEN, dataset.OPENED = paths.data, paths.choices, paths.opened
    try:
        rows = dataset.load(name).reset_index(drop=True)
    finally:
        dataset.RAW_DIR, dataset.FROZEN, dataset.OPENED = kept
    if paths.is_sample and rows.real.any():
        raise SystemExit("A sample run accepts invented messages only.")
    rows["text"] = [remove_masks(text) for text in rows.masked]
    return rows


def data_checksums(paths: Paths) -> dict[str, str]:
    return {path.stem.removeprefix("set_"): sha256(path) for path in sorted(paths.data.glob("set_*.parquet"))}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        while block := file.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def folder_checksums(folder: Path) -> dict[str, str]:
    """SHA-256 of every file under a model folder, in the form the app's records use."""
    return {path.relative_to(folder).as_posix(): sha256(path)
            for path in sorted(folder.rglob("*")) if path.is_file()}


# ── DistilBERT ───────────────────────────────────────────────────────────────
def pick_device() -> str:
    import torch
    return "mps" if torch.backends.mps.is_available() else "cpu"


def load_classifier(folder: Path, device: str, **options):
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    safe = {"local_files_only": True, "trust_remote_code": False}
    tokenizer = AutoTokenizer.from_pretrained(str(folder), **safe)
    model = AutoModelForSequenceClassification.from_pretrained(
        str(folder), use_safetensors=True, **safe, **options)
    return tokenizer, model.to(device)


def tokenise(tokenizer, texts) -> list[list[int]]:
    return tokenizer(list(texts), truncation=True, max_length=MAX_TOKENS)["input_ids"]


def _batch(tokens: list[list[int]], padding: int, device: str):
    import torch
    # Few different widths, because the GPU prepares again for every new shape
    width = min(MAX_TOKENS, -(-max(map(len, tokens)) // 32) * 32)
    ids = torch.full((len(tokens), width), padding)
    for row, item in enumerate(tokens):
        ids[row, :len(item)] = torch.tensor(item)
    lengths = torch.tensor([len(item) for item in tokens])
    mask = (torch.arange(width)[None] < lengths[:, None]).long()
    return ids.to(device), mask.to(device)


def predict(model, tokenizer, tokens: list[list[int]], batch_size: int = 64) -> np.ndarray:
    """Phishing probability of every message."""
    import torch
    order = np.argsort([len(item) for item in tokens], kind="stable")
    scores = np.empty(len(tokens))
    device = next(model.parameters()).device
    was_training = model.training
    model.eval()
    with torch.no_grad():
        for start in range(0, len(order), batch_size):
            part = order[start:start + batch_size]
            ids, mask = _batch([tokens[i] for i in part], tokenizer.pad_token_id, device)
            logits = model(input_ids=ids, attention_mask=mask).logits.float()
            scores[part] = logits.softmax(-1)[:, 1].cpu().numpy()
    model.train(was_training)
    return scores


def _epoch_batches(lengths: np.ndarray, chance: np.random.Generator) -> list[np.ndarray]:
    """Random batches of similar length, which wastes little time on padding."""
    order = chance.permutation(len(lengths))
    pools = [order[start:start + BATCH_SIZE * 50] for start in range(0, len(order), BATCH_SIZE * 50)]
    batches = []
    for pool in pools:
        pool = pool[np.argsort(lengths[pool], kind="stable")]
        batches += [pool[start:start + BATCH_SIZE] for start in range(0, len(pool), BATCH_SIZE)]
    return [batches[i] for i in chance.permutation(len(batches))]


def fine_tune(train: pd.DataFrame, tune: pd.DataFrame, folder: Path, epochs: int) -> dict:
    """Train with early stopping on the tune AUC; the best state is saved."""
    import torch
    from sklearn.metrics import roc_auc_score
    from transformers import get_linear_schedule_with_warmup

    torch.manual_seed(SEED)
    chance = np.random.default_rng(SEED)
    device = pick_device()
    tokenizer, model = load_classifier(
        BASE_MODEL, device, num_labels=2, id2label=LABELS,
        label2id={name: value for value, name in LABELS.items()})
    tokens, tune_tokens = tokenise(tokenizer, train.text), tokenise(tokenizer, tune.text)
    lengths = np.array([len(item) for item in tokens])
    labels = train.label.to_numpy()
    weights = torch.tensor(len(labels) / (2 * np.bincount(labels, minlength=2)),
                           dtype=torch.float32, device=device)
    plain = [p for name, p in model.named_parameters() if name.endswith("bias") or "norm" in name.lower()]
    decayed = [p for name, p in model.named_parameters()
               if not (name.endswith("bias") or "norm" in name.lower())]
    optimiser = torch.optim.AdamW([{"params": decayed, "weight_decay": WEIGHT_DECAY},
                                   {"params": plain, "weight_decay": 0.0}], lr=LEARNING_RATE)
    per_epoch = -(-len(labels) // BATCH_SIZE)
    planned = per_epoch * epochs
    schedule = get_linear_schedule_with_warmup(optimiser, int(WARM_UP * planned), planned)
    every = max(1, per_epoch // CHECKS_PER_EPOCH)

    best, best_state, waited, step, checks = -1.0, None, 0, 0, []
    started = time.perf_counter()
    model.train()
    for _ in range(epochs):
        for part in _epoch_batches(lengths, chance):
            ids, mask = _batch([tokens[i] for i in part], tokenizer.pad_token_id, device)
            logits = model(input_ids=ids, attention_mask=mask).logits
            loss = torch.nn.functional.cross_entropy(
                logits, torch.tensor(labels[part], device=device), weight=weights)
            optimiser.zero_grad(set_to_none=True)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimiser.step()
            schedule.step()
            step += 1
            if step % every and step != planned:
                continue
            value = float(loss.detach())
            if not np.isfinite(value):
                raise SystemExit("Training stopped: the loss is not a number.")
            auc = float(roc_auc_score(tune.label, predict(model, tokenizer, tune_tokens)))
            checks.append({"step": step, "tune_auc": round(auc, 5), "last_loss": round(value, 4)})
            print(f"step {step}/{planned}  tune AUC {auc:.4f}  "
                  f"{time.perf_counter() - started:.0f} s", flush=True)
            if auc > best:
                best, waited = auc, 0
                best_state = {name: value.detach().cpu().clone()
                              for name, value in model.state_dict().items()}
            else:
                waited += 1
            if waited >= PATIENCE:
                break
        if waited >= PATIENCE:
            break
    model.load_state_dict(best_state)
    folder.mkdir(parents=True)
    model.to("cpu").save_pretrained(folder, safe_serialization=True)
    tokenizer.save_pretrained(folder)
    return {"best_tune_auc": round(best, 5), "steps": step, "planned_steps": planned,
            "seconds": round(time.perf_counter() - started, 1), "device": device,
            "cut_short_messages": round(float((lengths >= MAX_TOKENS).mean()), 4), "checks": checks}


# ── Baseline ─────────────────────────────────────────────────────────────────
def fit_tfidf(train: pd.DataFrame, tune: pd.DataFrame):
    """TF-IDF with logistic regression; its strength is chosen on the tune set."""
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.pipeline import make_pipeline

    words = TfidfVectorizer(ngram_range=(1, 2), min_df=min(3, 1 + len(train) // 1000),
                            sublinear_tf=True, max_features=300_000)
    seen, checked = words.fit_transform(train.text), words.transform(tune.text)
    trials = {}
    for strength in TFIDF_STRENGTHS:
        model = LogisticRegression(C=strength, class_weight="balanced", max_iter=5000).fit(
            seen, train.label)
        trials[strength] = (roc_auc_score(tune.label, model.predict_proba(checked)[:, 1]), model)
    strength = max(trials, key=lambda value: trials[value][0])
    return make_pipeline(words, trials[strength][1]), {
        "C": strength, "tune_auc": {str(c): round(float(v[0]), 5) for c, v in trials.items()}}


def train_all(paths: Paths, epochs: int = MAX_EPOCHS) -> dict:
    import joblib

    require_gate(paths)
    for folder in (paths.model, paths.baseline):
        if folder.exists():
            raise SystemExit(f"{folder} exists. A model is never replaced.")
    train, tune = (load_set(paths, name) for name in TRAINING_SETS)
    if set(train.group) & set(tune.group):
        raise SystemExit("A group of near-copies is in both train and tune.")
    for rows in (train, tune):
        if set(rows.label) != {0, 1}:
            raise SystemExit("Train and tune need both labels.")
    baseline, baseline_details = fit_tfidf(train, tune)
    details = fine_tune(train, tune, paths.model, epochs)
    paths.baseline.mkdir(parents=True)
    joblib.dump(baseline, paths.baseline / "tfidf.joblib")
    record = {
        "data_sha256": data_checksums(paths), "invented_sample": paths.is_sample,
        "rows": {name: {LABELS[label]: int(count) for label, count in rows.label.value_counts().items()}
                 for name, rows in (("train", train), ("tune", tune))},
        "settings": {"seed": SEED, "max_tokens": MAX_TOKENS, "text": TEXT_PREPARATION,
                     "masking_sha256": masking_checksum(),
                     "batch_size": BATCH_SIZE,
                     "learning_rate": LEARNING_RATE, "weight_decay": WEIGHT_DECAY,
                     "max_epochs": epochs, "patience": PATIENCE,
                     "base_model": BASE_MODEL.name,
                     "base_model_sha256": sha256(BASE_MODEL / "model.safetensors")},
        "distilbert": details, "tfidf": baseline_details}
    write_json(paths.baseline / "training.json", record)
    return record


def write_json(path: Path, content: dict) -> None:
    path.write_text(json.dumps(content, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fine-tune the message model.")
    parser.add_argument("--sample", type=Path, help="folder with invented rows, outside the project")
    parser.add_argument("--epochs", type=int, default=MAX_EPOCHS)
    options = parser.parse_args()
    chosen = sample_paths(options.sample) if options.sample else REAL
    print(json.dumps(train_all(chosen, options.epochs), indent=2))
