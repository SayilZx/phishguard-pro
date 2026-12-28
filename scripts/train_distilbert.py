"""
scripts/train_distilbert.py
============================
The first fine-tuning pipeline, kept as a record.  scripts/train_message_model.py
replaces it.

The model it makes is never approved for the app: the data is not real mail (see
the fallback below) and was never tested on unseen sources.  It is saved to its
own folder, models/distilbert_phishing/, which the app does not use, and the
script stops if that folder already holds anything.

It no longer runs: Trainer needs the package accelerate, which was never listed, and the
transformers version in requirements-training.txt has dropped options that it uses.

Pipeline
--------
  1. Download / load Ling spam phishing email dataset (CSV via GitHub)
  2. Download / load Enron legitimate email dataset (subset)
  3. Preprocess all texts through the NLP preprocessor pipeline
  4. 80 / 20 stratified train / test split
  5. Tokenise with DistilBertTokenizerFast (max_length=512)
  6. Fine-tune distilbert-base-uncased with HuggingFace Trainer
  7. Evaluate: Accuracy, Precision, Recall, F1-Score, AUC-ROC
  8. Save fine-tuned model → models/distilbert_phishing/
  9. Print comparison against Atawneh & Aljehani (2023) baseline (99.61%)

M1 Mac notes
------------
  - device_map is not set — HuggingFace will auto-select MPS (Apple Metal)
    if torch.backends.mps.is_available(), else CPU.
  - fp16 is disabled on MPS (unsupported); bf16 is used on MPS instead.
  - batch size 8 is safe for M1 8 GB; reduce to 4 if you see OOM errors.

Datasets
--------
  Phishing emails:
    Ling Spam Phishing — https://raw.githubusercontent.com/
    MWiechmann/spam_ham_dataset/master/spam_ham_dataset.csv
    (Label column: "label_num"  1=spam/phishing  0=ham/legitimate)

  Legitimate emails (Enron subset):
    https://raw.githubusercontent.com/mshukla81/email-data/
    master/enron_05_17_2015_with_labels_v2.csv
    (Label column: "spam/ham"   spam=phishing   ham=legitimate)
"""

import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import warnings
warnings.filterwarnings("ignore")

import requests
import pandas as pd
import numpy as np
from tqdm import tqdm

import torch
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, classification_report,
    confusion_matrix,
)
from transformers import (
    DistilBertTokenizerFast,
    DistilBertForSequenceClassification,
    Trainer,
    TrainingArguments,
    EarlyStoppingCallback,
)
from torch.utils.data import Dataset

from backend.nlp_engine.preprocessor import clean_text
from backend.utils.logger import get_logger
from config.settings import settings

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
RAW_DIR       = settings.DATA_RAW_DIR
PROCESSED_DIR = settings.DATA_PROCESSED_DIR
MODELS_DIR    = PROJECT_ROOT / "models"
# Fixed, not a setting: the folder in the settings is for the approved model
MODEL_SAVE    = MODELS_DIR / "distilbert_phishing"
EMAIL_CSV     = PROCESSED_DIR / "email_dataset.csv"

for d in (RAW_DIR, PROCESSED_DIR):
    d.mkdir(parents=True, exist_ok=True)


def prepare_output_folder(folder: Path) -> None:
    """Create the output folder, or stop if it already holds anything."""
    if folder.is_symlink() or (folder.exists() and (
            not folder.is_dir() or any(folder.iterdir()))):
        raise SystemExit(f"{folder} already holds files. Move them away first: nothing is replaced.")
    folder.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Hyperparameters — tuned for M1 Mac CPU/MPS
# ---------------------------------------------------------------------------
MODEL_NAME     = settings.DISTILBERT_BASE_MODEL   # "distilbert-base-uncased"
MAX_LENGTH     = 512
BATCH_SIZE     = 8       # reduce to 4 if OOM on M1 8 GB
NUM_EPOCHS     = 3
LEARNING_RATE  = 2e-5
WARMUP_RATIO   = 0.1
WEIGHT_DECAY   = 0.01
TRAIN_SIZE     = 0.80
RANDOM_STATE   = 42
MAX_SAMPLES    = 5_000   # cap per class to keep training time reasonable

ID2LABEL = {0: "legitimate", 1: "phishing"}
LABEL2ID = {"legitimate": 0, "phishing": 1}

# ---------------------------------------------------------------------------
# Device detection
# ---------------------------------------------------------------------------

def _get_device() -> str:
    if torch.backends.mps.is_available():
        print("  [device] Apple MPS (Metal) detected — using GPU acceleration")
        return "mps"
    if torch.cuda.is_available():
        print("  [device] CUDA GPU detected")
        return "cuda"
    print("  [device] CPU only")
    return "cpu"

DEVICE = _get_device()

# ---------------------------------------------------------------------------
# Step 1 — Download and load datasets
# ---------------------------------------------------------------------------

LING_SPAM_URL   = (
    "https://raw.githubusercontent.com/MWiechmann/"
    "spam_ham_dataset/master/spam_ham_dataset.csv"
)
LING_SPAM_CACHE = RAW_DIR / "ling_spam.csv"

ENRON_URL       = (
    "https://raw.githubusercontent.com/mshukla81/"
    "email-data/master/enron_05_17_2015_with_labels_v2.csv"
)
ENRON_CACHE     = RAW_DIR / "enron_emails.csv"


def _download_csv(url: str, cache: Path, label: str) -> pd.DataFrame | None:
    if cache.exists():
        print(f"  [cache] {label} at {cache}")
    else:
        print(f"  [download] {label} …")
        try:
            resp = requests.get(url, timeout=60)
            resp.raise_for_status()
            cache.write_bytes(resp.content)
            print(f"  [ok] Saved {cache.stat().st_size // 1024} KB")
        except Exception as exc:
            print(f"  [warning] Download failed: {exc}")
            return None
    try:
        return pd.read_csv(cache, on_bad_lines="skip")
    except Exception as exc:
        print(f"  [warning] Could not parse {cache}: {exc}")
        return None


def load_dataset() -> pd.DataFrame:
    """
    Load, merge and balance phishing + legitimate email datasets.
    Returns a DataFrame with columns: text (str), label (int 0/1).
    """
    records: list[dict] = []

    # ── Ling Spam (phishing = label_num == 1) ───────────────────────────────
    df_ling = _download_csv(LING_SPAM_URL, LING_SPAM_CACHE, "Ling Spam")
    if df_ling is not None:
        # Dataset has columns: label, label_num, text
        text_col = "text" if "text" in df_ling.columns else df_ling.columns[-1]
        label_col = "label_num" if "label_num" in df_ling.columns else "label"
        for _, row in df_ling.iterrows():
            try:
                raw_label = row[label_col]
                lbl = 1 if int(raw_label) == 1 else 0
                records.append({"text": str(row[text_col]), "label": lbl})
            except Exception:
                continue
        print(f"  Ling Spam: {len(records)} emails loaded")

    # ── Enron (ham = legitimate = 0) ────────────────────────────────────────
    enron_start = len(records)
    df_enron = _download_csv(ENRON_URL, ENRON_CACHE, "Enron emails")
    if df_enron is not None:
        text_col  = next((c for c in df_enron.columns if "body" in c.lower()
                          or "text" in c.lower() or "message" in c.lower()), None)
        label_col = next((c for c in df_enron.columns if "spam" in c.lower()
                          or "ham"  in c.lower() or "label" in c.lower()), None)
        if text_col and label_col:
            for _, row in df_enron.iterrows():
                try:
                    raw = str(row[label_col]).strip().lower()
                    lbl = 1 if raw in ("spam", "1", "phishing") else 0
                    records.append({"text": str(row[text_col]), "label": lbl})
                except Exception:
                    continue
            print(f"  Enron: {len(records) - enron_start} emails loaded")

    # ── Fallback built-in examples ───────────────────────────────────────────
    if not records:
        print("  [fallback] Using built-in sample dataset: 10 sentences repeated 50 times.")
        print("  [warning] Test scores on it say nothing about real emails, because the")
        print("            training and test sets contain the same sentences.")
        records = _builtin_samples()

    df = pd.DataFrame(records)
    df = df.dropna(subset=["text"]).reset_index(drop=True)
    df["text"] = df["text"].astype(str)

    phishing = df[df["label"] == 1].sample(
        min(MAX_SAMPLES, (df["label"] == 1).sum()), random_state=RANDOM_STATE
    )
    legit = df[df["label"] == 0].sample(
        min(MAX_SAMPLES, (df["label"] == 0).sum()), random_state=RANDOM_STATE
    )
    balanced = pd.concat([phishing, legit]).sample(
        frac=1, random_state=RANDOM_STATE
    ).reset_index(drop=True)

    print(f"\n  Balanced dataset: {len(balanced):,} emails  "
          f"(phishing={len(phishing):,}  legitimate={len(legit):,})")
    return balanced


def _builtin_samples() -> list[dict]:
    """Minimal built-in dataset used when all downloads fail."""
    return [
        {"text": "Dear customer, your account has been suspended. Click here to verify your PayPal account immediately.", "label": 1},
        {"text": "URGENT: Unusual login detected on your Apple ID. Confirm your identity now to avoid account termination.", "label": 1},
        {"text": "Congratulations! You have been selected as our lucky winner. Claim your $1,000 gift card now.", "label": 1},
        {"text": "Your bank account has been compromised. Please click the link below to secure your account.", "label": 1},
        {"text": "Action required: Update your payment information to avoid service interruption.", "label": 1},
        {"text": "Hi John, please find the meeting notes from Tuesday attached to this email.", "label": 0},
        {"text": "Your Amazon order #123-456 has shipped. Expected delivery: Thursday, June 6.", "label": 0},
        {"text": "Thanks for subscribing to our newsletter. You can unsubscribe at any time.", "label": 0},
        {"text": "The quarterly report is ready for your review. Please let me know if you have questions.", "label": 0},
        {"text": "Your GitHub pull request has been approved and merged into main.", "label": 0},
    ] * 50   # repeat to give the model enough examples


# ---------------------------------------------------------------------------
# Step 2 — Preprocessing
# ---------------------------------------------------------------------------

def preprocess_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """Apply the NLP preprocessor pipeline to all email texts."""
    print(f"\n  Preprocessing {len(df):,} emails …")
    cleaned = []
    for text in tqdm(df["text"], unit="email"):
        cleaned.append(clean_text(str(text), lowercase=False))

    df = df.copy()
    df["text"] = cleaned
    # Drop rows that are empty after cleaning
    df = df[df["text"].str.strip().str.len() > 10].reset_index(drop=True)
    print(f"  After cleaning: {len(df):,} emails remain.")

    df.to_csv(EMAIL_CSV, index=False)
    print(f"  Processed dataset saved → {EMAIL_CSV}")
    return df


# ---------------------------------------------------------------------------
# Step 3 — PyTorch Dataset
# ---------------------------------------------------------------------------

class EmailDataset(Dataset):
    """PyTorch Dataset wrapping tokenised email texts."""

    def __init__(self, texts: list[str], labels: list[int], tokenizer) -> None:
        self.encodings = tokenizer(
            texts,
            truncation=True,
            padding=True,
            max_length=MAX_LENGTH,
            return_tensors="pt",
        )
        self.labels = labels

    def __len__(self) -> int:
        return len(self.labels)

    def __getitem__(self, idx: int) -> dict:
        item = {k: v[idx] for k, v in self.encodings.items()}
        item["labels"] = torch.tensor(self.labels[idx], dtype=torch.long)
        return item


# ---------------------------------------------------------------------------
# Step 4 — Compute metrics callback for Trainer
# ---------------------------------------------------------------------------

def _preprocess_logits(logits, labels):
    """Convert raw logits to [probs_class1, preds] on-device before collection.
    This avoids jagged-array shape issues when the MPS Trainer gathers batches."""
    if isinstance(logits, tuple):
        logits = logits[0]
    probs = torch.softmax(logits.float(), dim=-1)[:, 1]   # shape (N,)
    preds = (probs >= 0.5).long()                          # shape (N,)
    # Stack so Trainer collects a (N, 2) array: col0=prob, col1=pred
    return torch.stack([probs, preds.float()], dim=1)


def _compute_metrics(eval_pred) -> dict:
    import numpy as _np
    stacked, labels = eval_pred           # stacked: (N, 2) numpy array
    stacked = _np.array(stacked)
    if stacked.ndim == 1:
        # fallback: shouldn't happen, but handle gracefully
        stacked = stacked.reshape(-1, 2)
    probs = stacked[:, 0]
    preds = stacked[:, 1].astype(int)
    return {
        "accuracy":  round(accuracy_score(labels, preds),  4),
        "precision": round(precision_score(labels, preds, zero_division=0), 4),
        "recall":    round(recall_score(labels, preds,    zero_division=0), 4),
        "f1":        round(f1_score(labels, preds,        zero_division=0), 4),
        "auc_roc":   round(roc_auc_score(labels, probs),  4),
    }


# ---------------------------------------------------------------------------
# Step 5 — Train
# ---------------------------------------------------------------------------

def train(df: pd.DataFrame) -> None:
    """Tokenise, fine-tune, evaluate, and save the DistilBERT model."""

    # ── Split ────────────────────────────────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"].tolist(),
        df["label"].tolist(),
        test_size=1 - TRAIN_SIZE,
        stratify=df["label"],
        random_state=RANDOM_STATE,
    )
    print(f"\n  Train: {len(X_train):,}  |  Test: {len(X_test):,}")

    # ── Tokeniser ────────────────────────────────────────────────────────────
    print(f"  Loading tokeniser: {MODEL_NAME} …")
    tokenizer = DistilBertTokenizerFast.from_pretrained(MODEL_NAME)

    train_dataset = EmailDataset(X_train, y_train, tokenizer)
    test_dataset  = EmailDataset(X_test,  y_test,  tokenizer)

    # ── Model ────────────────────────────────────────────────────────────────
    print(f"  Loading model: {MODEL_NAME} …")
    model = DistilBertForSequenceClassification.from_pretrained(
        MODEL_NAME,
        num_labels=2,
        id2label=ID2LABEL,
        label2id=LABEL2ID,
        output_attentions=True,    # enable for cue detection in routes
    )

    # ── Training arguments ───────────────────────────────────────────────────
    # bf16 on MPS requires PyTorch >= 2.6.0; disable mixed precision if older
    import torch as _torch
    _pt_version = tuple(int(x) for x in _torch.__version__.split(".")[:2])
    use_bf16 = (DEVICE == "mps") and (_pt_version >= (2, 6))
    use_fp16 = (DEVICE == "cuda")

    training_args = TrainingArguments(
        output_dir                  = str(MODEL_SAVE / "checkpoints"),
        num_train_epochs            = NUM_EPOCHS,
        per_device_train_batch_size = BATCH_SIZE,
        per_device_eval_batch_size  = BATCH_SIZE * 2,
        learning_rate               = LEARNING_RATE,
        warmup_ratio                = WARMUP_RATIO,
        weight_decay                = WEIGHT_DECAY,
        evaluation_strategy         = "epoch",
        save_strategy               = "epoch",
        load_best_model_at_end      = True,
        metric_for_best_model       = "f1",
        greater_is_better           = True,
        fp16                        = use_fp16,
        bf16                        = use_bf16,
        logging_steps               = 20,
        report_to                   = "none",    # disable W&B / TensorBoard
        seed                        = RANDOM_STATE,
        dataloader_num_workers      = 0,         # 0 is safest on macOS
    )

    trainer = Trainer(
        model                       = model,
        args                        = training_args,
        train_dataset               = train_dataset,
        eval_dataset                = test_dataset,
        preprocess_logits_for_metrics = _preprocess_logits,
        compute_metrics = _compute_metrics,
        callbacks       = [EarlyStoppingCallback(early_stopping_patience=2)],
    )

    # ── Fine-tune ────────────────────────────────────────────────────────────
    print(f"\n  Fine-tuning DistilBERT for {NUM_EPOCHS} epochs …")
    print(f"  Device: {DEVICE}  |  Batch: {BATCH_SIZE}  |  LR: {LEARNING_RATE}")
    t0 = time.perf_counter()
    trainer.train()
    elapsed = time.perf_counter() - t0
    print(f"  Fine-tuning complete in {elapsed/60:.1f} minutes.")

    # ── Final evaluation ──────────────────────────────────────────────────────
    print("\n  Running final evaluation on test set …")
    eval_results = trainer.evaluate(test_dataset)

    acc   = eval_results.get("eval_accuracy",  0.0)
    prec  = eval_results.get("eval_precision", 0.0)
    rec   = eval_results.get("eval_recall",    0.0)
    f1    = eval_results.get("eval_f1",        0.0)
    auc   = eval_results.get("eval_auc_roc",   0.0)

    # Get predictions for confusion matrix
    preds_output = trainer.predict(test_dataset)
    logits       = preds_output.predictions
    probs_np     = torch.softmax(torch.tensor(logits), dim=-1)[:, 1].numpy()
    preds_np     = (probs_np >= 0.5).astype(int)
    cm           = confusion_matrix(y_test, preds_np)

    _print_results(acc, prec, rec, f1, auc, cm, len(X_test))

    # ── Save model and tokeniser ─────────────────────────────────────────────
    trainer.save_model(str(MODEL_SAVE))
    tokenizer.save_pretrained(str(MODEL_SAVE))
    print(f"\n  ✓ Fine-tuned model saved → {MODEL_SAVE}")
    print(f"  ✓ Tokeniser saved → {MODEL_SAVE}")


def _print_results(acc, prec, rec, f1, auc, cm, n_test: int) -> None:
    sep = "─" * 62
    print(f"\n{'━'*62}")
    print("  DISTILBERT NLP CLASSIFIER — EVALUATION RESULTS")
    print(f"{'━'*62}")
    print(f"  Test samples  : {n_test:,}")
    print(sep)
    print(f"  Accuracy      : {acc*100:.2f}%")
    print(f"  Precision     : {prec*100:.2f}%")
    print(f"  Recall        : {rec*100:.2f}%")
    print(f"  F1-Score      : {f1*100:.2f}%")
    print(f"  AUC-ROC       : {auc*100:.2f}%")
    print(sep)
    print("  Confusion Matrix:")
    print(f"    TN={cm[0,0]:>6}   FP={cm[0,1]:>6}")
    print(f"    FN={cm[1,0]:>6}   TP={cm[1,1]:>6}")
    print(sep)
    print("  ┌─ Comparison against published baseline ─────────────┐")
    print("  │  Atawneh & Aljehani (2023) — BERT fine-tuned on     │")
    print("  │  phishing email + Enron dataset:                     │")
    print("  │    Accuracy 99.61%  |  F1 99.60%  |  AUC 99.58%     │")
    print("  │                                                      │")
    print(f"  │  PhishGuard Pro DistilBERT (this run):               │")
    print(f"  │    Accuracy {acc*100:5.2f}%  |  F1 {f1*100:5.2f}%  "
          f"|  AUC {auc*100:5.2f}%     │")
    print("  │                                                      │")
    print("  │  DistilBERT is 40% smaller than BERT-base and runs  │")
    print("  │  2x faster on CPU — an acceptable trade-off for a   │")
    print("  │  real-time API endpoint.                            │")
    print("  └──────────────────────────────────────────────────────┘")
    print(f"{'━'*62}\n")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    prepare_output_folder(MODEL_SAVE)
    print("\n" + "━"*62)
    print("  PhishGuard Pro — DistilBERT Fine-Tuning Pipeline")
    print("━"*62)

    print("\n[1/3] Loading email datasets …")
    df_raw = load_dataset()

    print("\n[2/3] Preprocessing …")
    if EMAIL_CSV.exists():
        print(f"  [cache] Found existing processed CSV at {EMAIL_CSV}")
        df = pd.read_csv(EMAIL_CSV)
        df["text"]  = df["text"].astype(str)
        df["label"] = df["label"].astype(int)
        df = df.dropna(subset=["text"]).reset_index(drop=True)
        print(f"  Loaded {len(df):,} emails from cache.")
    else:
        df = preprocess_dataset(df_raw)

    print("\n[3/3] Fine-tuning …")
    train(df)
