"""
scripts/evaluate_models.py
===========================
Standalone evaluation script for both PhishGuard Pro models.
Intended for Chapter 4 (Testing & Evaluation) of the final year report.

Run from the project root:
    source venv/bin/activate
    python scripts/evaluate_models.py

What this script does
----------------------
  1. Load the trained XGBoost model from models/
  2. Load the fine-tuned DistilBERT model from models/distilbert_phishing/
  3. Load the feature CSV or re-extract features from cached URLs
  4. Load the email dataset CSV
  5. Evaluate XGBoost on URL test set:
       - Confusion matrix
       - Full classification report
       - AUC-ROC
       - Per-sample inference latency
  6. Evaluate DistilBERT on email test set:
       - Same metrics
  7. Run end-to-end pipeline on 10 hand-crafted test inputs (5 phishing, 5 legit)
  8. Save all results to data/processed/evaluation_results.txt
  9. Print a formatted console report suitable for Chapter 4

Output file: data/processed/evaluation_results.txt
"""

import sys
import time
import io
from pathlib import Path
from datetime import datetime

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import warnings
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
import torch

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, classification_report,
    confusion_matrix,
)

from backend.url_extractor.feature_extractor import extract_features, FEATURE_NAMES
from backend.nlp_engine.preprocessor import clean_text
from backend.utils.logger import get_logger
from config.settings import settings

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
PROCESSED_DIR  = settings.DATA_PROCESSED_DIR
FEATURE_CSV    = PROCESSED_DIR / "url_features.csv"
EMAIL_CSV      = PROCESSED_DIR / "email_dataset.csv"
RESULTS_FILE   = PROCESSED_DIR / "evaluation_results.txt"
MODEL_XGB      = settings.XGBOOST_MODEL_PATH
MODEL_BERT     = settings.DISTILBERT_MODEL_PATH

RANDOM_STATE   = 42
TEST_SIZE      = 0.20
MAX_LENGTH     = 512

# ---------------------------------------------------------------------------
# End-to-end test inputs for section 7
# ---------------------------------------------------------------------------
E2E_SAMPLES = [
    # (input_text_or_url, is_url, true_label, description)
    (
        "http://paypal-secure-login.tk/verify?user=abc123",
        True, "phishing",
        "Classic PayPal phishing URL with suspicious domain and /verify path",
    ),
    (
        "Your Apple ID has been locked. Verify your account immediately to avoid permanent deletion.",
        False, "phishing",
        "URGENCY + FEAR cue email with brand impersonation",
    ),
    (
        "Congratulations! You've won a £500 Amazon gift card. Click here to claim your prize now!",
        False, "phishing",
        "REWARD_BAITING with time pressure",
    ),
    (
        "http://192.168.1.1/admin/login.php?redirect=paypal.com",
        True, "phishing",
        "IP-address URL with redirect parameter (classic MitM phishing)",
    ),
    (
        "We noticed unauthorised access to your bank account. Confirm your identity or face legal action.",
        False, "phishing",
        "FEAR + legal threat combination",
    ),
    (
        "https://www.bbc.co.uk/news/technology",
        True, "legitimate",
        "Well-known news domain with HTTPS and simple path",
    ),
    (
        "Hi Sarah, I've attached the quarterly sales report for your review. Let me know if you need changes.",
        False, "legitimate",
        "Normal business email with no suspicious content",
    ),
    (
        "https://github.com/login?return_to=%2Fdashboard",
        True, "legitimate",
        "GitHub login with query parameter — legitimate though has 'login'",
    ),
    (
        "Your Amazon order #113-4567890 has shipped. Expected delivery: Friday 7 June.",
        False, "legitimate",
        "Routine order confirmation email",
    ),
    (
        "https://stackoverflow.com/questions/12345/how-to-validate-urls-in-python",
        True, "legitimate",
        "Legitimate long URL with subdirectory — entropy could look suspicious",
    ),
]


# ---------------------------------------------------------------------------
# Helper — output buffer (writes to both console and file)
# ---------------------------------------------------------------------------

class _Tee:
    """Write to both a StringIO buffer and stdout simultaneously."""
    def __init__(self):
        self._buf = io.StringIO()

    def write(self, msg: str) -> None:
        print(msg)
        self._buf.write(msg + "\n")

    def getvalue(self) -> str:
        return self._buf.getvalue()


out = _Tee()


def _section(title: str) -> None:
    out.write("\n" + "━" * 64)
    out.write(f"  {title}")
    out.write("━" * 64)


def _cm_table(cm: np.ndarray) -> None:
    out.write("  Confusion Matrix (rows=Actual, cols=Predicted):")
    out.write(f"                Pred: Legit   Pred: Phish")
    out.write(f"  Actual Legit   {cm[0,0]:>8,}   {cm[0,1]:>8,}")
    out.write(f"  Actual Phish   {cm[1,0]:>8,}   {cm[1,1]:>8,}")


# ---------------------------------------------------------------------------
# Section 1 — XGBoost evaluation
# ---------------------------------------------------------------------------

def evaluate_xgboost() -> dict:
    """Load XGBoost model and evaluate on the held-out URL test set."""
    _section("1. XGBOOST URL CLASSIFIER — EVALUATION")

    if not MODEL_XGB.exists():
        out.write(f"  ✗ Model not found at {MODEL_XGB}")
        out.write("    Run scripts/train_xgboost.py first.")
        return {}

    if not FEATURE_CSV.exists():
        out.write(f"  ✗ Feature CSV not found at {FEATURE_CSV}")
        out.write("    Run scripts/train_xgboost.py first.")
        return {}

    try:
        import xgboost as xgb
    except ImportError:
        out.write("  ✗ xgboost not installed.")
        return {}

    # Load model
    booster = xgb.Booster()
    booster.load_model(str(MODEL_XGB))
    out.write(f"  Model loaded: {MODEL_XGB}")

    # Load features
    df = pd.read_csv(FEATURE_CSV)
    for col in FEATURE_NAMES:
        if col not in df.columns:
            df[col] = 0
    df["label"] = df["label"].astype(int)

    X = df[FEATURE_NAMES].fillna(0).astype(float)
    y = df["label"]

    _, X_test, _, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, stratify=y, random_state=RANDOM_STATE
    )
    out.write(f"  Test set size: {len(X_test):,} URLs")
    n_phish = int(y_test.sum())
    baseline = max(n_phish, len(y_test) - n_phish) / len(y_test)
    out.write(f"  Always guessing the larger class would score {baseline*100:.1f}%")

    dtest = xgb.DMatrix(X_test, label=y_test, feature_names=FEATURE_NAMES)

    # Timed inference
    t0 = time.perf_counter()
    probs = booster.predict(dtest)
    latency_ms = (time.perf_counter() - t0) * 1000

    preds = (probs >= 0.5).astype(int)

    acc  = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds, zero_division=0)
    rec  = recall_score(y_test, preds,    zero_division=0)
    f1   = f1_score(y_test, preds,        zero_division=0)
    auc  = roc_auc_score(y_test, probs)
    cm   = confusion_matrix(y_test, preds)

    out.write(f"\n  Accuracy      : {acc*100:.4f}%")
    out.write(f"  Precision     : {prec*100:.4f}%")
    out.write(f"  Recall        : {rec*100:.4f}%")
    out.write(f"  F1-Score      : {f1*100:.4f}%")
    out.write(f"  AUC-ROC       : {auc*100:.4f}%")
    out.write(f"  Total latency : {latency_ms:.1f}ms for {len(X_test):,} samples")
    out.write(f"  Per-sample    : {latency_ms/len(X_test)*1000:.3f}µs / URL")

    out.write("")
    _cm_table(cm)

    out.write(f"\n  Full Classification Report:")
    report = classification_report(
        y_test, preds, target_names=["legitimate", "phishing"]
    )
    for line in report.splitlines():
        out.write("    " + line)

    return {"accuracy": acc, "precision": prec, "recall": rec, "f1": f1, "auc": auc}


# ---------------------------------------------------------------------------
# Section 2 — DistilBERT evaluation
# ---------------------------------------------------------------------------

def evaluate_distilbert() -> dict:
    """Load fine-tuned DistilBERT and evaluate on the held-out email test set."""
    _section("2. DISTILBERT NLP CLASSIFIER — EVALUATION")

    if not MODEL_BERT.exists():
        out.write(f"  ✗ Model not found at {MODEL_BERT}")
        out.write("    Run scripts/train_distilbert.py first.")
        return {}

    if not EMAIL_CSV.exists():
        out.write(f"  ✗ Email CSV not found at {EMAIL_CSV}")
        out.write("    Run scripts/train_distilbert.py first.")
        return {}

    try:
        from transformers import DistilBertTokenizerFast, DistilBertForSequenceClassification
    except ImportError:
        out.write("  ✗ transformers not installed.")
        return {}

    df = pd.read_csv(EMAIL_CSV)
    df["text"]  = df["text"].astype(str)
    df["label"] = df["label"].astype(int)
    df = df.dropna(subset=["text"]).reset_index(drop=True)

    X_train, X_test, _, y_test = train_test_split(
        df["text"].tolist(), df["label"].tolist(),
        test_size=TEST_SIZE, stratify=df["label"], random_state=RANDOM_STATE,
    )
    out.write(f"  Test set size: {len(X_test):,} emails")
    seen = set(X_train)
    repeated = sum(text in seen for text in X_test)
    out.write(f"  Test emails whose exact text is also in the training set: {repeated:,}")
    if repeated:
        out.write("  ⚠ These scores do not show how the model does on emails it has not seen.")

    tokenizer = DistilBertTokenizerFast.from_pretrained(str(MODEL_BERT))
    model     = DistilBertForSequenceClassification.from_pretrained(str(MODEL_BERT))
    model.eval()

    device = (
        "mps"  if torch.backends.mps.is_available() else
        "cuda" if torch.cuda.is_available()          else
        "cpu"
    )
    model.to(device)
    out.write(f"  Device: {device}")

    # Batch inference
    batch_size = 16
    all_probs: list[float] = []

    t0 = time.perf_counter()
    for i in range(0, len(X_test), batch_size):
        batch = X_test[i: i + batch_size]
        enc   = tokenizer(
            batch, truncation=True, padding=True,
            max_length=MAX_LENGTH, return_tensors="pt"
        )
        enc = {k: v.to(device) for k, v in enc.items()}
        with torch.no_grad():
            logits = model(**enc).logits
        probs_batch = torch.softmax(logits, dim=-1)[:, 1].cpu().numpy()
        all_probs.extend(probs_batch.tolist())

    latency_ms = (time.perf_counter() - t0) * 1000

    probs_np = np.array(all_probs)
    preds    = (probs_np >= 0.5).astype(int)

    acc  = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds, zero_division=0)
    rec  = recall_score(y_test, preds,    zero_division=0)
    f1   = f1_score(y_test, preds,        zero_division=0)
    auc  = roc_auc_score(y_test, probs_np)
    cm   = confusion_matrix(y_test, preds)

    out.write(f"\n  Accuracy      : {acc*100:.4f}%")
    out.write(f"  Precision     : {prec*100:.4f}%")
    out.write(f"  Recall        : {rec*100:.4f}%")
    out.write(f"  F1-Score      : {f1*100:.4f}%")
    out.write(f"  AUC-ROC       : {auc*100:.4f}%")
    out.write(f"  Total latency : {latency_ms:.1f}ms for {len(X_test):,} samples")
    out.write(f"  Per-sample    : {latency_ms/len(X_test):.2f}ms / email")

    out.write("")
    _cm_table(cm)

    out.write(f"\n  Full Classification Report:")
    report = classification_report(
        y_test, preds, target_names=["legitimate", "phishing"]
    )
    for line in report.splitlines():
        out.write("    " + line)

    return {"accuracy": acc, "precision": prec, "recall": rec, "f1": f1, "auc": auc}


# ---------------------------------------------------------------------------
# Section 3 — End-to-end pipeline test
# ---------------------------------------------------------------------------

def evaluate_end_to_end() -> None:
    """Run 10 hand-crafted inputs through the complete PhishGuard pipeline."""
    _section("3. END-TO-END PIPELINE — 10 SAMPLE INPUTS")

    try:
        from backend.url_extractor.feature_extractor import extract_features, FEATURE_NAMES
        from backend.nlp_engine.distilbert_classifier import DistilBertClassifier
        from backend.utils.helpers import sanitise_url, is_valid_url
        import xgboost as xgb

        clf = DistilBertClassifier()
        xgb_model = None
        if MODEL_XGB.exists():
            xgb_model = xgb.Booster()
            xgb_model.load_model(str(MODEL_XGB))
    except Exception as exc:
        out.write(f"  ✗ Could not load pipeline: {exc}")
        return

    out.write(f"  {'#':<3} {'Input (truncated)':<48} {'True':<10} {'Pred':<12} {'Score':>6}")
    out.write("  " + "─" * 84)

    correct = 0
    for idx, (text, is_url_input, true_label, description) in enumerate(E2E_SAMPLES, 1):
        try:
            score: float = 0.0

            if is_url_input and xgb_model:
                clean = sanitise_url(text)
                feats = extract_features(clean)
                feat_row = pd.DataFrame([{k: feats.get(k, 0) for k in FEATURE_NAMES}])
                dm    = xgb.DMatrix(feat_row)
                score = float(xgb_model.predict(dm)[0])
            else:
                result = clf.predict(text)
                score  = result["probability"]

            pred_label = "phishing" if score >= 0.5 else "legitimate"
            is_correct = pred_label == true_label
            if is_correct:
                correct += 1

            mark = "✓" if is_correct else "✗"
            short_input = text[:46] + ".." if len(text) > 48 else text
            out.write(
                f"  {mark} {idx:<2} {short_input:<48} "
                f"{true_label:<10} {pred_label:<12} {score:>6.3f}"
            )
            out.write(f"       → {description}")
            out.write("")

        except Exception as exc:
            out.write(f"  ✗ [{idx}] Pipeline error: {exc}")

    accuracy = correct / len(E2E_SAMPLES)
    out.write("  " + "─" * 84)
    out.write(f"  End-to-end accuracy: {correct}/{len(E2E_SAMPLES)} correct ({accuracy*100:.0f}%)")


# ---------------------------------------------------------------------------
# Section 4 — Comparison table
# ---------------------------------------------------------------------------

def print_comparison(xgb_results: dict, bert_results: dict) -> None:
    _section("4. COMPARISON WITH PUBLISHED BASELINES")

    out.write("  ┌──────────────────────────────────────────────────────────────┐")
    out.write("  │  Model                  │ Accuracy │   F1    │  AUC-ROC      │")
    out.write("  ├──────────────────────────────────────────────────────────────┤")
    out.write("  │  Alsariera et al. 2024  │  99.89%  │  99.88% │   99.94%      │")

    xgb_acc = f"{xgb_results.get('accuracy',0)*100:.2f}%" if xgb_results else " N/A "
    xgb_f1  = f"{xgb_results.get('f1',0)*100:.2f}%"      if xgb_results else " N/A "
    xgb_auc = f"{xgb_results.get('auc',0)*100:.2f}%"     if xgb_results else " N/A "
    out.write(f"  │  PhishGuard XGBoost     │ {xgb_acc:>7}  │ {xgb_f1:>6}  │  {xgb_auc:>7}      │")
    out.write("  ├──────────────────────────────────────────────────────────────┤")
    out.write("  │  Atawneh & Aljehani 2023│  99.61%  │  99.60% │   99.58%      │")

    bert_acc = f"{bert_results.get('accuracy',0)*100:.2f}%" if bert_results else " N/A "
    bert_f1  = f"{bert_results.get('f1',0)*100:.2f}%"      if bert_results else " N/A "
    bert_auc = f"{bert_results.get('auc',0)*100:.2f}%"     if bert_results else " N/A "
    out.write(f"  │  PhishGuard DistilBERT  │ {bert_acc:>7}  │ {bert_f1:>6}  │  {bert_auc:>7}      │")
    out.write("  └──────────────────────────────────────────────────────────────┘")
    out.write("")
    out.write("  Notes for Chapter 4:")
    out.write(f"  • XGBoost uses {len(FEATURE_NAMES)} lexical URL features — baselines use 87+ features")
    out.write("    including WHOIS, DNS, and page content. Adding those features")
    out.write("    would close the gap but was excluded for real-time performance.")
    out.write("  • DistilBERT is 40% smaller than BERT-base and 2x faster on CPU,")
    out.write("    making it a valid architectural trade-off for a live API.")
    out.write("  • The published models were tested on other data sets, so these")
    out.write("    figures are not a like-for-like comparison.")
    out.write("  • The combined fusion pipeline (URL + NLP + similarity) provides")
    out.write("    broader coverage than either model alone.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    out.write("\n" + "━"*64)
    out.write("  PhishGuard Pro — Model Evaluation Report")
    out.write(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    out.write("━"*64)

    xgb_results  = evaluate_xgboost()
    bert_results = evaluate_distilbert()
    evaluate_end_to_end()
    print_comparison(xgb_results, bert_results)

    # Save results to file
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_FILE.write_text(out.getvalue(), encoding="utf-8")
    print(f"\n  ✓ Full evaluation report saved → {RESULTS_FILE}")
