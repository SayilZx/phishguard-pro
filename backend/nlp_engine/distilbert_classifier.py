"""
backend/nlp_engine/distilbert_classifier.py
============================================
DistilBERT-based phishing text classifier for PhishGuard Pro.

Architecture
------------
The classifier is a singleton: the model and tokenizer are loaded once
when this module is first imported and held in memory for the lifetime of
the Flask process.  Every subsequent call to predict() or predict_with_cues()
hits the already-loaded weights — no disk I/O per request.

Model loading strategy (in priority order)
-------------------------------------------
1. Fine-tuned checkpoint at settings.DISTILBERT_MODEL_PATH
   (written by scripts/train_distilbert.py after fine-tuning)
2. Base 'distilbert-base-uncased' from HuggingFace Hub / local cache
   (used automatically if the fine-tuned checkpoint is not yet available)

Fallback mode
-------------
If NEITHER a fine-tuned model NOR a network connection is available (cold
offline start), the classifier enters KEYWORD_ONLY mode.  In this mode,
predict() uses a hand-crafted keyword scoring heuristic instead of the
neural network.  The score is less accurate but the API never crashes.

Public API
----------
    from backend.nlp_engine.distilbert_classifier import DistilBertClassifier

    clf = DistilBertClassifier()         # loads model once

    result = clf.predict("Click here to verify your PayPal account")
    # {
    #   "label":       "phishing",
    #   "probability": 0.94,
    #   "mode":        "neural",         # or "keyword_baseline"
    # }

    result = clf.predict_with_cues("Your account will be suspended today!")
    # {
    #   "label":       "phishing",
    #   "probability": 0.97,
    #   "mode":        "neural",
    #   "cues": {
    #     "URGENCY":         True,
    #     "IMPERSONATION":   False,
    #     "FEAR":            True,
    #     "REWARD_BAITING":  False,
    #   },
    #   "cue_keywords_found": {
    #     "URGENCY": ["suspended", "today"],
    #     "FEAR":    ["suspended"],
    #   }
    # }
"""

import re
from pathlib import Path
from typing import Optional

import torch
import torch.nn.functional as F

from backend.utils.logger import get_logger
from backend.utils.helpers import sanitise_text, truncate
from backend.nlp_engine.preprocessor import clean_text, truncate_to_token_limit
from config.settings import settings

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Phishing cue keyword lexicons
# Each cue type maps to a list of keywords / short phrases.
# Matching is case-insensitive on the cleaned text.
# ---------------------------------------------------------------------------
_CUE_KEYWORDS: dict[str, list[str]] = {
    "URGENCY": [
        "immediately", "urgent", "right now", "act now", "as soon as possible",
        "within 24 hours", "within 48 hours", "expires today", "limited time",
        "deadline", "last chance", "final notice", "today", "suspended",
        "terminate", "disabled", "locked", "restricted", "critical",
    ],
    "IMPERSONATION": [
        "paypal", "amazon", "apple", "microsoft", "google", "facebook",
        "netflix", "instagram", "bank of america", "chase", "wells fargo",
        "barclays", "hsbc", "irs", "hmrc", "social security", "department of",
        "customer support", "security team", "account team", "helpdesk",
        "official notice", "your bank", "your provider",
    ],
    "FEAR": [
        "suspended", "terminated", "compromised", "hacked", "unauthorised",
        "unauthorized", "unusual activity", "suspicious activity", "breach",
        "fraud", "illegal", "violation", "penalty", "fine", "lawsuit",
        "legal action", "reported", "blocked", "restricted", "at risk",
        "identity theft", "stolen", "exposed",
    ],
    "REWARD_BAITING": [
        "you have won", "you've won", "winner", "congratulations", "prize",
        "reward", "gift card", "free", "claim your", "selected", "chosen",
        "lottery", "jackpot", "bonus", "$1000", "$500", "cash reward",
        "exclusive offer", "limited offer", "special deal", "no cost",
        "100% free", "risk-free",
    ],
}

# Pre-compile each keyword list into a combined regex for speed
_CUE_PATTERNS: dict[str, re.Pattern] = {
    cue: re.compile(
        r"\b(" + "|".join(re.escape(kw) for kw in keywords) + r")\b",
        re.IGNORECASE,
    )
    for cue, keywords in _CUE_KEYWORDS.items()
}

# ---------------------------------------------------------------------------
# Keyword-only baseline scoring (fallback when neural model unavailable)
# ---------------------------------------------------------------------------
_BASELINE_PHISHING_WORDS: list[str] = [
    "verify", "confirm", "login", "signin", "password", "account",
    "update", "secure", "click here", "urgent", "suspended", "validate",
    "free", "winner", "prize", "bank", "paypal", "amazon", "apple",
    "unusual activity", "immediately", "24 hours", "access restored",
]

_BASELINE_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(w) for w in _BASELINE_PHISHING_WORDS) + r")\b",
    re.IGNORECASE,
)

# Sigmoid-like mapping: keyword count → probability
_BASELINE_SCORE_MAP: dict[int, float] = {
    0: 0.05, 1: 0.15, 2: 0.30, 3: 0.50,
    4: 0.65, 5: 0.78, 6: 0.87, 7: 0.93,
}


def _keyword_score(text: str) -> float:
    """Return a rough phishing probability from keyword count alone."""
    hits = len(_BASELINE_PATTERN.findall(text))
    return _BASELINE_SCORE_MAP.get(hits, 0.96 if hits >= 8 else 0.05)


# ---------------------------------------------------------------------------
# DistilBERT Classifier — singleton class
# ---------------------------------------------------------------------------

class DistilBertClassifier:
    """
    Singleton-style DistilBERT phishing text classifier.

    Instantiate once at application start-up (e.g. in backend/app.py) and
    share the instance across all request handlers.

    The model is loaded in __init__ and held in self._model / self._tokenizer.
    Thread safety: PyTorch inference with no_grad() is thread-safe for CPU
    inference as long as the model weights are not modified after loading.
    """

    # Class-level flag to enforce a single model load across multiple instances
    _instance_count: int = 0

    def __init__(self) -> None:
        DistilBertClassifier._instance_count += 1
        if DistilBertClassifier._instance_count > 1:
            log.warning(
                "Multiple DistilBertClassifier instances created — "
                "consider using a module-level singleton to save memory."
            )

        self._model = None
        self._tokenizer = None
        self._mode: str = "unloaded"          # "neural" | "keyword_baseline"
        self._model_path: Optional[Path] = None

        self._load_model()

    # ------------------------------------------------------------------
    # Model loading
    # ------------------------------------------------------------------

    def _load_model(self) -> None:
        """
        Attempt to load the fine-tuned DistilBERT model from disk.
        Falls back to the base model from HuggingFace Hub.
        Falls back to keyword_baseline if no model is available at all.
        """
        # Lazy import — transformers is large; only import when needed
        try:
            from transformers import (
                DistilBertForSequenceClassification,
                DistilBertTokenizerFast,
            )
        except ImportError as exc:
            log.error("transformers not installed: %s — using keyword baseline", exc)
            self._mode = "keyword_baseline"
            return

        # ── Priority 1: fine-tuned local checkpoint ──────────────────────────
        fine_tuned_path: Path = settings.DISTILBERT_MODEL_PATH
        if fine_tuned_path.exists() and fine_tuned_path.is_dir():
            try:
                log.info("Loading fine-tuned DistilBERT from: %s", fine_tuned_path)
                self._tokenizer = DistilBertTokenizerFast.from_pretrained(
                    str(fine_tuned_path)
                )
                self._model = DistilBertForSequenceClassification.from_pretrained(
                    str(fine_tuned_path),
                    output_attentions=True,   # needed for cue detection
                )
                self._model.eval()
                self._mode = "neural"
                self._model_path = fine_tuned_path
                log.info(
                    "Fine-tuned DistilBERT loaded successfully "
                    "(labels: %s)",
                    self._model.config.id2label,
                )
                return
            except Exception as exc:
                log.warning(
                    "Fine-tuned model load failed (%s) — trying base model", exc
                )

        # ── Priority 2: base model from HuggingFace Hub ──────────────────────
        base_model_name: str = settings.DISTILBERT_BASE_MODEL
        try:
            log.warning(
                "Fine-tuned checkpoint not found at %s. "
                "Loading base model '%s' from HuggingFace Hub. "
                "Run scripts/train_distilbert.py to create the fine-tuned model.",
                fine_tuned_path, base_model_name,
            )
            self._tokenizer = DistilBertTokenizerFast.from_pretrained(base_model_name)
            # For the base model (not fine-tuned) we use 2 labels: 0=legit, 1=phishing
            self._model = DistilBertForSequenceClassification.from_pretrained(
                base_model_name,
                num_labels=2,
                output_attentions=True,
                ignore_mismatched_sizes=True,
            )
            self._model.eval()
            self._mode = "neural"
            self._model_path = Path(base_model_name)
            log.info("Base DistilBERT loaded (NOT fine-tuned — predictions unreliable).")
            return
        except Exception as exc:
            log.error(
                "Base model load failed: %s — falling back to keyword baseline", exc
            )

        # ── Priority 3: keyword-only fallback ────────────────────────────────
        self._mode = "keyword_baseline"
        log.warning(
            "DistilBertClassifier running in KEYWORD_ONLY mode. "
            "Predictions are less accurate. "
            "Ensure internet access or a local model checkpoint."
        )

    # ------------------------------------------------------------------
    # Internal inference helpers
    # ------------------------------------------------------------------

    def _tokenise(self, text: str) -> dict:
        """
        Tokenise a cleaned text string and return PyTorch tensors.
        Truncation to 512 tokens is enforced by the tokenizer itself.
        """
        return self._tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=False,
        )

    def _forward(self, inputs: dict) -> tuple[float, list]:
        """
        Run a forward pass through the model.

        Returns:
            (phishing_probability, attention_weights_list)

        The phishing_probability is the softmax score for label index 1
        (phishing).  For the base (un-fine-tuned) model this value is
        essentially random and the keyword baseline should be preferred.
        """
        with torch.no_grad():
            outputs = self._model(**inputs)

        logits = outputs.logits           # shape: [1, num_labels]
        probs = F.softmax(logits, dim=-1) # shape: [1, num_labels]

        # Determine which label index corresponds to "phishing"
        id2label: dict = getattr(self._model.config, "id2label", {0: "legitimate", 1: "phishing"})
        phishing_idx = next(
            (idx for idx, lbl in id2label.items() if "phish" in lbl.lower()),
            1,  # default to index 1 if label map not found
        )

        phishing_prob: float = probs[0, phishing_idx].item()

        # Attention weights: list of tensors, one per layer
        # Shape per layer: [batch, heads, seq_len, seq_len]
        attentions = outputs.attentions if outputs.attentions is not None else []

        return phishing_prob, attentions

    def _detect_cues(self, text: str, attentions: list) -> tuple[dict, dict]:
        """
        Detect phishing persuasion cues in text using keyword matching.

        Attention weights are extracted and averaged to identify which tokens
        the model attended to most — this provides a rough highlight of the
        model's evidence (interpretability feature for the UI).

        In the current implementation, cue detection is keyword-driven.
        The attention weights are computed and stored for future use in a
        token-level attention visualisation endpoint.

        Args:
            text:       Cleaned message text.
            attentions: List of attention tensors from the forward pass.

        Returns:
            Tuple of:
              cue_flags:    { "URGENCY": bool, "IMPERSONATION": bool, ... }
              cue_evidence: { "URGENCY": ["suspended", "today"], ... }
        """
        cue_flags: dict[str, bool] = {}
        cue_evidence: dict[str, list[str]] = {}

        for cue, pattern in _CUE_PATTERNS.items():
            matches = pattern.findall(text)
            found_keywords = [m.lower() if isinstance(m, str) else m[0].lower()
                              for m in matches]
            # De-duplicate preserving order
            seen: set[str] = set()
            unique = [kw for kw in found_keywords if not (kw in seen or seen.add(kw))]
            cue_flags[cue] = len(unique) > 0
            cue_evidence[cue] = unique

        return cue_flags, cue_evidence

    # ------------------------------------------------------------------
    # Public methods
    # ------------------------------------------------------------------

    def predict(self, text: str) -> dict:
        """
        Classify a text string as phishing or legitimate.

        The input text is cleaned before inference.  Both neural and
        keyword-baseline modes return the same dict structure so callers
        never need to branch on the mode.

        Args:
            text: Raw or pre-cleaned message text (email body, web page).

        Returns:
            {
              "label":       "phishing" | "legitimate",
              "probability": float,     # phishing probability in [0, 1]
              "mode":        str,       # "neural" | "keyword_baseline"
            }

        Example:
            >>> result = clf.predict("Verify your PayPal account immediately")
            >>> result["label"]
            'phishing'
            >>> result["probability"]
            0.94
        """
        cleaned = clean_text(text)

        if not cleaned:
            log.warning("predict() received empty text after cleaning.")
            return {"label": "legitimate", "probability": 0.05, "mode": self._mode}

        # ── Keyword baseline mode ────────────────────────────────────────────
        if self._mode == "keyword_baseline":
            prob = _keyword_score(cleaned)
            label = "phishing" if prob >= 0.5 else "legitimate"
            log.debug("predict [keyword]: %s (prob=%.3f)", label, prob)
            return {"label": label, "probability": round(prob, 4), "mode": "keyword_baseline"}

        # ── Neural mode ──────────────────────────────────────────────────────
        try:
            # Truncate to token limit before passing to model
            truncated = truncate_to_token_limit(cleaned, self._tokenizer, max_tokens=512)
            inputs = self._tokenise(truncated)
            prob, _ = self._forward(inputs)

            label = "phishing" if prob >= 0.5 else "legitimate"
            log.debug(
                "predict [neural]: %s (prob=%.4f) — %s",
                label, prob, truncate(cleaned, 60),
            )
            return {"label": label, "probability": round(prob, 4), "mode": "neural"}

        except Exception as exc:
            log.error("Neural predict() failed: %s — falling back to keyword score", exc)
            prob = _keyword_score(cleaned)
            label = "phishing" if prob >= 0.5 else "legitimate"
            return {"label": label, "probability": round(prob, 4), "mode": "keyword_baseline"}

    def predict_with_cues(self, text: str) -> dict:
        """
        Classify text AND detect which phishing persuasion cues are present.

        Returns the same fields as predict() plus:

          "cues": dict[str, bool]
              Whether each cue type was detected.
              Keys: "URGENCY", "IMPERSONATION", "FEAR", "REWARD_BAITING"

          "cue_keywords_found": dict[str, list[str]]
              The specific keywords that triggered each cue.
              Keys with empty lists indicate no evidence for that cue.

        Args:
            text: Raw or pre-cleaned message text.

        Returns:
            {
              "label":              "phishing" | "legitimate",
              "probability":        float,
              "mode":               str,
              "cues":               { "URGENCY": bool, ... },
              "cue_keywords_found": { "URGENCY": ["word", ...], ... },
            }

        Example:
            >>> r = clf.predict_with_cues("Your account will be suspended today!")
            >>> r["cues"]["URGENCY"]
            True
            >>> r["cue_keywords_found"]["URGENCY"]
            ['suspended', 'today']
        """
        cleaned = clean_text(text)

        if not cleaned:
            empty_cues = {cue: False for cue in _CUE_KEYWORDS}
            empty_evidence = {cue: [] for cue in _CUE_KEYWORDS}
            return {
                "label": "legitimate", "probability": 0.05,
                "mode": self._mode,
                "cues": empty_cues,
                "cue_keywords_found": empty_evidence,
            }

        # ── Base prediction ──────────────────────────────────────────────────
        base = self.predict(text)
        attentions: list = []

        # If neural, re-run with attention capture for cue alignment
        if self._mode == "neural" and self._model is not None:
            try:
                truncated = truncate_to_token_limit(cleaned, self._tokenizer)
                inputs = self._tokenise(truncated)
                _, attentions = self._forward(inputs)
            except Exception as exc:
                log.warning("predict_with_cues attention extraction failed: %s", exc)

        # ── Cue detection ────────────────────────────────────────────────────
        cue_flags, cue_evidence = self._detect_cues(cleaned, attentions)

        return {
            "label":              base["label"],
            "probability":        base["probability"],
            "mode":               base["mode"],
            "cues":               cue_flags,
            "cue_keywords_found": cue_evidence,
        }

    @property
    def is_loaded(self) -> bool:
        """True if the neural model is available, False in keyword-baseline mode."""
        return self._mode == "neural" and self._model is not None

    @property
    def mode(self) -> str:
        """Current operating mode: 'neural' or 'keyword_baseline'."""
        return self._mode

    def __repr__(self) -> str:
        return (
            f"DistilBertClassifier(mode={self._mode!r}, "
            f"model_path={self._model_path!r})"
        )


# ---------------------------------------------------------------------------
# Module-level singleton — import this in route handlers and app.py
# ---------------------------------------------------------------------------
# Instantiated once when the module is first imported.
# Flask's development server reloader may import this twice — the
# class-level _instance_count warning will fire once, which is harmless.

classifier: DistilBertClassifier = DistilBertClassifier()
