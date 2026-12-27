"""
backend/nlp_engine/distilbert_classifier.py
============================================
DistilBERT-based phishing text classifier for PhishGuard Pro.

The classifier is a singleton: the model is loaded once, when this module is first
imported, and kept in memory.

It loads only if the committed record data/processed/message_model_v1.json approves
every file of the folder settings.DISTILBERT_MODEL_PATH (see approval.py).  It is
built from the checked bytes of those files.  Otherwise the classifier enters KEYWORD_ONLY mode and
predict() uses a hand-crafted keyword heuristic.  ``mode`` always says which method
produced the score: the API only accepts "neural" as a completed check.

"probability" is the raw output of the model.  The API converts it to the app's
risk scale with ``cutoffs``.

Public API
----------
    from backend.nlp_engine.distilbert_classifier import DistilBertClassifier

    clf = DistilBertClassifier()         # loads model once

    result = clf.predict("Click here to verify your PayPal account")
    # {
    #   "label":       "phishing",
    #   "probability": 0.94,
    #   "mode":        "neural",         # or "keyword_baseline"
    #   "shortened":   False,            # True: the end of the text was not read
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

import json
import re
from pathlib import Path
from typing import Optional

from backend.nlp_engine.approval import (
    MESSAGE_RECORD, MessageApproval, NotApproved, approve_message_model,
)
from backend.nlp_engine.message_masking import READ_CHARS
from backend.nlp_engine.preprocessor import clean_text
from backend.url_extractor.url_risk import RiskCutoffs
from backend.utils.logger import describe_exception, get_logger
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

    def __init__(self, record_path: Path = MESSAGE_RECORD) -> None:
        DistilBertClassifier._instance_count += 1
        if DistilBertClassifier._instance_count > 1:
            log.warning(
                "Multiple DistilBertClassifier instances created — "
                "consider using a module-level singleton to save memory."
            )

        self._model = None
        self._tokenizer = None
        self._mode: str = "keyword_baseline"          # "neural" | "keyword_baseline"
        self._approval: Optional[MessageApproval] = None
        self._phishing_index: int = 1

        try:
            self._load_model(settings.DISTILBERT_MODEL_PATH, record_path)
        except NotApproved as exc:
            log.warning("The message model stays off. %s", exc)
        except Exception as exc:  # noqa: BLE001
            log.error("The message model could not be loaded: %s", describe_exception(exc))

    # ------------------------------------------------------------------
    # Model loading
    # ------------------------------------------------------------------

    def _load_model(self, folder: Path, record_path: Path) -> None:
        """Build the approved model from its checked files, or raise."""
        approval = approve_message_model(folder, record_path)

        # Imported here: it is large, and not needed while the model is off
        from safetensors.torch import load as read_weights
        from tokenizers import Tokenizer
        from transformers import DistilBertConfig, DistilBertForSequenceClassification

        files = approval.contents
        if missing := {"config.json", "model.safetensors", "tokenizer.json"} - set(files):
            raise NotApproved(f"The model folder lacks {sorted(missing)[0]}.")
        config = DistilBertConfig.from_dict(json.loads(files["config.json"]))
        tokenizer = Tokenizer.from_str(files["tokenizer.json"].decode("utf-8"))
        tokenizer.no_padding()
        tokenizer.enable_truncation(approval.max_tokens)
        model = DistilBertForSequenceClassification(config)
        model.load_state_dict(read_weights(files["model.safetensors"]), strict=True)
        labels = {int(index): str(name).lower() for index, name in model.config.id2label.items()}
        phishing = [index for index, name in labels.items() if "phish" in name]
        if len(labels) != 2 or len(phishing) != 1:
            raise NotApproved("The model does not have one phishing label and one other.")
        model.eval()

        self._tokenizer, self._model = tokenizer, model
        self._approval = approval._replace(contents={})     # the weights are in the model now
        self._phishing_index = phishing[0]
        self._mode = "neural"
        log.info("Message model %s loaded.", approval.version)

    # ------------------------------------------------------------------
    # Internal inference helpers
    # ------------------------------------------------------------------

    def _score(self, prepared: str) -> tuple[float, bool]:
        """(phishing probability, whether the text was too long to read in full)"""
        import torch

        ids = self._tokenizer.encode(prepared).ids
        with torch.no_grad():
            logits = self._model(input_ids=torch.tensor([ids]),
                                 attention_mask=torch.ones(1, len(ids), dtype=torch.long)).logits
        probability = torch.softmax(logits, dim=-1)[0, self._phishing_index].item()
        # A text of exactly the limit counts as shortened too: that errs on the honest side
        return probability, len(ids) >= self._approval.max_tokens

    @staticmethod
    def _detect_cues(text: str) -> tuple[dict, dict]:
        """
        Find persuasion cues by keyword.

        Returns:
            ({"URGENCY": bool, ...}, {"URGENCY": ["suspended", "today"], ...})
        """
        evidence = {
            cue: list(dict.fromkeys(word.lower() for word in pattern.findall(text)))
            for cue, pattern in _CUE_PATTERNS.items()
        }
        return {cue: bool(words) for cue, words in evidence.items()}, evidence

    # ------------------------------------------------------------------
    # Public methods
    # ------------------------------------------------------------------

    def predict(self, text: str) -> dict:
        """
        Classify a text as phishing or legitimate.

        Returns:
            {
              "label":       "phishing" | "legitimate",
              "probability": float,     # raw phishing score in [0, 1]
              "mode":        str,       # "neural" | "keyword_baseline" | "no_text"
              "shortened":   bool,      # the end of the text was not read
            }
        """
        cleaned = clean_text(text)
        if not cleaned:
            log.warning("predict() received empty text after cleaning.")
            return {"label": "legitimate", "probability": 0.05, "mode": "no_text",
                    "shortened": False}

        mode, shortened = "keyword_baseline", False
        probability = _keyword_score(cleaned)
        if self._mode == "neural":
            try:
                prepared = self._approval.prepare(text)
                if not prepared:            # only links, numbers or names: nothing to judge
                    return {"label": "legitimate", "probability": 0.05, "mode": "no_text",
                            "shortened": False}
                probability, shortened = self._score(prepared)
                shortened = shortened or len(text) > READ_CHARS
                mode = "neural"
            except Exception as exc:  # noqa: BLE001
                log.error(
                    "Neural predict() failed: %s — falling back to keyword score",
                    describe_exception(exc),
                )
        return {
            "label": "phishing" if probability >= 0.5 else "legitimate",
            "probability": probability,
            "mode": mode,
            "shortened": shortened,
        }

    def predict_with_cues(self, text: str) -> dict:
        """
        predict(), and which persuasion cues are present.

        Returns the fields of predict() plus:

          "cues"                {"URGENCY": bool, "IMPERSONATION": bool,
                                 "FEAR": bool, "REWARD_BAITING": bool}
          "cue_keywords_found"  the words behind each cue, lowercase

        Example:
            >>> r = clf.predict_with_cues("Your account will be suspended today!")
            >>> r["cue_keywords_found"]["URGENCY"]
            ['suspended', 'today']
        """
        cues, words = self._detect_cues(clean_text(text))
        return {**self.predict(text), "cues": cues, "cue_keywords_found": words}

    @property
    def is_loaded(self) -> bool:
        """True if the neural model is available, False in keyword-baseline mode."""
        return self._mode == "neural" and self._model is not None

    @property
    def version(self) -> Optional[str]:
        return self._approval.version if self._approval else None

    @property
    def cutoffs(self) -> Optional[RiskCutoffs]:
        """Raw scores at which MEDIUM_RISK starts and HIGH_RISK begins above."""
        return self._approval.cutoffs if self._approval else None

    @property
    def mode(self) -> str:
        """Current operating mode: 'neural' or 'keyword_baseline'."""
        return self._mode

    def __repr__(self) -> str:
        return (
            f"DistilBertClassifier(mode={self._mode!r}, version={self.version!r})"
        )


# ---------------------------------------------------------------------------
# Module-level singleton — import this in route handlers and app.py
# ---------------------------------------------------------------------------
# Instantiated once when the module is first imported.
# Flask's development server reloader may import this twice — the
# class-level _instance_count warning will fire once, which is harmless.

classifier: DistilBertClassifier = DistilBertClassifier()
