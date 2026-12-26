"""
backend/nlp_engine/sentence_encoder.py
========================================
Sentence Transformer semantic similarity engine for PhishGuard Pro.

Purpose
-------
Catches novel phishing messages that mimic the *style* of known phishing
templates — even when they avoid the exact keywords that the DistilBERT
classifier or URL extractor look for.

Example: a new phishing email that paraphrases "verify your account"
as "please authenticate your profile" still has a high cosine similarity
to known phishing templates in the embedding space.

Model
-----
Uses 'all-MiniLM-L6-v2' from Sentence Transformers.
  - 384-dimensional dense embeddings
  - Extremely fast on CPU (< 50ms per sentence on M1)
  - Strong semantic quality for English text
  - Only ~90 MB on disk

Public API
----------
    from backend.nlp_engine.sentence_encoder import SentenceEncoder

    encoder = SentenceEncoder()   # loads model once

    # Encode any text to a 384-dim vector
    vec = encoder.encode("Please verify your PayPal account immediately")

    # Compare against a stored embedding store
    matches = encoder.find_similar(vec, embedding_store, top_k=5)
    # [
    #   {"text": "Verify your account now", "score": 0.923, "meta": {...}},
    #   {"text": "Update your PayPal details", "score": 0.871, "meta": {...}},
    # ]

    # One-shot threat check
    result = encoder.is_known_threat(text, embedding_store)
    # {"is_threat": True, "best_match": "Verify your account now",
    #  "similarity": 0.923, "above_threshold": True}
"""

from pathlib import Path
from typing import Optional, Any

import numpy as np

from backend.utils.logger import describe_exception, get_logger
from backend.nlp_engine.preprocessor import clean_text
from config.settings import settings

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Type alias for an embedding store entry
# ---------------------------------------------------------------------------
# Each entry in the store is a dict with at least:
#   "embedding": np.ndarray  shape (384,)
#   "text":      str         the original text that was encoded
#   "meta":      dict        optional metadata (id, source, label, etc.)
EmbeddingStoreEntry = dict[str, Any]


# ---------------------------------------------------------------------------
# Cosine similarity (vectorised)
# ---------------------------------------------------------------------------

def _cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
    """
    Compute cosine similarity between two 1-D numpy arrays.

    Args:
        a: Query embedding, shape (D,).
        b: Reference embedding, shape (D,).

    Returns:
        Cosine similarity score in [-1.0, 1.0].
        Returns 0.0 if either vector has zero norm.
    """
    norm_a = np.linalg.norm(a)
    norm_b = np.linalg.norm(b)
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return float(np.dot(a, b) / (norm_a * norm_b))


def _cosine_similarity_matrix(query: np.ndarray, matrix: np.ndarray) -> np.ndarray:
    """
    Compute cosine similarity between one query vector and a matrix of vectors.
    Vectorised for speed when comparing against large embedding stores.

    Args:
        query:  Shape (D,) — single query embedding.
        matrix: Shape (N, D) — N reference embeddings stacked as rows.

    Returns:
        Shape (N,) array of cosine similarity scores.
    """
    # Normalise query
    query_norm = query / (np.linalg.norm(query) + 1e-10)
    # Normalise each row of the matrix
    norms = np.linalg.norm(matrix, axis=1, keepdims=True) + 1e-10
    normed_matrix = matrix / norms
    return normed_matrix @ query_norm   # shape (N,)


# ---------------------------------------------------------------------------
# Sentence Encoder — singleton class
# ---------------------------------------------------------------------------

class SentenceEncoder:
    """
    Singleton-style Sentence Transformer semantic similarity engine.

    Instantiate once at application start-up and share across all handlers.

    The model (all-MiniLM-L6-v2) is loaded in __init__ and held in memory.
    encode() is thread-safe for read-only inference on CPU.
    """

    def __init__(self) -> None:
        self._model = None
        self._model_name: str = settings.SENTENCE_MODEL_NAME
        self._embedding_dim: int = 384   # all-MiniLM-L6-v2 output dimension
        self._similarity_threshold: float = settings.SIMILARITY_THRESHOLD
        self._load_model()

    # ------------------------------------------------------------------
    # Model loading
    # ------------------------------------------------------------------

    def _load_model(self) -> None:
        """
        Load the Sentence Transformer model.

        Loading order:
          1. Local directory  models/sentence_transformer/  (offline, preferred)
          2. HuggingFace Hub name from settings  (requires internet)

        Falls back gracefully if the library is not installed or the model
        cannot be loaded from either source.
        """
        try:
            from sentence_transformers import SentenceTransformer
            from config.settings import PROJECT_ROOT

            # ── Prefer local cached copy ─────────────────────────────────────
            local_path = PROJECT_ROOT / "models" / "sentence_transformer"
            if local_path.exists() and any(local_path.iterdir()):
                log.info("Loading Sentence Transformer from local path: %s", local_path)
                self._model = SentenceTransformer(str(local_path))
            else:
                log.info("Loading Sentence Transformer from Hub: %s", self._model_name)
                self._model = SentenceTransformer(self._model_name)

            log.info(
                "Sentence Transformer loaded. "
                "Embedding dim: %d, Similarity threshold: %.2f",
                self._embedding_dim,
                self._similarity_threshold,
            )
        except ImportError as exc:
            log.error(
                "sentence-transformers not installed: %s — "
                "encode() will return zero vectors", exc,
            )
        except Exception as exc:
            log.error(
                "Failed to load Sentence Transformer '%s': %s — "
                "encode() will return zero vectors",
                self._model_name, exc,
            )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def encode(self, text: str, clean: bool = True) -> np.ndarray:
        """
        Encode a text string into a 384-dimensional dense embedding vector.

        The text is optionally cleaned (HTML stripped, unicode normalised)
        before encoding.  Cleaning is on by default; pass clean=False if
        the text has already been through the preprocessing pipeline.

        Args:
            text:  Input text (email body, URL, web page excerpt).
            clean: Whether to run clean_text() before encoding.

        Returns:
            numpy.ndarray of shape (384,) and dtype float32.
            Returns a zero vector of the correct shape if the model is
            unavailable or encoding fails.

        Example:
            >>> vec = encoder.encode("Verify your account immediately")
            >>> vec.shape
            (384,)
            >>> float(np.linalg.norm(vec)) > 0
            True
        """
        if self._model is None:
            log.warning("encode() called but model is not loaded — returning zero vector")
            return np.zeros(self._embedding_dim, dtype=np.float32)

        if not text or not text.strip():
            log.debug("encode() received empty text — returning zero vector")
            return np.zeros(self._embedding_dim, dtype=np.float32)

        try:
            if clean:
                text = clean_text(text, lowercase=True)
            if not text.strip():
                return np.zeros(self._embedding_dim, dtype=np.float32)

            embedding: np.ndarray = self._model.encode(
                text,
                convert_to_numpy=True,
                normalize_embeddings=False,  # we normalise ourselves in similarity funcs
                show_progress_bar=False,
            )
            return embedding.astype(np.float32)

        except Exception as exc:  # noqa: BLE001
            log.error("encode() failed: %s — returning zero vector", describe_exception(exc))
            return np.zeros(self._embedding_dim, dtype=np.float32)

    def encode_batch(self, texts: list[str], clean: bool = True) -> np.ndarray:
        """
        Encode a list of texts in a single batched forward pass.
        More efficient than calling encode() in a loop for large datasets.

        Args:
            texts: List of input strings.
            clean: Whether to run clean_text() on each string.

        Returns:
            numpy.ndarray of shape (len(texts), 384), dtype float32.
            Rows corresponding to empty texts are zero vectors.
        """
        if self._model is None:
            return np.zeros((len(texts), self._embedding_dim), dtype=np.float32)

        if clean:
            texts = [clean_text(t, lowercase=True) for t in texts]

        # Filter out empties but preserve index mapping
        non_empty_idx = [i for i, t in enumerate(texts) if t.strip()]
        result = np.zeros((len(texts), self._embedding_dim), dtype=np.float32)

        if not non_empty_idx:
            return result

        try:
            non_empty_texts = [texts[i] for i in non_empty_idx]
            embeddings = self._model.encode(
                non_empty_texts,
                convert_to_numpy=True,
                normalize_embeddings=False,
                show_progress_bar=len(non_empty_texts) > 50,
                batch_size=32,
            )
            for batch_pos, original_idx in enumerate(non_empty_idx):
                result[original_idx] = embeddings[batch_pos].astype(np.float32)
            return result

        except Exception as exc:  # noqa: BLE001
            log.error("encode_batch() failed: %s — returning zero matrix", describe_exception(exc))
            return result

    def find_similar(
        self,
        query_embedding: np.ndarray,
        embedding_store: list[EmbeddingStoreEntry],
        top_k: int = 5,
        threshold: Optional[float] = None,
    ) -> list[dict]:
        """
        Find the most semantically similar entries in an embedding store.

        Compares the query embedding against every entry in the store using
        vectorised cosine similarity.  Returns only entries that exceed the
        similarity threshold, sorted by score descending.

        Args:
            query_embedding:  Shape (384,) embedding of the text to check.
            embedding_store:  List of EmbeddingStoreEntry dicts.  Each must
                              have an "embedding" key with a (384,) ndarray.
            top_k:            Maximum number of matches to return.
            threshold:        Cosine similarity cut-off (default: settings value 0.80).

        Returns:
            List of match dicts (may be empty if nothing exceeds threshold):
            [
              {
                "text":       str,    # original text from the store entry
                "score":      float,  # cosine similarity in [0, 1]
                "meta":       dict,   # passthrough metadata from store entry
                "embedding":  ndarray # the matched embedding vector
              },
              ...
            ]
            Sorted by score descending.  At most top_k results returned.

        Example:
            >>> matches = encoder.find_similar(vec, store, top_k=3)
            >>> matches[0]["score"]
            0.923
        """
        if threshold is None:
            threshold = self._similarity_threshold

        if not embedding_store:
            log.debug("find_similar: embedding store is empty")
            return []

        if np.linalg.norm(query_embedding) == 0:
            log.warning("find_similar: query embedding is a zero vector")
            return []

        try:
            # Stack all stored embeddings into a matrix for vectorised comparison
            store_matrix = np.stack(
                [entry["embedding"] for entry in embedding_store],
                axis=0,
            )  # shape: (N, 384)

            scores: np.ndarray = _cosine_similarity_matrix(query_embedding, store_matrix)

            # Collect entries that exceed the threshold
            matches: list[dict] = []
            for idx, score in enumerate(scores):
                if score >= threshold:
                    entry = embedding_store[idx]
                    matches.append({
                        "text":      entry.get("text", ""),
                        "score":     round(float(score), 4),
                        "meta":      entry.get("meta", {}),
                        "embedding": entry["embedding"],
                    })

            # Sort by score descending and return top_k
            matches.sort(key=lambda x: x["score"], reverse=True)
            top_matches = matches[:top_k]

            log.debug(
                "find_similar: %d/%d entries exceeded threshold %.2f — top score %.4f",
                len(top_matches), len(embedding_store), threshold,
                top_matches[0]["score"] if top_matches else 0.0,
            )
            return top_matches

        except Exception as exc:  # noqa: BLE001
            log.error("find_similar() failed: %s", describe_exception(exc))
            return []

    def is_known_threat(
        self,
        text: str,
        embedding_store: list[EmbeddingStoreEntry],
        threshold: Optional[float] = None,
    ) -> dict:
        """
        One-shot check: is this text semantically similar to a known phishing threat?

        Encodes the input text, runs find_similar() against the store, and
        returns a structured result including the best match (if any).

        Args:
            text:            Raw or cleaned input text.
            embedding_store: List of stored known-threat embeddings.
            threshold:       Override the default similarity threshold.

        Returns:
            {
              "is_threat":       bool,
              "similarity":      float,  # best cosine similarity found (0.0 if none)
              "best_match_text": str,    # text of the closest stored threat
              "best_match_meta": dict,   # metadata of the closest stored threat
              "above_threshold": bool,   # True if similarity >= threshold
            }

        Example:
            >>> r = encoder.is_known_threat(email_body, store)
            >>> r["is_threat"]
            True
            >>> r["similarity"]
            0.923
        """
        if threshold is None:
            threshold = self._similarity_threshold

        query_vec = self.encode(text)

        matches = self.find_similar(
            query_embedding=query_vec,
            embedding_store=embedding_store,
            top_k=1,
            threshold=threshold,
        )

        if matches:
            best = matches[0]
            return {
                "is_threat":       True,
                "similarity":      best["score"],
                "best_match_text": best["text"],
                "best_match_meta": best["meta"],
                "above_threshold": True,
            }

        # No match above threshold — find the closest regardless (for diagnostics)
        if embedding_store:
            all_matches = self.find_similar(
                query_embedding=query_vec,
                embedding_store=embedding_store,
                top_k=1,
                threshold=0.0,      # accept any score for diagnostics
            )
            best_score = all_matches[0]["score"] if all_matches else 0.0
            best_text  = all_matches[0]["text"]  if all_matches else ""
            best_meta  = all_matches[0]["meta"]  if all_matches else {}
        else:
            best_score = 0.0
            best_text  = ""
            best_meta  = {}

        return {
            "is_threat":       False,
            "similarity":      best_score,
            "best_match_text": best_text,
            "best_match_meta": best_meta,
            "above_threshold": False,
        }

    @property
    def is_loaded(self) -> bool:
        """True if the model loaded successfully."""
        return self._model is not None

    @property
    def embedding_dim(self) -> int:
        """Dimensionality of embeddings produced by this encoder."""
        return self._embedding_dim

    def __repr__(self) -> str:
        status = "loaded" if self.is_loaded else "not loaded"
        return (
            f"SentenceEncoder(model={self._model_name!r}, "
            f"dim={self._embedding_dim}, status={status!r})"
        )


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------
encoder: SentenceEncoder = SentenceEncoder()
