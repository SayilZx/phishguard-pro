"""
backend/nlp_engine/attack_stories.py
====================================
Compares a message with short examples of known attacks and of genuine messages
that look like them.

The stories in data/attack_stories_v1.json are invented.  ``kind`` says whether a
story is an "attack" or a genuine "lookalike", and ``family`` which attack it is
or resembles.

The closeness of a message is its mean similarity to the attack stories nearest
to it.  The method "relative" subtracts the same for the lookalikes.  A message
matches when the result reaches the cut-off.  This must stay the same calculation
as in scripts/build_attack_stories.py, which chose the cut-off.

Off unless the committed record turns it on (see approval.py).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import NamedTuple, Optional

import numpy as np

from backend.nlp_engine.approval import (
    STORIES_FILE, STORIES_RECORD, NotApproved, StoriesApproval, approve_stories,
)

FAMILIES = {
    "job":      "a fake recruiter or coding test",
    "invoice":  "a fake invoice",
    "boss":     "a fake boss who asks for money",
    "code":     "a trick to get a password or code",
    "file":     "a fake shared file",
    "delivery": "a fake delivery problem",
    "hr":       "a fake HR or payroll message",
    "account":  "a fake account suspension",
}


class StoryMatch(NamedTuple):
    is_match: bool
    family: str              # of the closest attack story
    closeness: float         # compared with the cut-off; not a probability


class AttackStories:
    """The stories, encoded once.  Raises NotApproved when they must stay off."""

    def __init__(self, encoder, stories_path: Path = STORIES_FILE,
                 record_path: Path = STORIES_RECORD) -> None:
        self._approval: StoriesApproval = approve_stories(stories_path, record_path)
        if encoder is None or not encoder.is_loaded:
            raise NotApproved("The sentence encoder is not loaded.")
        try:
            stories = json.loads(stories_path.read_text(encoding="utf-8"))["stories"]
            texts = [story["text"] for story in stories]
            kinds = [story["kind"] for story in stories]
            families = [story["family"] for story in stories]
        except (KeyError, TypeError, ValueError) as exc:
            raise NotApproved("The attack stories cannot be read.") from exc
        if set(kinds) != {"attack", "lookalike"} or not set(families) <= set(FAMILIES):
            raise NotApproved("The attack stories have unknown kinds or families.")
        self._encoder = encoder
        self._is_attack = np.array([kind == "attack" for kind in kinds])
        self._families = [family for family, attack in zip(families, self._is_attack) if attack]
        self._vectors = self._normalise(np.stack([encoder.encode(text) for text in texts]))
        if not self._vectors.any(axis=1).all():
            raise NotApproved("An attack story could not be encoded.")

    @staticmethod
    def _normalise(vectors: np.ndarray) -> np.ndarray:
        return vectors / (np.linalg.norm(vectors, axis=-1, keepdims=True) + 1e-10)

    @property
    def version(self) -> str:
        return self._approval.version

    def _closeness(self, similarities: np.ndarray) -> float:
        return float(np.sort(similarities)[-self._approval.nearest:].mean())

    def compare(self, message: str) -> Optional[StoryMatch]:
        """How close the message is, or None if it could not be encoded."""
        vector = self._encoder.encode(message)
        if not vector.any():
            return None
        # Not "@": NumPy would start threads of its own, which slow the encoder about ten times
        similarities = np.einsum("ij,j->i", self._vectors, self._normalise(vector))
        attacks = similarities[self._is_attack]
        closeness = self._closeness(attacks)
        if self._approval.method == "relative":
            closeness -= self._closeness(similarities[~self._is_attack])
        return StoryMatch(closeness >= self._approval.cutoff,
                          self._families[int(attacks.argmax())], round(closeness, 4))
