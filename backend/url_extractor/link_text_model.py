"""
backend/url_extractor/link_text_model.py
========================================
Models that read the characters of a link.  Text only, no network.

What a model may read
---------------------
link_text() leaves out what shows how a link was collected instead of what it is:

  * http or https, because nearly every genuine training link has https,
  * a leading "www.", which a phishing site can add for free,
  * the query and that there is one, because the genuine training links had
    theirs removed.  What is hidden in a query is reported by link_signals.py.

Two models are compared by scripts/train_url_model_v3.py:

  LetterGroups   A linear model on groups of 2 to 5 characters.  Each group is
                 hashed to a column, so there is no word list to store.
  LetterNetwork  A small convolutional network in PyTorch, for the CPU.

Both are saved as safetensors, which holds only numbers and cannot run code.
load_text_model() reads the bytes once, compares their SHA-256 with the approved
one and builds the model from the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import unquote

import numpy as np

from backend.url_extractor.feature_extractor import _split_host
from backend.url_extractor.link_signals import read_link

HOST_CHARS = 64         # the end of a long host is kept: the real site is there
PATH_CHARS = 96         # the start of a long path is kept
_LONG_NUMBER_RE = re.compile(r"\d{5,}")
_LONG_CODE_RE = re.compile(r"(?<![a-z0-9])(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{16,}(?![a-z0-9])")


def link_text(url: str) -> tuple[str, str, str]:
    """
    ``(names in front, site, path)`` as a model may read them, in lowercase.

    ``https://www.login.shop.example/a%20b?x=1`` -> ``("login", "shop.example", "/a b")``

    Raises:
        ValueError: If the link has no valid host.
    """
    parts = read_link(url)
    front, name, suffix = _split_host(parts.host)
    if front == "www":
        front = ""
    front = front.removeprefix("www.")
    path = unquote(parts.path).lower().rstrip("/")
    path = "".join(ch if " " <= ch <= "~" else "\u00bf" for ch in path)    # one sign for all other letters
    # Codes and long numbers differ on every page: keep that there is one
    path = _LONG_NUMBER_RE.sub("00000", _LONG_CODE_RE.sub("0a0a0", path))
    site = f"{name}.{suffix}" if suffix else name
    return front[-HOST_CHARS:], site[-HOST_CHARS:], path[:PATH_CHARS]


# ---------------------------------------------------------------------------
# Linear model on groups of characters
# ---------------------------------------------------------------------------

GROUP_SIZES = (2, 3, 4, 5)


def letter_groups(text: tuple[str, str, str]) -> list[str]:
    """Groups of characters, marked with the part of the link they come from."""
    front, site, path = text
    groups = ["e:" + site.partition(".")[2]]            # the ending as a whole
    for mark, part in (("f", front), ("s", site), ("p", path)):
        if part:
            part = f"^{part}$"
            groups += [f"{mark}:{part[at:at + size]}" for size in GROUP_SIZES
                       for at in range(len(part) - size + 1)]
    return groups


class LetterGroups:
    """Weights of hashed character groups."""

    kind = "letter_groups"

    def __init__(self, weights: np.ndarray, bias: float) -> None:
        self.weights, self.bias = np.asarray(weights, dtype=np.float32), float(bias)

    @staticmethod
    def columns(texts: list[tuple[str, str, str]], bits: int):
        """Sparse matrix with one row per link; the same hash in training and in the app."""
        from sklearn.feature_extraction.text import HashingVectorizer
        return HashingVectorizer(analyzer=letter_groups, n_features=2 ** bits, binary=True,
                                 norm="l2", alternate_sign=False, dtype=np.float32).transform(texts)

    def logits(self, urls: list[str]) -> np.ndarray:
        bits = len(self.weights).bit_length() - 1
        return self.columns([link_text(url) for url in urls], bits) @ self.weights + self.bias

    def tensors(self) -> dict[str, np.ndarray]:
        return {"weights": self.weights, "bias": np.array([self.bias], dtype=np.float32)}

    @classmethod
    def from_tensors(cls, tensors: dict[str, np.ndarray], _settings: dict) -> "LetterGroups":
        weights = tensors["weights"]
        if weights.ndim != 1 or len(weights) & (len(weights) - 1):
            raise ValueError("The weights do not have a usable size.")
        return cls(weights, float(tensors["bias"][0]))


# ---------------------------------------------------------------------------
# Convolutional network
# ---------------------------------------------------------------------------

LENGTH = 2 * HOST_CHARS + PATH_CHARS + 4
# 0 is padding and 1 any other sign; 2, 3 and 4 start a part
_FIRST_CHAR, _CHAR_COUNT = 5, 95


def encode(texts: list[tuple[str, str, str]]) -> np.ndarray:
    """Character numbers, one row of LENGTH per link."""
    rows = np.zeros((len(texts), LENGTH), dtype=np.uint8)
    for row, text in zip(rows, texts):
        numbers = [number for mark, part in zip((2, 3, 4), text)
                   for number in (mark, *(ord(ch) - 32 + _FIRST_CHAR if " " <= ch <= "~" else 1
                                          for ch in part))]
        row[:len(numbers)] = numbers[:LENGTH]
    return rows


def build_network(width: int = 32, filters: int = 96, drop: float = 0.3):
    import torch
    from torch import nn

    class Network(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.letters = nn.Embedding(_FIRST_CHAR + _CHAR_COUNT, width, padding_idx=0)
            self.readers = nn.ModuleList(
                nn.Conv1d(width, filters, size, padding=size // 2) for size in (3, 5, 7))
            self.mix = nn.Linear(3 * filters, 64)
            self.out = nn.Linear(64, 1)
            self.drop = nn.Dropout(drop)

        def forward(self, numbers):
            letters = self.letters(numbers).transpose(1, 2)
            strongest = torch.cat([torch.relu(reader(letters)).amax(2) for reader in self.readers], 1)
            return self.out(self.drop(torch.relu(self.mix(self.drop(strongest))))).squeeze(1)

    return Network()


class LetterNetwork:
    """The trained network, always used on the CPU."""

    kind = "letter_network"

    def __init__(self, network, settings: dict) -> None:
        self.network, self.settings = network.cpu().eval(), settings

    def logits(self, urls: list[str]) -> np.ndarray:
        import torch
        numbers = encode([link_text(url) for url in urls])
        with torch.inference_mode():
            return np.concatenate([
                self.network(torch.from_numpy(numbers[at:at + 2048].astype(np.int64))).numpy()
                for at in range(0, len(numbers), 2048)] or [np.zeros(0, np.float32)])

    def tensors(self) -> dict[str, np.ndarray]:
        return {name: value.numpy() for name, value in self.network.state_dict().items()}

    @classmethod
    def from_tensors(cls, tensors: dict[str, np.ndarray], settings: dict) -> "LetterNetwork":
        import torch
        network = build_network(**settings)
        network.load_state_dict({name: torch.from_numpy(value.copy()) for name, value in tensors.items()})
        return cls(network, settings)


# ---------------------------------------------------------------------------
# Saving and loading
# ---------------------------------------------------------------------------

_KINDS = {model.kind: model for model in (LetterGroups, LetterNetwork)}


def save_text_model(model, path: Path) -> str:
    """Write a model to a new file and return its SHA-256.  Never replaces a file."""
    from safetensors.numpy import save
    data = save(model.tensors(), {"kind": model.kind,
                                  "settings": json.dumps(getattr(model, "settings", {}))})
    # safetensors writes the header in a random order.  Sorted, the same model has the same checksum
    start = 8 + int.from_bytes(data[:8], "little")
    header = json.dumps(json.loads(data[8:start]), sort_keys=True).encode()
    header += b" " * (-len(header) % 8)
    data = len(header).to_bytes(8, "little") + header + data[start:]
    with open(path, "xb") as file:
        file.write(data)
    return hashlib.sha256(data).hexdigest()


def load_text_model(path: Path, sha256: str):
    """
    Raises:
        OSError:    If the file is missing.
        ValueError: If it is not the approved file, or damaged.
    """
    from safetensors.numpy import load
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError("The link text model is not the approved file.")
    try:
        # The header: its length in 8 bytes, then JSON
        header = json.loads(data[8:8 + int.from_bytes(data[:8], "little")])["__metadata__"]
        return _KINDS[header["kind"]].from_tensors(load(data), json.loads(header["settings"]))
    except (KeyError, TypeError, RuntimeError, ValueError) as exc:
        raise ValueError("The link text model is damaged.") from exc
