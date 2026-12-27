"""
scripts/train_letter_network.py
===============================
Trains the character network of backend/url_extractor/link_text_model.py for the
comparison in scripts/train_url_model_v3.py, which starts this program.

    python scripts/train_letter_network.py IN.npz OUT.npy

It is a program of its own because it must not load xgboost: PyTorch and xgboost each
bring an OpenMP library, and on macOS using both in one program can hang or crash.
The graphics chip is used if there is one, so results are repeatable only roughly.
"""

import sys
from pathlib import Path

import numpy as np
import torch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.url_extractor.link_text_model import build_network

SEED, EPOCHS, BATCH, RATE = 42, 6, 256, 3e-3


def fit(numbers: np.ndarray, labels: np.ndarray, weights: np.ndarray, device: str):
    torch.manual_seed(SEED)
    network = build_network().to(device)
    optimiser = torch.optim.AdamW(network.parameters(), weight_decay=1e-2)
    steps = len(numbers) // BATCH
    pace = torch.optim.lr_scheduler.OneCycleLR(optimiser, RATE, total_steps=EPOCHS * steps)
    data = [torch.from_numpy(part) for part in (numbers, labels, weights)]
    chance = torch.Generator().manual_seed(SEED)
    for epoch in range(EPOCHS):
        order = torch.randperm(len(numbers), generator=chance)
        for step in range(steps):
            chosen = order[step * BATCH:(step + 1) * BATCH]
            text, label, weight = (part[chosen].to(device) for part in data)
            loss = (torch.nn.functional.binary_cross_entropy_with_logits(
                network(text.long()), label, reduction="none") * weight).mean()
            optimiser.zero_grad()
            loss.backward()
            optimiser.step()
            pace.step()
    return network.eval()


def main() -> None:
    torch.set_num_threads(2)
    device = "mps" if torch.backends.mps.is_available() else "cpu"
    data = np.load(sys.argv[1])
    network = fit(data["numbers"], data["labels"], data["weights"], device)
    valid = data["valid"]
    with torch.inference_mode():
        scores = [network(torch.from_numpy(valid[at:at + 2048]).long().to(device)).cpu().numpy()
                  for at in range(0, len(valid), 2048)]
    np.save(sys.argv[2], np.concatenate(scores))


if __name__ == "__main__":
    main()
