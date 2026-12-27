"""
scripts/measure_checks.py
=========================
Measures the time per check and the memory used, on this computer.

    python scripts/measure_checks.py

Invented messages only.  Nothing is looked up on the network and no database is
used: WHOIS and DNS, which take most of the time of a link check, are left out.
A check that is off is shown as "not available".
"""

from __future__ import annotations

import resource
import statistics
import sys
import time
from pathlib import Path
from typing import Callable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

SECONDS_PER_CHECK = 8
MOST_ROUNDS = 1000

LINKS = ["https://news.example/today", "http://login-check.example/verify?id=1", "https://a.b.shop.example/"]
SHORT = ['PayPal: your account is limited. <a href="https://evil.example/pay">www.paypal.com</a>',
         "Hi, are we still on for Tuesday? The notes are at https://notes.example/team"]
LONG = [("Please read the notice about your parcel and the invoice. " * 200)[:9_000]
        + " ".join(f"https://site{number}.example/x" for number in range(25))]
MANY_LINKS = ["PayPal: your account is limited. "
              + " ".join(f"https://site{number}.example/x" for number in range(300))]


def peak_memory_mb() -> float:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024 ** 2 if sys.platform == "darwin" else 1024)      # bytes on a Mac


def measure(name: str, check: Callable[[str], object], inputs: Sequence[str]) -> None:
    for text in inputs:
        check(text)                                                     # warm up
    times = []
    end = time.perf_counter() + SECONDS_PER_CHECK
    while len(times) < 20 or (len(times) < MOST_ROUNDS and time.perf_counter() < end):
        start = time.perf_counter()
        check(inputs[len(times) % len(inputs)])
        times.append((time.perf_counter() - start) * 1000)
    p95 = statistics.quantiles(times, n=20)[-1]
    print(f"{name:<44} median {statistics.median(times):8.2f} ms   p95 {p95:8.2f} ms   "
          f"peak memory {peak_memory_mb():6.0f} MB   ({len(times)} runs)")


def main() -> None:
    from flask import Flask

    from backend import app as app_module
    from backend.api.routes import _score_message_links
    from backend.message_checks.run import check_contents

    app = Flask("measure")
    app.config.update(XGB_MODEL=None, URL_CUTOFFS=None, NLP_CLASSIFIER=None, MESSAGE_CUTOFFS=None,
                      SENTENCE_ENCODER=None, ATTACK_STORIES=None,
                      MODEL_VERSIONS={"url": None, "message": None, "attack_stories": None})
    print(f"{'Start':<44} peak memory {peak_memory_mb():.0f} MB")
    with app.app_context():
        measure("Links and rules, short message, no model", lambda text: check_contents(text, None), SHORT)
        measure("Links and rules, long message, no model", lambda text: check_contents(text, None), LONG)

        app_module._load_xgboost(app)
        if app.config["XGB_MODEL"] is None:
            print(f"{'Link model':<44} not available")
        else:
            measure("Link model, one link", lambda url: _score_message_links([url]), LINKS)
            measure("Whole message, short", lambda text: check_contents(text, _score_message_links), SHORT)
            measure("Whole message, long, 25 links", lambda text: check_contents(text, _score_message_links), LONG)
            measure("Whole message, 300 links", lambda text: check_contents(text, _score_message_links), MANY_LINKS)

        app_module._load_distilbert(app)
        classifier = app.config["NLP_CLASSIFIER"]
        if classifier is None or not classifier.is_loaded:
            print(f"{'Message model':<44} not available")
        else:
            measure("Message model, short", classifier.predict_with_cues, SHORT)
            measure("Message model, long", classifier.predict_with_cues, LONG)

        app_module._load_sentence_encoder(app)
        app_module._load_attack_stories(app)
        stories = app.config["ATTACK_STORIES"]
        if stories is None:
            print(f"{'Attack stories':<44} not available")
        else:
            measure("Attack stories, short", stories.compare, SHORT)
            measure("Attack stories, long", stories.compare, LONG)


if __name__ == "__main__":
    main()
