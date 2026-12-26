"""
The conversion of the raw URL score to the app's risk scale, and the details
file that must belong to the model file.
"""

import json
import random

import pytest

from backend.url_extractor.feature_extractor import FEATURE_NAMES
from backend.url_extractor.url_risk import (
    RiskCutoffs, details_path, load_cutoffs, model_checksum,
)

CUTOFFS = [RiskCutoffs(0.52, 0.83), RiskCutoffs(0.40, 0.70), RiskCutoffs(0.05, 0.06),
           RiskCutoffs(0.3, 0.999), RiskCutoffs(0.001, 0.002)]


def verdict(score):
    from backend.api.routes import _map_verdict

    return _map_verdict(score)


@pytest.mark.parametrize("cutoffs", CUTOFFS)
def test_fixed_points(cutoffs):
    assert cutoffs.convert(0.0) == 0.0
    assert cutoffs.convert(cutoffs.medium) == 0.40
    assert cutoffs.convert(cutoffs.high) == 0.70
    assert cutoffs.convert(1.0) == 1.0


@pytest.mark.parametrize("cutoffs", CUTOFFS)
def test_order_is_kept_and_levels_follow_the_raw_cutoffs(cutoffs):
    chance = random.Random(1)
    near = [point + step for point in cutoffs for step in (-1e-3, -1e-6, -1e-12, 0, 1e-12, 1e-6)]
    raw = sorted({0.0, 1.0, *near, *(chance.random() for _ in range(5000))})
    raw = [value for value in raw if 0 <= value <= 1]
    converted = [cutoffs.convert(value) for value in raw]
    assert converted == sorted(converted)
    assert 0 <= converted[0] and converted[-1] <= 1
    for value, score in zip(raw, converted):
        expected = ("LOW_RISK" if value < cutoffs.medium
                    else "MEDIUM_RISK" if value <= cutoffs.high else "HIGH_RISK")
        assert verdict(score) == expected, (value, score)


def test_app_limits_leave_a_score_unchanged():
    for value in (0.0, 0.1234, 0.4, 0.55, 0.7, 0.9, 1.0):
        assert RiskCutoffs(0.40, 0.70).convert(value) == pytest.approx(value, abs=1e-4)


@pytest.mark.parametrize("raw", [-0.01, 1.01, float("nan"), float("inf")])
def test_impossible_scores_are_refused(raw):
    with pytest.raises(ValueError):
        CUTOFFS[0].convert(raw)


# ---------------------------------------------------------------------------
# In the app
# ---------------------------------------------------------------------------

def test_converted_score_is_shown_combined_and_saved(app, user):
    from tests.conftest import FakeUrlModel, FakeClassifier, attach_models

    attach_models(app, url=FakeUrlModel(0.6), message=FakeClassifier(0.2))
    app.config["URL_CUTOFFS"] = RiskCutoffs(0.5, 0.6)      # raw 0.6 becomes 0.70
    alone = user.scan(url="https://example.com/a").get_json()
    assert alone["url_result"]["url_score"] == alone["combined_score"] == 0.70
    assert alone["verdict"] == "MEDIUM_RISK"
    both = user.scan(url="https://example.com/a", message="Hello there, see you").get_json()
    assert both["combined_score"] == pytest.approx((0.70 * 0.5 + 0.2 * 0.4) / 0.9, abs=1e-4)
    saved = user.client.get("/api/v1/history", headers=user.headers).get_json()["scans"]
    assert {scan["url_score"] for scan in saved} == {0.70}
    # Exactly 0.70 is still MEDIUM_RISK, so it is not saved as phishing either
    assert {scan["verdict"] for scan in saved} == {"legitimate"}


def test_model_without_cutoffs_is_unavailable(app, user, client):
    app.config["URL_CUTOFFS"] = None
    assert user.scan(url="https://example.com/a").status_code == 503
    assert client.get("/api/v1/health").get_json()["xgboost_loaded"] is False


# ---------------------------------------------------------------------------
# The details file
# ---------------------------------------------------------------------------

@pytest.fixture
def model_file(tmp_path):
    path = tmp_path / "model.json"
    path.write_text("{}")
    save_details(path)
    return path


def save_details(path, **changes):
    details_path(path).write_text(json.dumps({
        "model_sha256": model_checksum(path), "features": FEATURE_NAMES,
        "risk_cutoffs": {"medium": 0.5, "high": 0.8}, **changes}))


def test_cutoffs_are_read(model_file):
    assert details_path(model_file).name == "model.details.json"
    assert load_cutoffs(model_file) == (0.5, 0.8)


BROKEN = {
    "missing": lambda path: details_path(path).unlink(),
    "empty": lambda path: details_path(path).write_text(""),
    "not an object": lambda path: details_path(path).write_text("[]"),
    "no cut-offs": lambda path: details_path(path).write_text(
        json.dumps({"model_sha256": model_checksum(path), "features": FEATURE_NAMES})),
    "model changed": lambda path: path.write_text('{"other": 1}'),
    "other features": lambda path: save_details(path, features=FEATURE_NAMES[::-1]),
    "wrong order": lambda path: save_details(path, risk_cutoffs={"medium": 0.8, "high": 0.5}),
    "equal": lambda path: save_details(path, risk_cutoffs={"medium": 0.5, "high": 0.5}),
    "zero": lambda path: save_details(path, risk_cutoffs={"medium": 0.0, "high": 0.5}),
    "text": lambda path: save_details(path, risk_cutoffs={"medium": "0.5", "high": "0.8"}),
    "not a number": lambda path: save_details(path, risk_cutoffs={"medium": float("nan"), "high": 0.8}),
}


@pytest.mark.parametrize("damage", BROKEN)
def test_unusable_details_make_the_url_check_unavailable(app, user, model_file, monkeypatch, damage):
    import xgboost
    from backend import app as app_module

    class Booster:
        def load_model(self, path):
            pass

        def predict(self, rows):
            return [0.9]

    monkeypatch.setattr(xgboost, "Booster", Booster, raising=False)
    monkeypatch.setattr(app_module.settings, "XGBOOST_MODEL_PATH", model_file)

    app.config["XGB_MODEL"] = app.config["URL_CUTOFFS"] = None
    app_module._load_xgboost(app)
    assert user.scan(url="https://example.com/a").status_code == 200

    BROKEN[damage](model_file)
    with pytest.raises((OSError, ValueError)):
        load_cutoffs(model_file)
    app.config["XGB_MODEL"] = app.config["URL_CUTOFFS"] = None
    app_module._load_xgboost(app)
    assert app.config["XGB_MODEL"] is None
    assert user.scan(url="https://example.com/a").status_code == 503
