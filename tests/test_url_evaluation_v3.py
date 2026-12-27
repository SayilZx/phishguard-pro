"""Tests for the plan's measurements and the one-time test, on invented rows only."""

import json
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from scripts import evaluate_url_model_v3 as evaluation
from scripts import url_plan_v3 as plan_rates
from tests.conftest import need_files

PLAN = json.loads(evaluation.PLAN.read_text(encoding="utf-8"))


# --- The plan's rate -------------------------------------------------------

def test_the_rate_is_the_mean_of_homepages_and_paths():
    homepage = np.array([True] * 8 + [False] * 2)
    warned = np.array([True] * 2 + [False] * 6 + [True, False])
    assert plan_rates.plan_rate(warned, homepage) == pytest.approx((2 / 8 + 1 / 2) / 2)
    with pytest.raises(ValueError):
        plan_rates.plan_rate(warned, np.ones(10, bool))


@pytest.mark.parametrize("allowed", [0.0, 0.0075, 0.04, 1.0])
def test_the_limit_is_the_lowest_that_keeps_the_rate(allowed):
    chance = np.random.default_rng(3)
    scores, homepage = np.round(chance.random(3000), 2), chance.random(3000) < 0.3      # many ties
    limit = plan_rates.plan_limit(scores, homepage, allowed)
    assert plan_rates.plan_rate(scores >= limit, homepage) <= allowed + 1e-12
    lower = scores[scores < limit]
    if len(lower):
        assert plan_rates.plan_rate(scores >= lower.max(), homepage) > allowed


def test_intervals_are_by_domain():
    warned, homepage = np.tile([True, False], 100), np.arange(200) % 4 < 2
    many = plan_rates.both_kinds(warned, homepage, np.arange(200), 200)["ci95"]
    few = plan_rates.both_kinds(warned, homepage, np.repeat(np.arange(4), 50), 200)["ci95"]
    assert many[0] < 0.5 < many[1] and few == [0.5, 0.5]        # every domain has the same half


def test_the_difference_of_a_model_with_itself_is_nothing():
    warned, homepage = np.arange(40) % 3 == 0, np.arange(40) % 2 == 0
    assert plan_rates.difference(warned, warned, homepage, np.arange(40), 50) == {"value": 0.0, "ci95": [0.0, 0.0]}


# --- Rows like the test ----------------------------------------------------

def rows_like_the_test() -> pd.DataFrame:
    rows = []
    for number in range(40):
        for label, pool in ((1, "list"), (0, "random"), (0, "same endings")):
            path = f"/page{number}" if number % 2 else ""
            rows.append({"clean": f"https://{pool.replace(' ', '')}{number}.example{path}", "label": label, "pool": pool,
                         "domain": f"{pool}{number}.example", "kind": "path" if path else "homepage",
                         "source": "tweetfeed" if label else "common_crawl", "group": "headline",
                         "http_page": label == 0 and number < 6, "login_page": number == 3, "company_name": number == 5})
    for group in ("shared hosting", "short links", "shared files"):
        for label in (0, 1):
            rows.append(rows[0] | {"clean": f"https://{group.replace(' ', '')}{label}.example", "group": group, "label": label,
                                   "domain": f"{group}{label}", "http_page": False})
    frame = pd.DataFrame(rows)
    return frame.assign(url=frame["clean"].str.replace("https://", "http://www."), weight=1.0)


def warned_as(rows: pd.DataFrame, caught: int, alarms: int, old_caught: int, old_alarms: int) -> dict:
    """The first ``caught`` phishing and ``alarms`` genuine rows get a warning."""
    place = rows.groupby(["label", "pool", "group"]).cumcount().to_numpy()
    phishing = rows["label"].to_numpy() == 1

    def levels(right: int, wrong: int) -> dict:
        values = np.where(phishing, place < right, place < wrong)
        return {name: values.copy() for name in ("medium", "high", "medium, as collected", "high, as collected")}
    return {"v3": levels(caught, alarms), "v2.1": levels(old_caught, old_alarms)}


@pytest.mark.parametrize("numbers, replaces, met", [
    ((32, 0, 20, 4), True, True),
    ((20, 0, 20, 4), True, False),          # as many caught is enough
    ((18, 0, 20, 4), False, False),         # fewer caught
    ((40, 4, 20, 4), False, False),         # a tie in false alarms is not fewer
    ((40, 6, 20, 4), False, False),
])
def test_the_decision_follows_the_rule_of_the_plan(numbers, replaces, met):
    rows = rows_like_the_test()
    found = evaluation.measure(rows, warned_as(rows, *numbers), PLAN, 20)
    assert found["decision"]["v3_replaces_v2.1"] is replaces
    assert found["decision"]["target_met"]["all"] is met
    json.dumps(found)


def test_both_levels_must_be_better():
    rows = rows_like_the_test()
    warned = warned_as(rows, 32, 0, 20, 4)
    warned["v3"]["high"] = warned["v2.1"]["high"]
    decision = evaluation.measure(rows, warned, PLAN, 20)["decision"]
    assert decision["v3_better_at"] == {"medium": True, "high": False} and not decision["v3_replaces_v2.1"]


def test_only_the_random_pool_decides_and_groups_stay_apart():
    rows = rows_like_the_test()
    warned = warned_as(rows, 32, 0, 20, 4)
    before = evaluation.measure(rows, warned, PLAN, 20)
    outside = ((rows["pool"] == "same endings") | (rows["group"] != "headline")).to_numpy()
    for level in ("medium", "high"):
        warned["v3"][level][outside] = True
    after = evaluation.measure(rows, warned, PLAN, 20)
    assert after["decision"] == before["decision"] and after["headline"] == before["headline"]
    apart = after["reported_separately"]
    assert apart["genuine from endings phishing prefers, false alarms"]["medium"]["v3"]["rate"] == 1
    assert apart["short links, false alarms"]["high"]["v3"]["links"] == 1
    assert apart["login pages, counts only"]["phishing"]["links"] == 1


def test_no_full_link_in_the_results():
    rows = rows_like_the_test()
    found = evaluation.measure(rows, warned_as(rows, 32, 5, 20, 4), PLAN, 20)
    text = json.dumps(found)
    assert "http" not in text.replace("http pages", "").replace("https, false", "") and "/page" not in text


def test_a_missing_column_stops_the_measurement():
    rows = rows_like_the_test()
    with pytest.raises(ValueError, match="login_page"):
        evaluation.measure(rows.drop(columns="login_page"), warned_as(rows, 1, 1, 1, 1), PLAN, 20)


# --- Lock and one use ------------------------------------------------------

@pytest.fixture
def place(tmp_path, monkeypatch):
    """The whole test with invented rows and scores, and its own folders.  xgboost is a stand-in here."""
    need_files(evaluation.V2_1, evaluation.details_path(evaluation.V2_1))
    rows = rows_like_the_test()
    for name in ("t.json", "x.safetensors"):
        (tmp_path / name).write_text("model")
    details = tmp_path / "m.details.json"
    details.write_text(json.dumps({"version": "9", "files": {"trees": {"name": "t.json"}, "text": {"name": "x.safetensors"}}}))
    monkeypatch.setattr(evaluation, "warnings_of", lambda found, _details: warned_as(found, 32, 0, 20, 4))
    rows.to_parquet(tmp_path / "test.parquet")
    (tmp_path / "plan.json").write_text(json.dumps(
        PLAN | {"test_file": "test.parquet", "test_file_sha256": evaluation.sha256(tmp_path / "test.parquet")}))
    for name, value in {"PLAN": "plan.json", "RESULTS": "results.json", "MISTAKES": "mistakes.csv", "RAW_DIR": "",
                        "MODELS": ""}.items():
        monkeypatch.setattr(evaluation, name, tmp_path / value)
    evaluation.write_lock(details, tmp_path / "lock.json")
    return tmp_path


def test_the_test_runs_once(place):
    evaluation.test(place / "lock.json")
    first = (place / "results.json").read_bytes()
    assert set(json.loads(first)["headline"]) == {"phishing caught", "false alarms"}
    assert (place / "mistakes.csv").exists()
    with pytest.raises(SystemExit, match="already been used"):
        evaluation.test(place / "lock.json")
    with pytest.raises(SystemExit, match="already been used"):
        evaluation.write_lock(place / "m.details.json", place / "other.json")
    assert (place / "results.json").read_bytes() == first


@pytest.mark.parametrize("name", ["test.parquet", "t.json", "x.safetensors", "m.details.json", "plan.json"])
def test_a_changed_file_stops_the_test(place, name):
    path = place / name
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(SystemExit, match="Nothing was measured"):
        evaluation.test(place / "lock.json")
    assert not (place / "results.json").exists()


@pytest.mark.parametrize("name", ["scoring_code_sha256", "measuring_code_sha256", "package_versions"])
def test_changed_code_stops_the_test(place, name):
    lock = json.loads((place / "lock.json").read_text())
    lock[name][next(iter(lock[name]))] = "0"
    (place / "lock.json").write_text(json.dumps(lock))
    with pytest.raises(SystemExit, match=name):
        evaluation.test(place / "lock.json")


def test_a_lock_is_never_replaced(place):
    with pytest.raises(SystemExit, match="new name"):
        evaluation.write_lock(place / "m.details.json", place / "lock.json")


def test_saving_never_replaces_a_file(tmp_path):
    path = tmp_path / "results.json"
    evaluation.save(path, {"first": 1})
    with pytest.raises(FileExistsError):
        evaluation.save(path, {"second": 2})
    assert json.loads(path.read_text()) == {"first": 1}
    assert [file.name for file in tmp_path.iterdir()] == ["results.json"]


def test_a_full_disk_leaves_nothing_that_stops_a_rerun(place, monkeypatch):
    def full(_descriptor):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as change:
        change.setattr(evaluation.os, "fsync", full)
        with pytest.raises(OSError, match="No space"):
            evaluation.test(place / "lock.json")
    assert not (place / "results.json").exists() and not (place / "mistakes.csv").exists()
    assert not list(place.glob(".*draft"))
    evaluation.test(place / "lock.json")
    assert (place / "results.json").exists()


def test_a_lock_is_named_after_the_version_of_the_model(place, monkeypatch):
    monkeypatch.setattr(evaluation, "PROCESSED", place)
    command = ["evaluate_url_model_v3.py", "lock", "--details", str(place / "m.details.json"), "--name"]
    monkeypatch.setattr("sys.argv", [*command, "v3.1"])
    with pytest.raises(SystemExit, match="is version 9"):
        evaluation.main()
    monkeypatch.setattr("sys.argv", [*command, "v9"])
    evaluation.main()
    assert (place / "url_lock_v9.json").exists()


def test_http_pages_are_scored_as_collected_only_where_asked(monkeypatch):
    rows = rows_like_the_test()

    def by_scheme(urls):
        http = urls.str.startswith("http://").to_numpy()
        return {"medium": http, "high": http}
    monkeypatch.setattr(evaluation, "v2_1_levels", by_scheme)
    monkeypatch.setattr(evaluation, "levels_of", lambda raw, _cutoffs: {"medium": raw > 0, "high": raw > 0})
    monkeypatch.setattr(evaluation, "load_link_model", lambda _path: SimpleNamespace(
        cutoffs=None, raw_scores=lambda urls: np.array([url.startswith("http://") for url in urls], float)))
    warned = evaluation.warnings_of(rows, None)
    for levels in warned.values():
        assert not levels["medium"].any() and not levels["high"].any()
        assert (levels["medium, as collected"] == rows["http_page"].to_numpy()).all()


def test_the_dry_run_has_the_columns_and_groups_of_the_test():
    base = rows_like_the_test().query("group == 'headline'").drop(columns=["group", "weight"])
    old = pd.DataFrame([{"clean": f"https://{host}/x", "url": f"https://{host}/x", "label": 0, "pool": "old", "kind": "path",
                         "source": "phreshphish", "domain": host, "site": f"me.{host}", "shared": shared, "http_page": False,
                         "login_page": False, "company_name": False}
                        for host, shared in (("bit.ly", False), ("dropbox.com", False), ("host.example", True),
                                             ("plain.example", False))])
    found = evaluation.like_the_test(pd.concat([base.assign(shared=False, site=base["domain"]), old]))
    assert set(evaluation.COLUMNS) <= set(found.columns)
    assert found["group"].value_counts().to_dict() == {
        "headline": len(base), "shared hosting": 1, "short links": 1, "shared files": 1}
    assert found.loc[found["group"] == "shared hosting", "domain"].tolist() == ["me.host.example"]
