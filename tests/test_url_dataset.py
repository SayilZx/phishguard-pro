"""
The URL dataset and the measurements: no domain in two sets, no conflicting
labels, and a test set that can be used only once.

xgboost is a stand-in in this test suite, so no model is trained here.
"""



import json

import numpy as np
import pandas as pd
import pytest

from scripts import build_url_dataset as build


def write_source(folder, rows):
    pd.DataFrame(rows, columns=["url", "label", "date", "part"]).assign(
        lang="en", target="").to_parquet(folder / "phreshphish.parquet")


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "RAW_DIR", tmp_path)
    monkeypatch.setattr(build, "MANIFEST", tmp_path / "manifest.json")
    return tmp_path


@pytest.mark.parametrize("url, domain", [
    ("https://shop.example.co.uk/a", "example.co.uk"),
    ("https://portal.unilag.edu.ng/a", "unilag.edu.ng"),
    ("http://google.com:80@login.evil.com/a", "evil.com"),
    ("https://victim.vercel.app/a", "vercel.app"),
    ("https://victim.blogspot.hu/a", "blogspot.com"),       # one platform, many endings
    ("https://victim.blogspot.co.uk/a", "blogspot.com"),
    ("http://198.51.100.7/a", "198.51.100.7"),
    ("http://[2001:db8::7]/a", "2001:db8::7"),
])
def test_registered_domain_of_a_url(url, domain):
    assert build.describe_url(url)[2] == domain


@pytest.mark.parametrize("url", ["", None, "ftp://example.com/", "http://", "http://user@/x",
                                 "javascript:alert(1)", "example.com"])
def test_unusable_urls_are_dropped(url):
    assert build.describe_url(url) is None


def test_no_domain_and_no_url_is_in_two_sets(folder):
    rows = [(f"https://{host}.site{number}.com/{part}{number % 7}", label, f"2025-0{1 + number % 9}-01", part)
            for number in range(600) for host, label in (("a", "phish"), ("b", "benign"))
            for part in ("train", "test")]
    write_source(folder, rows)
    counts = {}
    frame = build.build_main(counts)
    assert set(frame["set"]) == {"train", "validation", "test"}
    assert (frame.groupby("domain")["set"].nunique() == 1).all()
    assert frame["key"].is_unique
    # Our test set holds only rows of the source's later part, the others none
    assert ((frame["part"] == "test") == (frame["set"] == "test")).all()
    assert sum(counts["final"][name]["phishing"] + counts["final"][name]["legitimate"]
               for name in counts["final"]) == len(frame)


def test_url_with_both_labels_is_dropped_and_copies_are_merged(folder):
    write_source(folder, [
        ("https://www.both.com/x", "phish", "2025-01-01", "train"),
        ("http://both.com/x/", "benign", "2025-01-02", "train"),        # same page, other label
        ("https://copy.com/x", "phish", "2025-01-03", "train"),
        ("http://www.copy.com/x/?id=1#top", "phish", "2025-01-01", "train"),  # the earliest copy
        ("https://copy.com/y", "phish", "2025-01-02", "train"),
        ("http://", "phish", "2025-01-02", "train"),
    ])
    frame = pd.read_parquet(folder / "phreshphish.parquet")
    frame["label"] = frame["label"].map({"phish": 1, "benign": 0})
    counts = {}
    cleaned = build.clean_rows(frame.sort_values("date"), counts)
    assert sorted(cleaned["clean"]) == ["http://www.copy.com/x?id=1", "https://copy.com/y"]
    assert counts["dropped_conflicting_label"] == {"phishing": 1, "legitimate": 1}
    assert counts["dropped_duplicate"] == {"phishing": 1, "legitimate": 0}


def test_one_domain_cannot_fill_a_set(folder):
    write_source(folder, [(f"https://p{number}.vercel.app/", "phish", "2025-01-01", part)
                          for number in range(500) for part in ("train", "test")]
                 + [("https://ordinary.example/", "benign", "2025-01-01", "train")])
    frame = build.build_main({})
    assert (frame["domain"] == "vercel.app").sum() == build.DOMAIN_CAP


def test_separate_check_shares_nothing_with_the_main_source(folder, monkeypatch):
    monkeypatch.setattr(build, "_read_phishing_database", lambda path: [
        "http://seen.com/other", "http://new-bad.example/a", "http://new-bad.example/b",
        "http://new-bad.example/c", "http://both.example/x"])
    pd.DataFrame({"url": ["https://fresh.org/a", "https://sub.seen.com/", "https://both.example/x",
                          "https://www.gtbank.com/help"]}).to_parquet(folder / "common_crawl.parquet")
    frame = build.build_external({"seen.com"}, set(), {})
    assert set(frame["domain"]) == {"new-bad.example", "fresh.org"}
    assert (frame["domain"] == "new-bad.example").sum() == build.EXTERNAL_CAP


def test_ordinary_sites_are_kept_out_of_the_data(folder):
    sites = [site for names in build.ORDINARY_SITES.values() for site in names]
    assert len(sites) == len(set(sites)) == 50
    assert all(build.registered_domain(site) == site for site in sites)
    write_source(folder, [(f"https://portal.{site}/login", "benign", "2025-01-01", part)
                          for site in sites for part in ("train", "test")]
                 + [("https://other.example/", "phish", "2025-01-01", "train")])
    counts = {}
    assert not set(build.build_main(counts)["domain"]) & set(sites)
    assert counts["dropped_ordinary_site"]["legitimate"] == 50


def test_training_cannot_read_the_test_set():
    from scripts import train_xgboost

    with pytest.raises(ValueError):
        train_xgboost.load("test")


def test_the_test_set_can_be_used_only_once(tmp_path, monkeypatch):
    from scripts import evaluate_url_model

    done = tmp_path / "done.json"
    done.write_text('{"test": {}}')
    monkeypatch.setattr(evaluate_url_model, "RESULTS_JSON", done)
    monkeypatch.setattr(evaluate_url_model.pd, "read_parquet", lambda *a, **k: pytest.fail("read"))
    with pytest.raises(SystemExit):
        evaluate_url_model.main()
    assert done.read_text() == '{"test": {}}'


def test_measurements_agree_with_scikit_learn():
    from sklearn import metrics
    from scripts.url_metrics import best_single_threshold, measure

    chance = np.random.default_rng(1)
    labels = chance.integers(0, 2, 3000)
    scores = np.round(np.clip(labels * 0.3 + chance.random(3000) * 0.7, 0, 1), 2)
    found = measure(labels, scores, 0.5, chance.integers(0, 400, 3000), repeats=200)
    warned = scores >= 0.5
    for name, expected in (
        ("balanced_accuracy", metrics.balanced_accuracy_score(labels, warned)),
        ("precision", metrics.precision_score(labels, warned)),
        ("recall", metrics.recall_score(labels, warned)),
        ("auc_roc", metrics.roc_auc_score(labels, scores)),
        ("false_alarm_rate", warned[labels == 0].mean()),
    ):
        assert found[name]["value"] == pytest.approx(expected, abs=1e-4), name
        low, high = found[name]["ci95"]
        assert low < expected < high
    assert list(found["confusion_matrix"].values()) == metrics.confusion_matrix(
        labels, warned).ravel().tolist()

    best = max(metrics.balanced_accuracy_score(labels, scores >= limit) for limit in np.unique(scores))
    for direction in (1, -1):
        assert best_single_threshold(labels, direction * scores)["balanced_accuracy"] == (
            pytest.approx(best))


def test_intervals_treat_a_domain_as_one_observation():
    """2,000 pages of 20 sites say much less than 2,000 pages of 2,000 sites."""
    from scripts.url_metrics import measure

    site = np.repeat(np.arange(20), 100)
    labels = site % 2
    scores = np.where(site % 5 == 0, 1 - labels, labels).astype(float)
    few = measure(labels, scores, 0.5, site, repeats=300)["recall"]["ci95"]
    many = measure(labels, scores, 0.5, np.arange(2000), repeats=300)["recall"]["ci95"]
    assert few[1] - few[0] > 5 * (many[1] - many[0])


def test_mistake_files_hold_no_clickable_address():
    from scripts.evaluate_url_model import defang

    assert defang("https://evil.example/a.php") == "hxxps://evil[.]example/a[.]php"


def test_no_dataset_url_is_tracked_by_git():
    import subprocess

    tracked = subprocess.run(["git", "ls-files", "data/raw"], cwd=build.PROJECT_ROOT,
                             capture_output=True, text=True, check=True).stdout
    assert tracked == ""


def test_weights_remove_the_link_between_path_and_label():
    from scripts.train_xgboost import path_weights

    labels = np.array([1] * 60 + [0] * 40)
    path = np.array([0] * 50 + [9] * 10 + [0] * 5 + [9] * 35)
    weights = path_weights(pd.DataFrame({"path_length": path}), labels)
    for group in (path == 0, path > 0):
        phishing = weights[group & (labels == 1)].sum()
        assert phishing == pytest.approx(weights[group & (labels == 0)].sum())
        assert phishing * 2 == pytest.approx(group.sum())       # keeps its share


def test_risk_cutoffs_are_the_lowest_with_few_enough_false_alarms():
    from scripts.train_xgboost import choose_cutoffs, risk_levels

    labels = np.array([0] * 1000 + [1] * 1000)
    scores = np.concatenate([np.linspace(0, 0.8, 1000), np.linspace(0.3, 1, 1000)])
    medium, high = choose_cutoffs(labels, scores)
    legitimate = scores[:1000]
    assert (legitimate >= medium).mean() <= 0.10 < (legitimate >= medium - 0.001).mean()
    assert (legitimate > high).mean() <= 0.02 < (legitimate > high - 0.001).mean()
    # What the app shows after the conversion is exactly what the raw cut-offs say
    found = risk_levels(labels, scores, choose_cutoffs(labels, scores), np.arange(2000), 50)
    assert found["medium_or_high"]["confusion_matrix"]["false_positive"] == (legitimate >= medium).sum()
    assert found["high"]["confusion_matrix"]["false_positive"] == (legitimate > high).sum()
    assert found["high"]["confusion_matrix"]["true_positive"] == (scores[1000:] > high).sum()


def test_published_results_name_sites_and_not_pages():
    """A page address can hold a person's name or a token."""
    text = (build.PROJECT_ROOT / "data" / "processed" / "url_evaluation_v2.json").read_text()
    assert "://" not in text
    known = {site for groups in (build.ORDINARY_SITES, build.SPARE_SITES)
             for names in groups.values() for site in names}
    for found in json.loads(text)["ordinary_pages"]["false_alarms"].values():
        assert found["count"] == len(found["list"])
        for page in found["list"]:
            assert set(page) == {"group", "site", "score"}
            assert page["site"] in known


def test_fresh_rows_share_no_domain_with_earlier_data(folder):
    from scripts import fresh_test_sites

    listed = "lautech.edu.ng"
    assert listed in fresh_test_sites.NIGERIAN["Nigerian university"][1]
    write_source(folder, [
        ("https://a.new.com/1", "benign", "2025-10-01", "test"),
        ("https://bad.example/1", "phish", "2025-10-01", "test"),
        ("https://old-part.com/1", "benign", "2025-01-01", "train"),
        ("https://b.trained.com/1", "phish", "2025-10-01", "test"),
        ("https://separate.com/1", "phish", "2025-10-01", "test"),
        ("https://www.gtbank.com/1", "benign", "2025-10-01", "test"),
        (f"https://{listed}/1", "benign", "2025-10-01", "test"),
    ])
    pd.DataFrame({"domain": ["trained.com"]}).to_parquet(folder / "dataset.parquet")
    pd.DataFrame({"domain": ["separate.com"]}).to_parquet(folder / "separate_check.parquet")
    assert set(build.build_fresh_rows({})["domain"]) == {"new.com", "bad.example"}


def test_fresh_sites_are_new_and_enough():
    from scripts import fresh_test_sites as listed

    groups = {**listed.NIGERIAN, **listed.OTHER}
    sites = [site for _, names in groups.values() for site in names]
    earlier = {site for part in (build.ORDINARY_SITES, build.SPARE_SITES)
               for names in part.values() for site in names}
    assert len(sites) == len(set(sites)) and not set(sites) & earlier
    assert all(build.registered_domain(site) == site for site in sites)
    assert sum(wanted for wanted, _ in listed.NIGERIAN.values()) >= 60
    assert sum(wanted for wanted, _ in groups.values()) >= 100


def test_the_fresh_test_runs_only_once(tmp_path, monkeypatch):
    from scripts import evaluate_url_model_v2_1 as fresh

    done = tmp_path / "done.json"
    done.write_text("{}")
    monkeypatch.setattr(fresh, "RESULTS_JSON", done)
    monkeypatch.setattr(fresh.pd, "read_parquet", lambda *a, **k: pytest.fail("read"))
    with pytest.raises(SystemExit):
        fresh.test()


def test_v2_is_compared_with_the_features_it_was_trained_on():
    from scripts.evaluate_url_model_v2_1 import v2_features
    from scripts.url_metrics import feature_frame

    urls = pd.Series(["https://www.futminna.edu.ng/a", "https://a.b7.com", "http://192.0.2.1/x",
                      "https://x.github.io/", "https://9mobile.com.ng"])
    old = v2_features(urls, feature_frame(urls))
    assert old["num_subdomains"].tolist() == [1, 1, 2, 1, 1]
    assert old["domain_has_digits"].tolist() == [0, 1, 1, 0, 0]
    assert old["has_free_hosting"].tolist() == [0, 0, 0, 1, 0]
