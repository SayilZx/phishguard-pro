"""
The data of version 3: switches for unclear sources, one domain in one set, a new
test that nothing else can read, and registration lookups that keep failures apart.

No test here uses the network or the real data.
"""

import gzip
import io
import json
import urllib.error

import numpy as np
import pandas as pd
import pytest

from scripts import build_url_dataset_v3 as build
from scripts import collect_site_records as records


def links(rows, source, **more):
    frame = pd.DataFrame(rows, columns=["url", "date"]).assign(source=source, lang="", **more)
    return build.describe_all(frame)


@pytest.fixture
def world(tmp_path, monkeypatch):
    """Small made-up sources that need every rule of the split."""
    phishing = [(f"https://bad{chr(97 + n % 26)}{chr(97 + n // 26)}word.example.{'com' if n % 2 else 'net'}/{'p' * (n % 3)}",
                 f"2026-{month}-10T00:00") for n in range(120) for month in ("05", "09", "11")[n % 3:n % 3 + 1]]
    phishing = [(url.replace(".example.", "x."), date) for url, date in phishing]
    phishing += [("https://bothtimes.com/a", "2026-05-01T00:00"), ("https://bothtimes.com/b", "2026-11-05T00:00"),
                 ("https://seenbefore.com/a", "2026-11-05T00:00"), ("https://studied.com/", "2026-12-26T00:00"),
                 ("https://indatabank.com/a", "2026-12-01T00:00"), ("https://evil.pages.dev/", "2026-11-09T00:00"),
                 ("https://listed-and-crawled.com/", "2026-05-01T00:00")]
    phishing += [(f"https://machine-{n}.shop/", "2026-11-20T00:00") for n in range(20)]
    tables = {"phishing": links(phishing, "tweetfeed").sort_values("date").reset_index(drop=True)}
    tables["bank"] = links([("http://indatabank.com/z", ""), ("http://banked.com/z", ""),
                            ("http://waschecked.com/z", "")], "phishing_database")
    tables["old"] = links([("https://oldtrain.com/a", "2025-01-01"), ("https://oldvalid.com/a", "2025-01-01")],
                          "phreshphish", pool="old").assign(label=0, set=["train", "validation"])

    def crawled(part):
        rows = [(f"http://www.{part}{n}.org/{'' if n % 2 else 'page/?q=1#x'}", "2026-12-05") for n in range(40)]
        rows += [(f"https://everywhere{n}.org/a", "2026-12-05") for n in range(5)]
        rows += [("https://listed-and-crawled.com/", "2026-12-05"), ("https://oldtrain.com/b", "2026-12-05")]
        return links(rows, "common_crawl", pool="random", redirect="")

    monkeypatch.setattr(build, "RAW_DIR", tmp_path)
    monkeypatch.setattr(build, "MANIFEST", tmp_path / "manifest.json")
    monkeypatch.setattr(build, "SHORTCUTS", tmp_path / "shortcuts.json")
    monkeypatch.setattr(build, "MANIFEST_31", tmp_path / "manifest31.json")
    monkeypatch.setattr(build, "FILES", tmp_path)
    monkeypatch.setattr(build.v2, "RAW_DIR", tmp_path / "v2")
    (tmp_path / "v2").mkdir()
    pd.DataFrame({"domain": ["waschecked.com"]}).to_parquet(tmp_path / "v2" / "separate_check.parquet")
    monkeypatch.setattr(build, "phishing_rows", lambda: tables["phishing"].copy())
    monkeypatch.setattr(build, "phishing_database_rows", lambda: tables["bank"].copy())
    monkeypatch.setattr(build, "old_rows", lambda: tables["old"].copy())
    monkeypatch.setattr(build, "crawl_rows", crawled)
    monkeypatch.setattr(build, "wikidata_rows", lambda: links([("https://official.org/", "")], "wikidata"))
    monkeypatch.setattr(build, "wikipedia_rows", lambda: links([("https://cited.org/page", "")], "wikipedia"))
    monkeypatch.setattr(build, "listed_as_bad", lambda: set(tables["phishing"]["domain"]) | {"banked.com"})
    monkeypatch.setattr(build, "earlier_domains", lambda: {"seenbefore.com", "oldtrain.com", "oldvalid.com"})
    monkeypatch.setattr(build, "_earlier_sites", lambda: set())
    monkeypatch.setattr(build, "studied_domains", lambda: {"studied.com"})
    return tmp_path


def built(world):
    build.build()
    return pd.read_parquet(world / build.DATASET_30), pd.read_parquet(world / build.TEST)


@pytest.mark.parametrize("url, clean, kind", [
    ("http://www.Example.com/", "https://example.com", "homepage"),
    ("https://example.com/Path/?q=1#top", "https://example.com/Path", "path"),
    ("http://example.com?next=a", "https://example.com", "homepage"),
])
def test_both_classes_get_the_same_shape(url, clean, kind):
    found = build.describe(url)
    assert (found["clean"], found["kind"]) == (clean, kind)


@pytest.mark.parametrize("url, site, shared", [
    ("https://a.name.pages.dev/x", "name.pages.dev", True),
    ("https://shop.weebly.com/", "shop.weebly.com", True),
    ("https://a.foo.blogspot.de/", "foo.blogspot.com", True),
    ("https://portal.unilag.edu.ng/", "unilag.edu.ng", False),
])
def test_customer_site_on_shared_hosting(url, site, shared):
    found = build.describe(url)
    assert (found["site"], found["shared"]) == (site, shared)


def test_unclear_sources_follow_the_switches(monkeypatch):
    assert not build.allowed("phishtank", "train") and not build.allowed("jpcert", "train")
    assert not {"phishtank", "jpcert"} & set(build.SWITCHES)
    assert build.allowed("phishing_database", "train")
    assert not build.allowed("phishing_database", "validation")
    assert not build.allowed("phishing_database", "test")
    assert not build.allowed("phreshphish", "test")
    monkeypatch.setitem(build.SWITCHES, "common_crawl", {"on": False, "sets": ("train", "validation", "test")})
    assert not build.allowed("common_crawl", "train")
    assert not any(name.startswith("cluster") for name in build.addresses())
    with pytest.raises(SystemExit):
        build.crawl()


def test_a_switched_off_source_leaves_no_row(world, monkeypatch):
    monkeypatch.setitem(build.SWITCHES, "phishing_database", {"on": False, "sets": ("train",)})
    monkeypatch.setitem(build.SWITCHES, "phreshphish", {"on": False, "sets": ("train", "validation")})
    frame, _ = built(world)
    assert not {"phishing_database", "phreshphish"} & set(frame["source"])


def test_split_keeps_every_rule(world):
    frame, test = built(world)
    headline = test[test["group"] == "headline"]
    train, valid = (set(frame.loc[frame["set"] == part, "domain"]) for part in ("train", "validation"))
    assert not train & valid and not (train | valid) & set(headline["domain"])
    assert set(headline["label"]) == {0, 1}
    # Seen in any earlier data, looked up, in the undated list, or first listed long ago
    assert not {"seenbefore.com", "studied.com", "indatabank.com", "bothtimes.com",
                "listed-and-crawled.com"} & set(headline["domain"])
    assert (headline.loc[headline["label"] == 1, "date"] >= build.TEST_FROM).all()
    assert "waschecked.com" not in train and "banked.com" in train
    assert "oldtrain.com" in train and "oldvalid.com" in valid
    # A genuine name on a list of phishing is not used as genuine
    assert not ((frame["domain"] == "listed-and-crawled.com") & (frame["label"] == 0)).any()
    # Names from one machine: a few in the test, none in training
    assert headline["domain"].str.startswith("machine-").sum() == build.FAMILY_CAP
    assert set(test["source"]) <= {"tweetfeed", "cert_polska", "common_crawl", "wikipedia"}
    assert not any(build.leakage(frame, test, build.earlier_domains()).values())


def test_shared_hosting_is_outside_the_headline(world):
    _, test = built(world)
    row = test[test["key"] == "evil.pages.dev"].iloc[0]
    assert row["group"] == "shared hosting" and row["domain"] == "evil.pages.dev"
    assert not test.loc[test["group"] == "headline", "shared"].any()


def test_both_halves_of_the_headline_count_the_same(world):
    _, test = built(world)
    headline = test[test["group"] == "headline"]
    totals = headline.groupby(["label", "kind"])["weight"].sum()
    for label in (0, 1):
        assert totals[label, "homepage"] == pytest.approx(totals[label, "path"])
        assert totals[label].sum() == pytest.approx((headline["label"] == label).sum())


def test_the_new_test_is_reserved_once_and_not_given_out(world):
    built(world)
    (world / build.DATASET_30).rename(world / build.DATASET)
    with pytest.raises(SystemExit):
        build.build()
    for part in ("test", "headline", "all"):
        with pytest.raises(ValueError):
            build.load(part)
    assert set(build.load("train")["set"]) == {"train"}
    manifest = json.loads((world / "manifest.json").read_text())
    assert manifest["test"]["sha256"] == build._sha256(world / build.TEST)
    assert "://" not in json.dumps(manifest["counts"])


def many(ending, count, date):
    return [(f"https://{ending}{chr(97 + n // 26)}{chr(97 + n % 26)}.{ending}/a", date) for n in range(count)]


def test_training_endings_use_no_phishing_from_the_validation_or_test_period(monkeypatch):
    early = (many("shop", 9, "2026-08-31T23:59") + many("mom", 5, "2026-07-01T00:00")
             + many("com", 30, "2026-08-01T00:00") + many("de", 30, "2026-08-01T00:00")
             + many("cc", 3, "2026-08-01T00:00") + many("buzz", 40, "2026-06-30T00:00"))
    late = many("bond", 50, "2026-09-01T00:00") + many("casa", 50, "2026-11-20T00:00")
    monkeypatch.setattr(build, "phishing_rows", lambda: links(early, "tweetfeed"))
    before = build.training_endings()
    monkeypatch.setattr(build, "phishing_rows", lambda: links(early + late, "tweetfeed"))
    assert build.training_endings() == before == ("shop", "mom", "cc")


def test_only_the_genuine_training_rows_of_same_endings_change():
    def rows(name, part, pool, label=0):
        return links([(f"https://{name}/a", "2026-08-01")], "common_crawl", pool=pool).assign(label=label, set=part)

    old = build.add_tags(pd.concat([
        rows("stays.shop", "train", "same endings"), rows("leaves.dev", "train", "same endings"),
        rows("random.dev", "train", "random"), rows("bad.dev", "train", "list", 1),
        rows("checked.dev", "validation", "same endings")], ignore_index=True))
    new = pd.concat([rows(name, "train", "same endings") for name in
                     ("fresh.mom", "never.mom", "random.dev", "other.shop")], ignore_index=True)
    frame = build.replace_same_endings(old, new, ("shop", "mom"), {"never.mom"})
    assert list(frame["domain"]) == ["stays.shop", "random.dev", "bad.dev", "checked.dev", "fresh.mom"]
    assert frame.iloc[-1][["label", "set", "pool"]].tolist() == [0, "train", "same endings"]
    assert list(frame.columns) == list(old.columns)


def test_version_31_leaves_the_first_files_alone_and_is_the_one_in_use(world, monkeypatch):
    first, _ = built(world)
    sums = {name: build._sha256(world / name) for name in (build.DATASET_30, build.TEST, "manifest.json")}
    monkeypatch.setattr(build, "training_endings", lambda: ("shop", "mom"))
    (world / "crawl" / "train_new_endings").mkdir(parents=True)
    crawled = pd.DataFrame({"url": ["https://fresh.mom/a"], "date": ["2026-08-05"], "lang": [""],
                            "pool": ["same endings"], "redirect": [""]})
    crawled.to_parquet(world / "crawl" / "train_new_endings.parquet")
    build.build_31()
    assert sums == {name: build._sha256(world / name) for name in sums}
    valid = first[first["set"] == "validation"].reset_index(drop=True)
    pd.testing.assert_frame_equal(build.load("validation").reset_index(drop=True), valid)
    assert set(build.load("train")["domain"]) - set(first["domain"]) == {"fresh.mom"}
    with pytest.raises(ValueError):
        build.load("test")
    with pytest.raises(SystemExit):
        build.build_31()


def test_the_built_validation_rows_are_those_of_the_first_build():
    if not build.MANIFEST_31.exists():
        pytest.skip("version 3.1 is not built")
    now, first = (json.loads(path.read_text()) for path in (build.MANIFEST_31, build.MANIFEST))
    for name in ("validation_rows_sha256", "other_training_rows_sha256"):
        assert now[name]["first"] == now[name]["now"]
    assert now["test"]["sha256"] == first["test"]["sha256"]
    assert len(now["training_endings"]["list"]) == len(first["settings"]["endings"])


def test_leakage_is_noticed(world):
    frame, test = built(world)
    stolen = test[test["group"] == "headline"].head(1)[build.COLUMNS].assign(set="train")
    found = build.leakage(pd.concat([frame, stolen], ignore_index=True), test, build.earlier_domains())
    assert found["domains in training and the headline test"] == 1
    assert found["same link in the test and in training or validation"] == 1


def test_names_from_one_machine_are_one_family():
    assert build.family_of("page2708.shop") == build.family_of("page-2808.help") != build.family_of("pages1.help")
    assert build.family_of("pl123.shop") == build.family_of("pl9.top")
    assert build.family_of("abc.com") == "abc.com" and build.family_of("123.com") == "123.com"


def test_a_family_follows_its_first_name(world, monkeypatch):
    rows = [("https://page2708.shop/", "2026-05-10T00:00"), ("https://page2808.help/", "2026-09-10T00:00"),
            ("https://page2908.help/", "2026-11-10T00:00"), ("https://fresh-1.top/", "2026-11-10T00:00")]
    monkeypatch.setattr(build, "phishing_rows", lambda: links(rows, "tweetfeed"))
    monkeypatch.setattr(build, "listed_as_bad", lambda: set())
    frame, test = built(world)
    listed = set(frame.loc[frame["source"] == "tweetfeed", "domain"])
    assert listed == {"page2708.shop"}
    assert set(test.loc[test["label"] == 1, "domain"]) == {"fresh-1.top"}


def test_wikipedia_file_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "RAW_DIR", tmp_path)
    monkeypatch.setattr(build, "FILES", tmp_path)
    monkeypatch.setattr(build, "WIKIS", ("xx",))
    text = (b"INSERT INTO `externallinks` VALUES\n(1,2,'https://ng.edu.example.www.','/a\\'b?x=1'),\n"
            b"(2,2,'http://org.archive.web.','/save'),(3,2,'http://com.small.:8080',NULL);\n")
    with gzip.open(tmp_path / "wikipedia_xx.sql.gz", "wb") as file:
        file.write(text)
    assert sorted(build.wikipedia_rows()["url"]) == ["http://small.com:8080", "https://www.example.edu.ng/a'b?x=1"]


class Answer(io.BytesIO):
    pass


def refuse(code):
    def answer(*_, **__):
        raise urllib.error.HTTPError("x", code, "", {}, None)
    return answer


@pytest.mark.parametrize("code, outcome", [(404, "missing"), (429, "refused"), (403, "refused"), (500, "error")])
def test_only_a_404_counts_as_a_missing_record(monkeypatch, code, outcome):
    monkeypatch.setattr(records.time, "sleep", lambda _: None)
    monkeypatch.setattr(records.urllib.request, "urlopen", refuse(code))
    assert records.ask("https://registry.example", "a.com")["outcome"] == outcome


def test_no_owner_or_status_is_kept(monkeypatch):
    record = {"events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}],
              "status": ["client hold"], "entities": [{"vcardArray": ["a person"]}]}
    monkeypatch.setattr(records.urllib.request, "urlopen",
                        lambda *_, **__: Answer(json.dumps(record).encode()))
    assert records.ask("https://registry.example", "a.com") == {"outcome": "found", "created": "2026-12-01T00:00:00Z"}


def test_a_server_that_refuses_is_left_alone(tmp_path, monkeypatch):
    names = [f"n{number}.com" for number in range(10)] + ["x.nowhere"]
    pd.DataFrame({"domain": names, "group": "phishing", "source": "", "date": "", "order": ""}).to_parquet(
        tmp_path / "sample.parquet")
    asked = []
    monkeypatch.setattr(records, "FOLDER", tmp_path)
    monkeypatch.setattr(records, "SAMPLE", tmp_path / "sample.parquet")
    monkeypatch.setattr(records, "servers", lambda: {"com": "https://registry.example/com"})
    monkeypatch.setattr(records.time, "sleep", lambda _: None)
    monkeypatch.setattr(records, "ask", lambda _, name: asked.append(name) or {"outcome": "refused", "detail": 429})
    records.lookup("first")
    rows = [json.loads(line) for line in (tmp_path / "first.jsonl").read_text().splitlines()]
    assert len(asked) == 3 and len(rows) == 11
    assert {row["outcome"] for row in rows} == {"refused", "no server"}
    records.lookup("first")                                  # started again: nothing is asked twice
    assert len(asked) == 3


def test_interval_contains_the_share():
    low, high = records.interval(5, 100)
    assert 0 < low < 5 < high < 15
    assert records.interval(0, 0) == [0.0, 100.0]


def test_tags_for_the_separate_results():
    rows = links([("http://a.org/login", ""), ("https://paypa1-help.top/", ""), ("https://www.paypal.com/signin", ""),
                  ("https://shop.de/blog", "")], "common_crawl")
    found = build.add_tags(rows)
    assert found["http_page"].tolist() == [True, False, False, False]
    assert found["login_page"].tolist() == [True, False, True, False]
    assert found["company_name"].tolist() == [False, True, False, False]
    assert found["country_ending"].tolist() == [False, False, False, True]
    # The lists of phishing do not say reliably whether a page used http
    assert not build.add_tags(rows.assign(source="tweetfeed"))["http_page"].any()


def test_nothing_of_the_new_data_is_tracked_by_git():
    import subprocess

    tracked = subprocess.run(["git", "ls-files", "data/raw"], cwd=build.PROJECT_ROOT,
                             capture_output=True, text=True, check=True).stdout
    assert tracked == ""


def test_committed_files_hold_no_link():
    for path in (build.MANIFEST, build.SHORTCUTS, build.MANIFEST_31, build.SHORTCUTS_31, records.REPORT):
        if path.exists():
            assert "://" not in path.read_text(), path.name


def test_weights_do_not_change_the_size_of_a_class():
    frame = pd.DataFrame({"label": [1] * 9 + [0], "kind": ["path"] * 8 + ["homepage"] * 2, "key": range(10)})
    weights = build.half_and_half(frame)
    assert np.isclose(weights[:9].sum(), 9) and np.isclose(weights[8], 4.5)
