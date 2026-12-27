"""
The data for everyday links: the test is reserved before training rows are chosen, what
counts as one site, weights, and the two lists for the link rules.

No test here uses the network.  Tests that read local data files are skipped without them.
"""

import json
from datetime import date
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from scripts import build_everyday_data as everyday
from scripts import build_url_dataset_v3 as v3
from scripts import company_evidence as evidence
from scripts import evaluate_everyday_links as evaluation
from scripts import train_url_model_v3_2 as training

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "backend" / "link_rules"
KINDS = {"certificate", "wikidata", "shared_certificate", "name_servers", "own_ending"}


def rows_of(urls, **more):
    return everyday.add_unit(v3.describe_all(pd.DataFrame({"url": urls, "date": "", "source": "common_crawl", "lang": "",
                                                           "redirect": "", "pool": "random"} | more)))


# ---------------------------------------------------------------------------
# What counts as one site
# ---------------------------------------------------------------------------

def test_the_unit_is_the_site_the_customer_site_or_the_link():
    rows = rows_of(["https://www.shop.example.com/a", "https://anna.github.io/b", "https://docs.google.com/document/d/1",
                    "https://bit.ly/abc"])
    assert rows["place"].tolist() == ["ordinary", "shared hosting", "shared file", "short link"]
    assert rows["unit"].tolist() == ["example.com", "anna.github.io", "docs.google.com/document/d/1", "bit.ly/abc"]


def test_a_unit_that_was_seen_before_is_not_new():
    rows = rows_of(["https://example.com/a", "https://other.com/", "https://anna.github.io/", "https://ben.github.io/",
                    "https://bit.ly/abc", "https://bit.ly/xyz", "https://github.io/"])
    known = {"domains": {"example.com", "github.io", "bit.ly"}, "sites": {"anna.github.io"}, "keys": {"bit.ly/abc"}}
    assert everyday.is_new(rows, known).tolist() == [False, True, False, True, False, True, False]


# ---------------------------------------------------------------------------
# Order of work
# ---------------------------------------------------------------------------

def test_training_blocks_are_not_read_before_the_test_is_reserved(tmp_path, monkeypatch):
    monkeypatch.setattr(everyday, "RAW_DIR", tmp_path)
    with pytest.raises(SystemExit, match="reserved first"):
        everyday.crawl("train")
    with pytest.raises(SystemExit, match="reserved first"):
        everyday.build()


def test_the_test_is_reserved_only_once(tmp_path, monkeypatch):
    monkeypatch.setattr(everyday, "RAW_DIR", tmp_path)
    (tmp_path / everyday.SEALED).write_bytes(b"sealed")
    with pytest.raises(SystemExit, match="reserved once"):
        everyday.reserve()
    assert (tmp_path / everyday.SEALED).read_bytes() == b"sealed"


def test_the_test_cannot_be_loaded():
    with pytest.raises(ValueError, match="its own script"):
        everyday.load("test")


def test_reserved_rows_leave_out_what_was_seen_and_what_is_well_known(monkeypatch):
    urls = [f"https://site{n}.org/{'' if n % 2 else 'page'}" for n in range(20)]
    urls += ["https://famous.org/", "https://seen.org/", "https://listed.org/", "https://anna.github.io/"]
    rows = rows_of(urls)
    short = rows_of(["https://bit.ly/good", "https://bit.ly/unknown", "https://bit.ly/used"], pool="short links",
                    redirect=["https://official.org/x", "https://somebody.org/", "https://official.org/y"])
    hosted = rows_of(["https://carla.github.io/", "https://carla.github.io/page"], pool="shared hosting")
    found = everyday.choose_reserved(
        pd.concat([rows, short, hosted], ignore_index=True),
        {"domains": {"seen.org"}, "sites": set(), "keys": {"bit.ly/used"}},
        {"domains": {"listed.org"}, "sites": set(), "keys": set()}, {"famous.org"}, {"official.org"})
    groups = found.groupby("group")["domain"].apply(set)
    assert groups["random"] == {f"site{n}.org" for n in range(20)} | {"anna.github.io"}
    assert groups["random, known sites"] == {"famous.org"}
    assert groups["short links"] == {"bit.ly/good"}
    assert groups["shared hosting"] == {"carla.github.io"}
    assert not found["domain"].duplicated().any()


# ---------------------------------------------------------------------------
# Weights of version 3.2
# ---------------------------------------------------------------------------

@pytest.fixture
def weighted():
    rows = [(label, kind, place) for label, kind, place, count in (
        (1, "homepage", "favoured endings", 30), (0, "homepage", "favoured endings", 5), (1, "homepage", "ordinary", 10),
        (0, "homepage", "ordinary", 40), (1, "path", "ordinary", 7), (0, "path", "ordinary", 9)) for _ in range(count)]
    return pd.DataFrame(rows, columns=["label", "kind", "place"]).assign(source="one")


def test_full_balance_makes_both_classes_equal_in_each_place(weighted):
    weights = pd.Series(training.weights_of(weighted, 1.0))
    totals = weights.groupby([weighted["kind"], weighted["place"], weighted["label"]]).sum().unstack()
    assert np.allclose(totals[0] / totals[1], 1)


@pytest.mark.parametrize("balance", [0.0, 0.5, 1.0])
def test_balance_keeps_the_total_of_each_class_and_kind(weighted, balance):
    totals = pd.Series(training.weights_of(weighted, balance)).groupby([weighted["kind"], weighted["label"]]).sum()
    assert np.allclose(totals, len(weighted) / 4)


# ---------------------------------------------------------------------------
# Evidence for companies
# ---------------------------------------------------------------------------

FACTS = {"listed_as_phishing": False, "in_majestic_million": True, "cited_in_wikipedia": False, "owner": "", "names": [], "name_servers": ["ns1.example"]}


@pytest.mark.parametrize("change, kind", [
    ({}, "wikidata"),
    ({"owner": "Kuda Technologies Ltd"}, "certificate"),
    ({"owner": "Somebody Else Ltd"}, "wikidata"),
    ({"in_majestic_million": False}, None),
    ({"in_majestic_million": False, "owner": "Kuda Technologies Ltd"}, "certificate"),
    ({"listed_as_phishing": True, "owner": "Kuda Technologies Ltd"}, None),
    ({"in_majestic_million": False, "cited_in_wikipedia": True}, "wikidata"),
    ({"error": "gaierror"}, "wikidata"),
    ({"error": "gaierror", "in_majestic_million": False, "cited_in_wikipedia": True}, None),
    ({"name_servers": ["ns1.sedoparking.com"]}, None),
])
def test_what_counts_as_evidence(change, kind):
    assert evidence.kind_of("kuda.com", FACTS | change, ["Kuda", "Kuda Bank"], True) == kind


def test_a_domain_that_is_not_in_wikidata_needs_the_certificate():
    assert evidence.kind_of("paystack.com", FACTS, ["Paystack"], False) is None


def test_a_word_that_many_names_share_does_not_name_a_company():
    assert not evidence.names_company("Bank of Somewhere", ["Bank of Industry"])
    assert not evidence.names_company("First Hotel", ["First City Monument Bank"])


# ---------------------------------------------------------------------------
# The lists for the link rules
# ---------------------------------------------------------------------------

def test_the_new_company_list_has_evidence_for_every_domain():
    listed = json.loads((RULES / "companies_more.json").read_text(encoding="utf-8"))["companies"]
    first = json.loads((ROOT / "backend/message_checks/companies.json").read_text(encoding="utf-8"))["companies"]
    old = {company["name"]: company["domains"] for company in first}
    trail = json.loads(evidence.EVIDENCE.read_text(encoding="utf-8"))
    assert len({company["name"] for company in listed}) == len(listed)
    from_certificates = {name for facts in trail["domains"].values() for name in facts.get("names", [])}
    for company in listed:
        assert not set(company["domains"]) & set(company.get("unconfirmed", [])), company["name"]
        assert not set(company["domains"]) & set(old.get(company["name"], {})), company["name"]
        for domain, kind in company["domains"].items():
            assert kind.split()[0] in KINDS and kind.split()[1].startswith("2026-"), domain
            assert domain in trail["domains"] or domain in from_certificates, domain


def test_every_shared_place_has_a_source_and_says_who_runs_it():
    places = json.loads((RULES / "shared_places.json").read_text(encoding="utf-8"))["places"]
    assert len({place["host"] for place in places}) == len(places)
    for place in places:
        assert place["run_by"] or place["host"] in ("selar.com", "telegram.dog", "olx.pt", "share.hsforms.com")       # not proven, and said so
        assert place["service"] and place["what"] and place["evidence"], place["host"]



# ---------------------------------------------------------------------------
# Local files
# ---------------------------------------------------------------------------

@pytest.mark.skipif(not (everyday.RAW_DIR / everyday.DATASET).exists() or not (everyday.RAW_DIR / everyday.SEALED).exists(),
                    reason="needs the local data files of version 3.2 (scripts/build_everyday_data.py), which are not in git")
def test_no_reserved_site_is_in_the_training_rows():
    rows = pd.concat([everyday.load("train"), everyday.load("validation")])
    reserved = everyday.reserved_names()
    assert not set(reserved["key"]) & set(rows["key"])
    assert not set(reserved["domain"]) & set(rows["domain"])
    assert not set(rows.loc[rows["set"] == "train", "domain"]) & set(rows.loc[rows["set"] == "validation", "domain"])


# --- The one-time test ------------------------------------------------------

MINIMUM = {"links": 6, "with_a_path": 2}


def warned_about(urls, date="2027-01-02", source="tweetfeed"):
    rows = v3.describe_all(pd.DataFrame({"url": urls, "date": date, "source": source}))
    return everyday.add_unit(rows)


def nothing_known(**names):
    return {kind: set(names.get(kind, ())) for kind in ("domains", "sites", "keys", "families", "reference")}


def test_only_names_that_were_never_listed_before_are_new():
    rows = pd.concat([warned_about(["https://first-name.example.com/a", "https://winner77.shop", "https://brandnew.shop",
                                    "https://old-page.github.io", "https://new-page.github.io"]),
                      warned_about(["https://soonlisted.shop/a"], "2026-12-30"),
                      warned_about(["https://soonlisted.shop/b"], "2027-01-03")], ignore_index=True)
    known = nothing_known(domains=["example.com", "github.io"], sites=["old-page.github.io"], families=["winner"])
    found = evaluation.new_phishing(rows, known, date(2027, 1, 1))
    assert sorted(found["unit"]) == ["brandnew.shop", "new-page.github.io"]


def test_caps_hold_over_both_lists_together():
    rows = pd.concat([warned_about([f"https://samename.shop/{number}" for number in range(3)]),
                      warned_about([f"https://samename.shop/x{number}" for number in range(3)], source="cert_polska"),
                      warned_about(["https://bit.ly/abc"])], ignore_index=True)
    found = evaluation.with_caps(rows.assign(domain=rows["unit"]))
    assert len(found) == 3 and "short link" not in set(found["place"])


def test_a_hosting_service_counts_as_one_registered_domain():
    names = ("quiet", "river", "stone", "cloud", "maple")
    rows = warned_about([f"https://{name}.vercel.app" for name in names] + ["https://other.shop"])
    found = evaluation.with_caps(rows)
    assert found["domain"].value_counts().to_dict() == {"vercel.app": 3, "other.shop": 1}
    # but each customer site is judged as new or not on its own
    known = nothing_known(domains=["vercel.app"], sites=["quiet.vercel.app"])
    assert set(evaluation.new_phishing(rows, known, date(2027, 1, 1))["unit"]) == {
        "river.vercel.app", "stone.vercel.app", "cloud.vercel.app", "maple.vercel.app", "other.shop"}


def test_doubtful_entries_stay_in_and_are_marked(tmp_path):
    (tmp_path / "t.csv").write_text("2027-01-02 10:00:00,x,url,https://wellknown.com/,#phishing,p\n"
                                    "2027-01-02 10:00:00,x,url,https://plain.shop/a,#phishing,p\n")
    (tmp_path / "c.csv").write_text("PozycjaRejestru\tAdresDomeny\tDataWpisu\tDataWykreslenia\n"
                                    "1\tmistake.pl\t2027-01-02T08:00:00+00:00\t2027-01-05T08:00:00+00:00\n")
    found = evaluation.read_rows(tmp_path / "t.csv", tmp_path / "c.csv").set_index("domain")["doubt"].to_dict()
    assert found == {"wellknown.com": "", "plain.shop": "",
                     "mistake.pl": "taken back by CERT Polska"}


def test_phishing_on_known_sites_is_beside_the_result_and_not_counted():
    rows = warned_about(["https://wellknown.com/x", "https://plain.shop/a", "https://someone.vercel.app"])
    found = evaluation.new_phishing(rows, nothing_known(reference=["wellknown.com", "vercel.app"]), date(2027, 1, 1))
    groups = evaluation.in_two_groups(found).set_index("unit")["group"].to_dict()
    assert groups == {"wellknown.com": "phishing, known sites", "plain.shop": "phishing", "someone.vercel.app": "phishing"}
    state = evaluation.period(found, date(2027, 1, 1), date(2027, 1, 4), {"links": 3, "with_a_path": 1})
    assert not state["ready"] and state["links"] == 2


def test_the_period_ends_on_the_first_whole_day_with_enough():
    letters = "abcdefghijkl"
    days = [warned_about([f"https://{3 * letters[2 * day + n]}site.shop/{'login' if n else ''}" for n in range(2)],
                         f"2027-01-0{day + 1}T10:00:00") for day in range(5)]
    rows = pd.concat(days, ignore_index=True)
    rows = rows.assign(domain=rows["unit"], known_site=False)
    start = date(2027, 1, 1)
    state = evaluation.period(rows, start, date(2027, 1, 6), MINIMUM)
    assert state["ready"] and state["last_day"] == "2027-01-03" and state["links"] == 6
    assert evaluation.period(rows, start, date(2027, 1, 20), MINIMUM) == state      # a later download changes nothing
    # The day of the download itself is not over
    assert not evaluation.period(rows, start, date(2027, 1, 3), MINIMUM)["ready"]
    assert not evaluation.period(rows, start, date(2027, 4, 1), {"links": 11, "with_a_path": 2})["ready"]


def test_the_decision_uses_the_exact_values():
    def kinds(old, new):
        return {level: {"v3.1": {"exact_rate": old}, "new": {"exact_rate": new}} for level in ("medium", "high")}

    def plain(old, new, links=1000):
        return {level: {"v3.1": {"warned": old, "links": links}, "new": {"warned": new, "links": links}}
                for level in ("medium", "high")}
    main = {"a. phishing caught": kinds(0.8, 0.8), "b. random, false alarms": kinds(0.04, 0.04),
            "c. genuine short links": plain(100, 10), "d. shared hosting, false alarms": plain(100, 50),
            "d. favoured endings, false alarms": kinds(0.4, 0.2), "e. clear lookalikes": plain(500, 950),
            "e. similar names, raised by the lookalike rule": {"warned": 10, "links": 1000}}
    assert evaluation.decide(main)["new_replaces_v3.1"]
    for part, worse, rule in (("a. phishing caught", kinds(0.8, 0.79999), "a"),
                              ("b. random, false alarms", kinds(0.04, 0.04001), "b"),
                              ("c. genuine short links", plain(100, 11), "c"),
                              ("d. shared hosting, false alarms", plain(100, 51), "d"),
                              ("d. favoured endings, false alarms", kinds(0.4, 0.2001), "d"),
                              ("e. clear lookalikes", plain(500, 949), "e"),
                              ("e. similar names, raised by the lookalike rule", {"warned": 11, "links": 1000}, "e")):
        assert evaluation.decide({**main, part: worse})["failed"] == [rule]


def test_a_used_test_does_not_run_again(tmp_path, monkeypatch):
    (tmp_path / "used.json").write_text("{}")
    monkeypatch.setattr(evaluation, "RESULTS", tmp_path / "used.json")
    with pytest.raises(SystemExit, match="already been used"):
        evaluation.test()


def test_too_few_links_are_never_scored(tmp_path, monkeypatch):
    monkeypatch.setattr(evaluation, "RESULTS", tmp_path / "none.json")
    monkeypatch.setattr(evaluation, "MISTAKES", tmp_path / "none.csv")
    monkeypatch.setattr(evaluation, "check_lock", dict)
    monkeypatch.setattr(evaluation, "collected", lambda: (pd.DataFrame(), {"ready": False, "links": 5}))
    monkeypatch.setattr(evaluation, "warnings_of", lambda *_: pytest.fail("scored"))
    with pytest.raises(SystemExit, match="Nothing was scored"):
        evaluation.test()


def test_new_cutoffs_have_no_more_false_alarms_than_version_3_1():
    chance = np.random.default_rng(5)
    rows = pd.DataFrame({"kind": chance.choice(["homepage", "path"], 4000)})
    old, raw = chance.random(4000), chance.random(4000)
    warned, everything = {"medium": old >= 0.95, "high": old > 0.99}, {"b. genuine, random": np.ones(4000, bool)}
    cutoffs = training.cutoffs_as_v3_1(raw, rows, everything, warned)
    homepage = (rows["kind"] == "homepage").to_numpy()
    assert training.plan_rate(raw >= cutoffs.medium, homepage) <= training.plan_rate(warned["medium"], homepage)
    assert training.plan_rate(raw > cutoffs.high, homepage) <= training.plan_rate(warned["high"], homepage)
