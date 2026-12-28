"""
The two tests of data/processed/url_test_plan_everyday_2.json: that they decide as the plan
says, run once and only on their own rows.  All rows here are made up.
"""

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from backend.link_rules import rules as link_rules
from backend.link_rules.rules import Facts, Judged, judge
from backend.url_extractor.url_risk import HIGH_ABOVE, MEDIUM_FROM
from scripts import committed_files
from scripts import evaluate_everyday_links as model_test
from scripts import evaluate_link_rules as rules_test
from scripts import everyday_split as parts

ROOT = Path(__file__).resolve().parent.parent
SIZES = {"short links": 1500, "lookalikes": 1020, "similar names": 2000, "random": 2000, parts.KNOWN_SITES: 411}


# ---------------------------------------------------------------------------
# The five points
# ---------------------------------------------------------------------------

def outcome(short_high=0, copies_low=0, similar_raised=0, random_raised=0, random_high=(0, 0)):
    """What measure() says if this many links of each group went wrong."""
    rows, old, judged = [], [], []
    for group, size in SIZES.items():
        for number in range(size):
            before = after = 0.1
            rules, facts = (), Facts()
            if group == "short links":
                before, after = 0.9, 0.9 if number < short_high else 0.55
                rules, facts = ("short_link",), Facts(destination_hidden=True)
            elif group == "lookalikes" and number >= copies_low:
                after, rules = 0.4, ("lookalike",)
            elif (group == "similar names" and number < similar_raised) or (group == "random" and number < random_raised):
                after, rules = 0.4, ("lookalike",)
            elif group == "random":
                place = size - 1 - number
                before, after = (0.9 if place < count else 0.1 for count in random_high)
            rows.append({"clean": f"https://{number}.example", "domain": f"{group}{number}", "group": group,
                         "kind": "path" if group == "short links" or number % 2 else "homepage",
                         "imitation": "digit" if group == "lookalikes" else None})
            old.append(before)
            judged.append(Judged(after, before, rules, (), facts))
    return rules_test.measure(pd.DataFrame(rows), old, judged, repeats=2)


def test_exactly_at_every_limit_the_rules_pass():
    found = outcome(short_high=15, copies_low=51, similar_raised=20, random_raised=2, random_high=(7, 7))
    assert found["decision"] == {"points": dict.fromkeys("12345", True), "link_rules_may_go_live": True, "failed": []}
    assert [found["points"][name]["warned"] for name in "1234"] == [15, 969, 20, 2]


@pytest.mark.parametrize("change, point", [
    ({"short_high": 16}, "1"), ({"copies_low": 52}, "2"), ({"similar_raised": 21}, "3"), ({"random_raised": 3}, "4"),
    ({"random_high": (7, 8)}, "5")])
def test_one_link_more_fails_its_point_alone(change, point):
    decision = outcome(**{"short_high": 15, "copies_low": 51, "similar_raised": 20, "random_raised": 2, **change})["decision"]
    assert decision["failed"] == [point] and not decision["link_rules_may_go_live"]


def test_a_warning_of_the_link_model_on_a_similar_name_is_not_counted_as_raised():
    rows = pd.DataFrame({"clean": "x", "domain": [str(number) for number in range(5)], "kind": "homepage",
                         "group": list(SIZES), "imitation": None})
    judged = [Judged(0.9, 0.9, (), (), Facts())] * 5
    points = rules_test.measure(rows, [0.9] * 5, judged, repeats=2)["points"]
    assert points["3"]["warned"] == points["4"]["warned"] == 0


def test_a_group_without_links_gives_no_decision():
    points = outcome()["points"]
    with pytest.raises(ValueError, match="no links"):
        rules_test.decide({**points, "3": {"links": 0}})


def test_short_links_that_were_not_recognised_and_capped_company_links_are_counted():
    rows = pd.DataFrame({"clean": "x", "domain": list("abcdef"), "kind": "homepage", "imitation": None,
                         "group": [*SIZES, "short links"]})
    company = Judged(0.7, 0.9, ("company_site",), (), Facts(company=("A", "a.example")))
    judged = [Judged(0.55, 0.9, ("short_link",), (), Facts(destination_hidden=True)), *[Judged(0.1, 0.1, (), (), Facts())] * 2,
              company, company, Judged(0.1, 0.1, (), (), Facts())]
    beside = rules_test.measure(rows, [0.9, 0.1, 0.1, 0.9, 0.9, 0.1], judged, repeats=2)["reported_beside_them"]
    assert beside["short links"]["not recognised as short links"]["warned"] == 1
    assert beside["links on proven sites of listed companies"]["random"] == {
        "links": 1, "high_with_v3.1": 1, "high_after_the_rules": 0, "lowered_from_high_to_medium": 1}


# ---------------------------------------------------------------------------
# The split
# ---------------------------------------------------------------------------

def genuine_rows():
    sizes = {("random", "homepage"): 2970, ("random", "path"): 3030, (parts.KNOWN_SITES, "homepage"): 702,
             (parts.KNOWN_SITES, "path"): 530, ("short links", "path"): 1500, ("shared hosting", "homepage"): 1500,
             ("favoured endings", "homepage"): 1250, ("favoured endings", "path"): 1250}
    rows = [(group, kind, f"n{number}x{index}.example" + ("/p" if kind == "path" else ""))
            for index, ((group, kind), size) in enumerate(sizes.items()) for number in range(size)]
    rows = pd.DataFrame(rows, columns=["group", "kind", "key"])
    return rows.assign(clean="https://" + rows["key"], domain=rows["key"].str.split("/").str[0],
                       label=0, source="common_crawl", place="ordinary")


def test_the_split_has_the_sizes_of_the_plan_and_no_overlap():
    rows = genuine_rows()
    found = parts.split(rows)
    first, second = found["test 1"], found["test 2"]
    assert parts.counts(first) == {"random": {"homepages": 990, "with_a_path": 1010},
                                   parts.KNOWN_SITES: {"homepages": 234, "with_a_path": 177},
                                   "short links": {"homepages": 0, "with_a_path": 1500}}
    assert not set(first["key"]) & set(second["key"]) and len(first) + len(second) == len(rows)
    assert set(second["group"]) == {"random", parts.KNOWN_SITES, "shared hosting", "favoured endings"}


def test_the_split_is_the_same_every_time_whatever_the_order():
    rows = genuine_rows()
    one, two = parts.split(rows), parts.split(rows.sample(frac=1, random_state=3))
    assert all(one[name].equals(two[name]) for name in one)


def test_the_split_refuses_unknown_groups_and_double_links():
    rows = genuine_rows()
    with pytest.raises(ValueError, match="does not name"):
        parts.split(rows.assign(group="something"))
    with pytest.raises(ValueError, match="twice"):
        parts.split(pd.concat([rows, rows.iloc[:1]]))


# ---------------------------------------------------------------------------
# One use, on its own rows, as locked
# ---------------------------------------------------------------------------

def run_git(folder, *arguments):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *arguments],
                   cwd=folder, check=True, capture_output=True)


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A small repository with made-up sealed sets.  Scores are made up too and every scored link is kept."""
    raw = tmp_path / "raw"
    raw.mkdir()
    names = {name: pd.DataFrame({"clean": [f"https://{name[7:11]}{number}.example" for number in range(size)],
                                 "domain": [f"{name[7:11]}{number}.example" for number in range(size)],
                                 "group": "digit", "company": "A", "kind": "homepage"})
             for name, size in (("SEALED_lookalikes", 1020), ("SEALED_similar_names", 2000))}
    for name, rows in {"SEALED_genuine": genuine_rows(), **names}.items():
        rows.to_parquet(raw / f"{name}.parquet")
    sums = {name: parts.sha256(raw / f"{name}.parquet") for name in parts.SETS}
    files = {"PLAN": {}, "FIRST_PLAN": {}, "RESERVED": {"sha256": sums["SEALED_genuine"]},
             "VALIDATED": {"checksums": {"sets_sha256": sums}}}
    for name, content in files.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(content))
        monkeypatch.setattr(parts, name, tmp_path / f"{name}.json")
    (tmp_path / "code.py").write_text("x = 1\n")
    (tmp_path / ".gitignore").write_text("raw/\n")
    monkeypatch.setattr(parts, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(committed_files, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(parts, "RAW_DIR", raw)
    monkeypatch.setattr(parts, "RULES_LOCK", tmp_path / "lock.json")
    monkeypatch.setattr(parts, "RULES_RESULTS", tmp_path / "result.json")
    for name, file in (("LOCK", "lock.json"), ("RESULTS", "result.json"), ("STARTED", "started.json"), ("MISTAKES", "raw/m.csv")):
        monkeypatch.setattr(rules_test, name, tmp_path / file)
    monkeypatch.setattr(rules_test, "current", lambda: {
        "code_sha256": {"code.py": parts.sha256(tmp_path / "code.py")}, "plans_sha256": parts.sha256(parts.PLAN),
        "sets_sha256": parts.sealed_checksums()})
    monkeypatch.setattr(rules_test, "committed_files", lambda: [rules_test.LOCK, parts.PLAN, tmp_path / "code.py"])
    scored = []
    monkeypatch.setattr(rules_test.links_test, "scores_of", lambda links, details: scored.extend(links) or [0.1] * len(links))
    monkeypatch.setattr(rules_test, "judge", lambda links, scores: [
        Judged(0.4 if "look" in link else score, score, ("lookalike",) if "look" in link else (), (), Facts())
        for link, score in zip(links, scores)])
    run_git(tmp_path, "init")
    run_git(tmp_path, "add", ".")
    run_git(tmp_path, "commit", "-m", "start")
    return SimpleNamespace(root=tmp_path, raw=raw, scored=scored)


def lock_and_commit(project):
    rules_test.lock()
    run_git(project.root, "add", "lock.json")
    run_git(project.root, "commit", "-m", "lock")
    assert not project.scored


def test_test_1_scores_its_own_rows_only_and_runs_once(project):
    lock_and_commit(project)
    # Without the undivided rows and the other part as tables: only checksums of them are read
    rules_test.test()
    second = pd.read_parquet(project.raw / f"{parts.PARTS['test 2']}.parquet")
    first = pd.read_parquet(project.raw / f"{parts.PARTS['test 1']}.parquet")
    assert not set(project.scored) & set(second["clean"])
    assert set(first["clean"]) < set(project.scored) and len(project.scored) == 2 + sum(SIZES.values())
    result = json.loads(rules_test.RESULTS.read_text())
    assert result["rows"] == SIZES and result["decision"]["link_rules_may_go_live"]
    assert ".example" not in rules_test.RESULTS.read_text() + rules_test.LOCK.read_text() + rules_test.STARTED.read_text()
    project.scored.clear()
    with pytest.raises(SystemExit, match="already been used"):
        rules_test.test()
    rules_test.RESULTS.unlink()
    with pytest.raises(SystemExit, match="already been used"):
        rules_test.test()
    assert not project.scored


def test_a_run_that_stops_half_way_uses_the_test_up(project, monkeypatch):
    lock_and_commit(project)
    monkeypatch.setattr(rules_test, "measure", lambda *_: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        rules_test.test()
    assert rules_test.STARTED.exists() and not rules_test.RESULTS.exists()
    monkeypatch.undo()
    with pytest.raises(SystemExit, match="already been used"):
        parts.require_unused(project.root / "started.json")


def test_the_start_is_written_before_the_first_sealed_score(project, monkeypatch):
    lock_and_commit(project)

    def scores(links, details):
        assert len(links) == 2 or rules_test.STARTED.exists()
        return [0.1] * len(links)
    monkeypatch.setattr(rules_test.links_test, "scores_of", scores)
    rules_test.test()


def test_a_lock_that_is_not_committed_is_refused(project):
    rules_test.lock()
    with pytest.raises(SystemExit, match="lock.json is not committed"):
        rules_test.test()
    run_git(project.root, "add", "lock.json")
    run_git(project.root, "commit", "-m", "lock")
    rules_test.LOCK.write_text(rules_test.LOCK.read_text() + " ")
    with pytest.raises(SystemExit, match="lock.json is not committed"):
        rules_test.test()
    assert not project.scored and not rules_test.STARTED.exists()


@pytest.mark.parametrize("file, message", [
    ("code.py", "code_sha256"), ("PLAN.json", "plans_sha256"), ("raw/SEALED_lookalikes.parquet", "sealed set"),
    ("raw/SEALED_genuine.parquet", "sealed set"), ("raw/SEALED_part_test_1.parquet", "not the file that was locked")])
def test_anything_that_changed_since_the_lock_is_refused(project, file, message):
    lock_and_commit(project)
    path = project.root / file
    path.chmod(0o644)
    path.write_bytes(path.read_bytes() + b"\n")
    if not file.startswith("raw/"):
        run_git(project.root, "commit", "-am", "changed after the lock")
    with pytest.raises(SystemExit, match=message):
        rules_test.test()
    assert not project.scored and not rules_test.STARTED.exists()


def test_the_rows_of_test_2_are_refused_in_test_1(project):
    lock_and_commit(project)
    locked = json.loads(rules_test.LOCK.read_text())
    second = pd.read_parquet(project.raw / f"{parts.PARTS['test 2']}.parquet")
    own = project.raw / f"{parts.PARTS['test 1']}.parquet"
    own.chmod(0o644)
    second.to_parquet(own)
    locked["split"]["sha256"][parts.PARTS["test 1"]] = parts.sha256(own)
    with pytest.raises(SystemExit, match="not the rows of test 1"):
        rules_test.sealed_rows(locked)


def test_there_is_one_lock_and_a_second_try_gives_the_same_split(project):
    rules_test.lock()
    first = json.loads(rules_test.LOCK.read_text())["split"]
    with pytest.raises(SystemExit, match="lock already"):
        rules_test.lock()
    rules_test.LOCK.unlink()                    # as if the first try had stopped before the lock was written
    rules_test.lock()
    assert json.loads(rules_test.LOCK.read_text())["split"] == first


# ---------------------------------------------------------------------------
# Test 2
# ---------------------------------------------------------------------------

def test_test_2_does_not_start_without_test_1_and_its_own_lock(project, monkeypatch):
    monkeypatch.setattr(model_test, "PROJECT_ROOT", project.root)
    for name in ("LOCK", "STARTED", "RESULTS", "MISTAKES", "KNOWN"):
        monkeypatch.setattr(model_test, name, project.root / f"model_{name}")
    for command in (model_test.test, model_test.status, model_test.download):
        if command is model_test.status:
            monkeypatch.setattr(model_test, "LISTS", project.root)
            with pytest.raises(SystemExit):
                command()
        else:
            with pytest.raises(SystemExit, match="needs its own lock"):
                command()
    with pytest.raises(SystemExit, match="needs the result of test 1"):
        model_test.lock(project.root / "details.json")


@pytest.mark.parametrize("approved", [True, False])
def test_test_2_takes_the_answer_and_the_rest_of_the_rows_from_test_1(project, monkeypatch, approved):
    lock_and_commit(project)
    rules_test.RESULTS.write_text(json.dumps({"lock": {"sha256": parts.sha256(rules_test.LOCK)},
                                              "decision": {"link_rules_may_go_live": approved}}))
    with pytest.raises(SystemExit, match="not committed"):
        model_test.answer_of_test_1()
    run_git(project.root, "add", "result.json")
    run_git(project.root, "commit", "-m", "result")
    locked = json.loads(rules_test.LOCK.read_text())
    monkeypatch.setattr(model_test.approval, "code_checksums", lambda: locked["code_sha256"])
    found = model_test.answer_of_test_1()
    assert found["with_link_rules"] is approved and list(found["genuine_sha256"]) == [parts.PARTS["test 2"]]
    monkeypatch.setattr(model_test.approval, "code_checksums", lambda: {"code.py": "other"})
    if approved:
        with pytest.raises(SystemExit, match="not those that passed"):
            model_test.answer_of_test_1()


@pytest.mark.parametrize("with_rules", [True, False])
def test_test_2_treats_both_versions_alike(monkeypatch, with_rules):
    monkeypatch.setattr(model_test, "scores_of", lambda links, details: [0.9] * len(links))
    warned, judged = model_test.warnings_of(["https://bit.ly/abc"], Path("new.json"), with_rules)
    assert warned["v3.1"]["high"][0] == warned["new"]["high"][0] == (not with_rules)
    assert warned["v3.1, link model alone"]["high"][0] and not warned["v3.1 with the link rules"]["high"][0]


def test_every_project_file_that_a_test_loads_is_locked():
    code = ("import sys; from pathlib import Path; from scripts import evaluate_link_rules as t; root = Path.cwd();"
            "files = [Path(m.__file__) for m in list(sys.modules.values()) if getattr(m, '__file__', None)];"
            "used = {f.relative_to(root).as_posix() for f in files if root in f.parents and Path(sys.prefix) not in f.parents};"
            "print(sorted(used - {*t.MEASURE_CODE, *t.approval.CODE_FILES}))")
    found = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True)
    assert found.stdout.strip().splitlines()[-1] == "[]"


# ---------------------------------------------------------------------------
# What the rules can do to a score
# ---------------------------------------------------------------------------

MADE = """
https://bit.ly/abc https://tinyurl.com/x https://t.co/a1 https://user@bit.ly/abc https://bit.ly
https://paypal-login.page.link/x https://page.link https://micros0ft.com https://paypa1-login.xyz/verify
https://xn--pypal-4ve.com https://paypal.com.secure-login.xyz/a https://paypal.com https://paypal.com/signin
https://paypal.com/a?redirect=https://x.example https://paypal.com@x.example/a https://x@paypal.com/a
https://support.microsoft.com/en-us/help https://microsoft.com:8443/a https://microsoft.com/a.b?u=aGVsbG8
https://paypal-login.github.io https://quiet.github.io/page https://github.io https://quiet.vercel.app
https://drive.google.com/file/d/abc https://docs.google.com/forms/d/e/abc https://chat.whatsapp.com/abc
https://t.me/quiet https://api.whatsapp.com/send?phone=1 https://sites.google.com/view/x https://forms.gle/abc
https://applebees.com https://quiet-river.example/a/b http://192.168.0.1/login http://[::1]/x https://bbc.co.uk/news
https://gov.uk https://tax.service.gov.uk/pay not-a-link http://[::1 https://
""".split()


def lost_warnings(links, monkeypatch):
    """Checks every link at every score.  Returns the rules by which a link lost HIGH_RISK."""
    kept = {link: _facts(link) for link in links}
    monkeypatch.setattr(link_rules, "read_facts", lambda link: kept[link] or _facts_fail())
    lost = set()
    # All scores that the app can give: four places after the point
    scores = [number / 10000 for number in range(10001)] if len(links) < 100 else [
        0.0, 0.0001, 0.1, 0.2, 0.39, 0.3999, MEDIUM_FROM, 0.4001, 0.45, 0.5, 0.5499, 0.55, 0.5501, 0.6, 0.6999, HIGH_ABOVE,
        0.7001, 0.75, 0.8, 0.9, 0.9999, 1.0]
    for link in links:
        for before, one in zip(scores, judge([link] * len(scores), scores)):
            assert before < MEDIUM_FROM or one.score >= MEDIUM_FROM, (link, before, one.score)
            if before > HIGH_ABOVE >= one.score:
                assert one.facts.destination_hidden or one.facts.company, (link, before, one.score)
                assert set(one.rules) in ({"short_link"}, {"company_site"}), (link, before, one.rules)
                lost |= set(one.rules)
            # Only text before an @ can make a link HIGH_RISK that the model did not
            assert before > HIGH_ABOVE or one.score <= HIGH_ABOVE or one.rules[-1] == "words_before_at", (link, before, one.score)
    return lost


_read_facts = link_rules.read_facts


def _facts(link):
    try:
        return _read_facts(link)
    except ValueError:
        return None


def _facts_fail():
    raise ValueError("no host")


def test_no_rule_takes_a_warning_away_except_high_on_short_links_and_company_sites(monkeypatch):
    assert lost_warnings(MADE, monkeypatch) == {"short_link", "company_site"}


@pytest.mark.parametrize("name", ["dev_lookalikes", "dev_similar_names", "dev_short_links"])
def test_the_same_on_the_practice_sets(name, monkeypatch):
    path = parts.RAW_DIR / f"{name}.parquet"
    if not path.exists():
        pytest.skip(f"{path.name} is not on this computer.")
    lost_warnings(pd.read_parquet(path)["clean"].tolist(), monkeypatch)


def test_the_same_on_validation_links_and_every_listed_place_and_company(monkeypatch):
    lists = [json.loads((ROOT / "backend" / name).read_text(encoding="utf-8")) for name in (
        "message_checks/companies.json", "link_rules/companies_more.json")]
    links = [f"https://{domain}{path}" for found in lists for company in found["companies"]
             for domain in company["domains"] for path in ("", "/account/login")]
    places = json.loads((ROOT / "backend" / "link_rules" / "shared_places.json").read_text(encoding="utf-8"))["places"]
    links += [f"https://{front}{place['host']}/{path}" for place in places
              for front in ("", "quiet.", "paypal-login.") for path in ("", *place.get("paths", ()), "a/b")]
    lost = lost_warnings(links, monkeypatch)
    assert "company_site" in lost
    path = parts.RAW_DIR / parts.everyday.DATASET
    if path.exists():
        rows = pd.read_parquet(path, columns=["clean", "set"])
        lost_warnings(rows.loc[rows["set"] == "validation", "clean"].sample(5000, random_state=1).tolist(), monkeypatch)
