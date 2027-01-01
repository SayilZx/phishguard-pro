"""What the admin site says about the check against Google's list: totals and kinds, never a link."""

import re

import pytest

from backend.known_lists import upkeep
from backend.known_lists.switch import ON, PROBLEMS, STAND_IN, Switch
from tests.conftest import run_sql
from tests.google_help import KEY

TEXTS = {
    "needs-service": "The Google check needs the separate service from stage 4.",
    "stand-in-live": "The stand-in isn't allowed on the live site.",
    "no-key": "On, but no key is set. Nothing is sent to Google.",
    "bad-key": "On, but the key has spaces or is incomplete. Nothing is sent to Google.",
    "bad-mode": "GOOGLE_WEB_RISK must be off, stand-in or on.",
    "bad-monthly-limit": "The monthly limit must be a whole number from 100 to 45,000.",
    "bad-account-limit": "The limit for each account must be a whole number from 1 to 1,000.",
    "bad-show-no-match": "GOOGLE_WEB_RISK_SHOW_NO_MATCH must be off or on.",
    "key-refused": "Google refuses the key.",
    "broken": "The Google check could not be set up. The log of the public site says more.",
}


def overview(admin):
    response = admin.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True).replace("&#39;", "'")
    return " ".join(re.sub(r"<[^>]+>", " ", html.split("<main")[1]).split())


def test_one_line_while_it_is_off(admin):
    text = overview(admin)                          # the public site has not run yet
    assert text.count("Google") == 1 and "Google check: off" in text
    upkeep.run_once(Switch(), None)
    assert overview(admin) == text


def test_every_problem_has_words():
    assert set(TEXTS) == set(PROBLEMS)


@pytest.mark.parametrize("problem", sorted(set(PROBLEMS) - {"key-refused"}))
def test_it_says_what_is_wrong(admin, problem):
    upkeep.run_once(Switch(problem=problem), None)
    assert f"Google check: off. {TEXTS[problem]}" in overview(admin)


def test_numbers_and_kinds_only(admin):
    run_sql("INSERT INTO known_list_usage SELECT name, date_trunc('month', timezone('UTC', now()))::date, used"
            " FROM (VALUES ('google', 1234), ('google-test', 7)) AS v(name, used)")
    run_sql("INSERT INTO known_list_usage VALUES ('google', '2026-01-01', 999)")
    run_sql("INSERT INTO known_list_counts VALUES ('google', timezone('UTC', now())::date, 'slow', 3),"
            " ('google', timezone('UTC', now())::date, 'not-sent-private', 2), ('google-test', timezone('UTC', now())::date, 'slow', 8)")
    run_sql("INSERT INTO known_list_matches VALUES ('google', 'a-fingerprint', 'MALWARE', now() + interval '1 hour')")
    run_sql("INSERT INTO known_list_account_usage VALUES ('google', '2027-01-01', 'an-owner', 5)")
    upkeep.run_once(Switch(ON, None, KEY), None)
    run_sql("UPDATE known_list_state SET problem = 'key-refused'")
    text = overview(admin)
    assert "Google check: on" in text and "Asked this month 1234 of 40000" in text and TEXTS["key-refused"] in text
    assert "No answer in time 3" in text and "Not sent, private or internal address 2" in text
    assert not re.search(f"a-fingerprint|an-owner|{KEY[:10]}", admin.get("/").get_data(as_text=True))
    upkeep.run_once(Switch(STAND_IN), None)
    text = overview(admin)
    assert "test version, nothing is sent to Google" in text and "Asked this month 7 of" in text and "in time 8" in text


def test_an_unreadable_state_does_not_break_the_page(admin):
    run_sql("ALTER TABLE known_list_state RENAME TO hidden")
    try:
        text = overview(admin)
    finally:
        run_sql("ALTER TABLE hidden RENAME TO known_list_state")
    assert "Google check: its state can't be read" in text and "All accounts" in text
