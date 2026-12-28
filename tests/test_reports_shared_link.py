"""A confirmed report keeps the site and the path of a link, and nothing that could name a person."""

import random
import time

import pytest
from sqlalchemy import text

from tests.conftest import count_rows, run_sql


@pytest.mark.parametrize("link, kept", [
    ("HTTPS://ada:pw@Site.example:8443/Login?x=1#y", "site.example:8443/Login"),
    ("site.example", "site.example/"), ("https://site.example/", "site.example/"),
    ("http://site.example?token=1", "site.example/"), ("https://site.example#ada", "site.example/"),
    ("https://site.example:443/a", "site.example/a"), ("http://site.example:80/a", "site.example/a"),
    ("http://site.example:443/a", "site.example:443/a"), ("https://site.example:/a", "site.example/a"),
    ("https://Site.example./A/b/", "site.example/A/b/"), ("https://site.example/@ada", "site.example/@ada"),
    ("https://bücher.example/Straße?x", "xn--bcher-kva.example/Straße"),
    ("http://3221226219/a", "192.0.2.235/a"), ("http://[2001:db8::1]:8080/a?b", "[2001:db8::1]:8080/a"),
    ("https:site.example/x", "site.example/x"), ("//site.example/x", "site.example/x")])
def test_site_and_path(link, kept):
    from backend.community_db.shared_link import shared_link

    assert shared_link(link) == kept


@pytest.mark.parametrize("link", [
    "https://ada:pw@site.example/x?token#token", "https://ada:p@w@site.example/x?token", "ada:pw@site.example/x",
    "https://ada%40site.example/x?token", "https://ada%2540site.example/x#token", "https://ada%252540site.example/x",
    "https://ada＠site.example/x?token", "https://ada﹫site.example/x", "https://ada:pw\\@site.example/x?token",
    "https%3A%2F%2Fada%40site.example%2Fx%3Ftoken%3D1", "ada%40site.example%2Fx%3Ftoken%3D1",
    "ｈttps://ada:pw@site.example/x?token", "ht\ntps://ada@si\tte.exam\rple/\nx\n?token", "  https://ada@site.example/x?token ",
    "https://\u200bada@site.example/x", "\u200bhttps://ada@site.example/x?token", "https://ad\u200da@site.example/x\u200b?token",
    "https://\u200b@site.example/x", "https://ada%5C@site.example/x", "https://ada%2Fpw@site.example/x",
    "https://site.example\\x?token", "https://site.example/x%3Ftoken", "https://site.example/x%253Ftoken",
    "https://site.example/x？token", "https://site.example/x%EF%BC%9Ftoken", "https://site.example/x%23token", "https:///ada@site.example/x",
    "https:\\\\ada@site.example\\x?token", "site.example/x%25%33%46token", "site.example/x%3%46token", "site.example/x%2%35%33Ftoken",
    "site.example/x\ufe16token", "site.example/x%EF%B8%96token", "site.example/x\u2047token", "site.example/x\u2048token", "site.example/x\uff053Ftoken",
    "site.example/x%3\uff26token", "site.example/x%25\uff13Ftoken", "site.example/x%EF%BC%853Ftoken"])
def test_nothing_before_an_at_or_after_a_question_mark_in_any_disguise(link):
    from backend.community_db.shared_link import shared_link

    assert shared_link(link) == "site.example/x"


@pytest.mark.parametrize("text", [
    "ada.lovelace@mail.example", " Ada@mail.example/ ", "ada@mail.example?subject=x", "ada%40mail.example", "ada\uff20mail.example",
    "mailto:ada@mail.example", "MAILTO:ada@mail.example?subject=x", "mailto%3Aada@mail.example", "tel:123@mail.example",
    "skype:ada@mail.example", "\uff4dailto:ada@mail.example", "ada@mail.example:25"])
def test_an_email_address_does_not_accuse_the_mail_service(text):
    from backend.community_db.shared_link import shared_link

    assert shared_link(text) is None


@pytest.mark.parametrize("link", ["site.example/100%25/y", "site.example/caf%C3%A9/ﬁ", "site.example/a%2Fb%20c", "site.example/\uff11\uff10\uff05", "mailto.example/x"])
def test_ordinary_codes_in_a_path_stay(link):
    from backend.community_db.shared_link import shared_link

    assert shared_link(link) == link


@pytest.mark.parametrize("link", [
    "", "   ", "https://", "https://ada\\@site.example/x",      # browsers open the first name, others the second
    "https://paypal.com\\@site.example/", "https://ada:pw\\@localhost/x", "https://ada:p?w@site.example/x",
    "https://ada:p/w@site.example/x", "https://site.example:99999/", "https://ada/x@site.example",
    "javascript:alert(1)", "https://localhost/x", "https://si te.example/", "https://a..b/"])
def test_no_link_is_shared_if_the_site_is_not_clear(link):
    from backend.community_db.shared_link import shared_link

    assert shared_link(link) is None


@pytest.mark.parametrize("path", ["\ufdfa" * 660 + "\ufe16", "%2525" * 390 + "%25%33%46", "%41" * 640 + "%25%33%46", "%25" * 650 + "33%46"])
def test_no_link_takes_long(path):
    """Somebody's earlier links are all shortened when they report one."""
    from backend.community_db.shared_link import shared_link

    started = time.process_time()
    for _ in range(20):
        shared_link("site.example/" + path)
    assert (time.process_time() - started) / 20 < 0.02


def test_shortening_earlier_links_keeps_nobody_waiting(account, monkeypatch):
    """The slow part is done before the lock that others may wait for."""
    from backend.community_db import queries
    from backend.community_db.db_connector import get_db

    held = []

    def watch(link):
        held.append(run_sql("SELECT count(*) AS n FROM pg_locks WHERE locktype = 'advisory' AND database = "
                            "(SELECT oid FROM pg_database WHERE datname = current_database()) AND pid = :pid", pid=pid)[0]["n"])
        return real(link)

    real = queries.shared_link
    run_sql("INSERT INTO scan_records (url_scanned, report_confirmed, user_id, verdict, combined_score, cues_detected, scan_type) "
            "VALUES ('https://site.example/x?1', TRUE, :id, 'phishing', 0.9, '[]', 'url')", id=account.id)
    monkeypatch.setattr(queries, "shared_link", watch)
    with get_db() as session:
        pid = session.scalar(text("SELECT pg_backend_pid()"))
        queries.save_phishing_report(session, url="site.example/x", user_id=account.id)
    assert held == [0]


def test_the_result_fits_into_the_column():
    from backend.community_db.shared_link import MAX_BYTES, shared_link

    assert len(shared_link("site.example/" + "x" * (MAX_BYTES - 13))) == MAX_BYTES
    assert shared_link("site.example/" + "x" * (MAX_BYTES - 12)) is None
    assert shared_link("site.example/" + "ü" * 1200) is None


def test_no_mix_of_tricks_gets_a_secret_through():
    """Whatever is put together: the user name, the password and the query never come out."""
    from backend.community_db.shared_link import shared_link

    choose = random.Random(7).choice
    kept = 0
    for _ in range(6000):
        link = (choose(["https://", "http:", "", "//", "HTTPS:\\\\", "\u200bhttps://", "ｈttps://", "ht\ttps://"])
                + choose(["", "\u200b", " "]) + "SECRET" + choose(["", ":SECRET", "%3ASECRET", ":SEC\tRET", "\u200b"])
                + choose(["@", "%40", "%2540", "＠", "﹫", "%EF%BC%A0", "@\u200b", "\\@", "%5C@"])
                + choose(["site.example", "Site.Example:8443", "www.site.example.", "si\nte.example"])
                + choose(["", "/", "/a", "\\a", "/a\\b", "/a/@b"])
                + choose(["?", "#", "？", "%3F", "%23", "\u200b?", "\t#", "﹖", "%253f", "?/@"]) + "SECRET")
        found = shared_link(link)
        kept += found is not None
        assert found is None or ("secret" not in found.lower() and "site.example" in found), link
    assert kept > 4000


# --- Through the API -------------------------------------------------------------------

def confirm(owner, url):
    scan = owner.scan(url=url)
    assert scan.status_code == 200
    return owner.report(scan.get_json()["scan_id"])


def reports():
    return run_sql("SELECT url, report_count FROM phishing_reports ORDER BY id")


def test_report_keeps_the_short_form_and_the_scan_the_whole_link(user, logs):
    link = "https://ada:hunter2@site.example/Login?session=abc#top"
    assert confirm(user, link).status_code == 201
    assert reports() == [{"url": "site.example/Login", "report_count": 1}]
    assert "hunter2" not in str(run_sql("SELECT t::text AS row FROM phishing_reports t"))
    assert user.history().get_json()["scans"][0]["url_scanned"] == link
    assert "hunter2" not in logs.text and "session=abc" not in logs.text


def test_spellings_of_one_page_are_one_report(user, new_user, account):
    ways = ["http://site.example/a", "https://site.example/a?x=1", "https://ada@site.example/a#b", "SITE.example/a",
            "https://ada%40site.example/a"]
    for link in ways:
        assert confirm(user, link).status_code == 201
    assert reports() == [{"url": "site.example/a", "report_count": 1}]       # one owner counts once
    assert confirm(new_user(), ways[1]).status_code == 201
    script = account.new_token()
    for owner in (account, script):
        assert confirm(owner, ways[2]).status_code == 201
    assert reports() == [{"url": "site.example/a", "report_count": 3}]
    confirm(user, "https://site.example/A")                                   # another page
    assert len(reports()) == 2


def test_an_unclear_site_adds_nothing(user):
    answer = confirm(user, "https://paypal.com\\@site.example/x")
    assert answer.status_code == 200 and answer.get_json()["report_id"] is None
    assert count_rows("phishing_reports") == 0


def test_older_rows_stay_as_they_are(user):
    run_sql("INSERT INTO phishing_reports (url, attack_types, confidence, report_count, source)"
            " VALUES ('http://site.example/a', '[]', 0.9, 4, 'community')")
    confirm(user, "http://site.example/a")
    assert reports() == [{"url": "http://site.example/a", "report_count": 4}, {"url": "site.example/a", "report_count": 1}]
