"""R3: a token owner sees and reports only their own scans."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.conftest import FakeClassifier, FakeEncoder, count_rows, insert_ownerless_scan, run_sql

SECRET = "Marker-7c1f private words of another user"


@pytest.fixture
def alice(new_user):
    return new_user(org="Alice")


@pytest.fixture
def bob(new_user):
    return new_user(org="Bob")


def scan_id(user, **body):
    response = user.scan(**(body or {"url": "http://example.com/"}))
    assert response.status_code == 200
    return response.get_json()["scan_id"]


def test_r3_scan_is_linked_to_the_token_owner(alice, bob):
    first, second = scan_id(alice), scan_id(bob)
    assert run_sql("SELECT id, consumer_id FROM scan_records ORDER BY id") == [
        {"id": first, "consumer_id": alice.id}, {"id": second, "consumer_id": bob.id}]


def test_r3_history_shows_only_the_callers_scans(alice, bob):
    insert_ownerless_scan("http://nobody.example/")
    alices = {scan_id(alice, url=f"http://alice-{n}.example/") for n in range(3)}
    bobs = {scan_id(bob, url="http://bob.example/", message=SECRET)}

    for user, expected in ((alice, alices), (bob, bobs)):
        body = user.history("?limit=100").get_json()
        assert {scan["id"] for scan in body["scans"]} == expected
        assert body["count"] == len(expected)
    assert SECRET not in alice.history().get_data(as_text=True)


@pytest.mark.parametrize("query", ["?limit=100&verdict=phishing", "?limit=1000",
                                   "?consumer_id={bob}", "?verdict=anything"])
def test_r3_history_parameters_do_not_widen_the_view(alice, bob, query):
    scan_id(bob)
    assert alice.history(query.format(bob=bob.id)).get_json()["scans"] == []


@pytest.mark.parametrize("query", ["?limit=abc", "?limit=0", "?limit=-5", "?limit=" + "9" * 30])
def test_history_copes_with_odd_limits(alice, query):
    scan_id(alice)
    assert alice.history(query).status_code in (200, 422)


def test_history_is_newest_first_and_honours_the_limit(alice):
    ids = [scan_id(alice) for _ in range(4)]
    scans = alice.history("?limit=2").get_json()["scans"]
    assert [scan["id"] for scan in scans] == [ids[3], ids[2]]


@pytest.mark.parametrize("confirmed", [True, False])
def test_r3_another_users_scan_looks_like_a_missing_one(alice, bob, confirmed):
    bobs = scan_id(bob)
    ownerless = insert_ownerless_scan()
    missing = alice.report(987654321, confirmed)
    assert missing.status_code == 404
    for hidden in (bobs, ownerless):
        response = alice.report(hidden, confirmed)
        assert response.status_code == 404
        assert response.data == missing.data
        assert response.content_type == missing.content_type
    assert count_rows("phishing_reports") == 0
    # Alice's attempts did not use up Bob's one report
    assert bob.report(bobs, confirmed).status_code == (201 if confirmed else 200)


def test_r3_already_reported_scan_of_another_user_is_still_404(alice, bob):
    bobs = scan_id(bob)
    assert bob.report(bobs).status_code == 201
    assert alice.report(bobs).status_code == 404


@pytest.mark.parametrize("second", [True, False])
@pytest.mark.parametrize("first", [True, False])
def test_r3_only_one_report_per_scan(alice, first, second):
    own = scan_id(alice)
    assert alice.report(own, first).status_code == (201 if first else 200)
    assert alice.report(own, second).status_code == 409
    assert count_rows("phishing_reports") == int(first)
    if first:
        assert run_sql("SELECT report_count FROM phishing_reports") == [{"report_count": 1}]


def test_r3_reports_of_the_same_url_by_two_users_are_counted(alice, bob):
    for user in (alice, bob):
        assert user.report(scan_id(user)).status_code == 201
    assert run_sql("SELECT report_count FROM phishing_reports") == [{"report_count": 2}]


@pytest.mark.parametrize("confirmed", [True, False])
def test_r3_simultaneous_reports_give_exactly_one_success(app, alice, confirmed):
    """
    The requests start together, and the encoder holds each one until the
    others have also got past any early "already reported?" check.
    """
    workers = 6
    own = scan_id(alice, url="http://example.com/", message="Please pay the invoice")
    inside = threading.Barrier(workers)

    class SlowEncoder(FakeEncoder):
        def encode(self, text, clean=True):
            try:
                inside.wait(timeout=0.5)
            except threading.BrokenBarrierError:
                pass    # the application kept the others out earlier: also fine
            return super().encode(text, clean)

    app.config["SENTENCE_ENCODER"] = SlowEncoder()
    start = threading.Barrier(workers)

    def send(_):
        user = alice.with_client(app.test_client())
        start.wait(timeout=5)
        return user.report(own, confirmed).status_code

    with ThreadPoolExecutor(workers) as pool:
        codes = sorted(pool.map(send, range(workers)))

    assert codes == [201 if confirmed else 200] + [409] * (workers - 1)
    assert count_rows("phishing_reports") == int(confirmed)
    if confirmed:
        assert run_sql("SELECT report_count FROM phishing_reports") == [{"report_count": 1}]


def test_r3_failed_report_can_be_sent_again(alice):
    """A database error must not use up the one report."""
    own = scan_id(alice)
    run_sql("ALTER TABLE phishing_reports RENAME TO phishing_reports_moved")
    try:
        assert alice.report(own).status_code == 503
    finally:
        run_sql("ALTER TABLE phishing_reports_moved RENAME TO phishing_reports")
    assert alice.report(own).status_code == 201


def test_r3_match_with_another_users_message_does_not_reveal_it(alice, bob):
    alices = scan_id(alice, message=SECRET)
    assert alice.report(alices).status_code == 201

    response = bob.scan(message="A similar message")
    body = response.get_json()
    assert body["similarity_result"]["similarity_score"] == pytest.approx(0.95)
    assert body["similarity_result"]["is_known_threat"] is True
    assert body["similarity_result"]["best_match_text"] is None
    for reply in (response, bob.history(), bob.stats()):
        assert "Marker-7c1f" not in reply.get_data(as_text=True)


def test_r3_text_stored_by_an_older_version_is_not_returned_either(bob):
    """Older versions kept the message text in phishing_reports."""
    run_sql("INSERT INTO phishing_reports (message_text, message_embedding, attack_types,"
            " confidence, report_count, source)"
            " VALUES (:text, :vector, '[]', 0.9, 1, 'community')",
            text=SECRET, vector=json.dumps([1.0] * 384))
    response = bob.scan(message="A similar message")
    assert response.get_json()["similarity_result"]["best_match_text"] is None
    assert "Marker-7c1f" not in response.get_data(as_text=True)


def test_stats_are_totals_over_all_users(app, alice, bob):
    scan_id(alice)
    scan_id(bob)
    app.config["XGB_MODEL"].score = 0.1
    scan_id(bob)
    assert alice.stats().get_json() == bob.stats().get_json()
    body = alice.stats().get_json()
    assert (body["total_scans"], body["total_phishing_scans"], body["total_legitimate_scans"]) == (
        3, 2, 1)
    assert body["phishing_rate"] == pytest.approx(2 / 3, abs=1e-3)


# --- What a report stores ----------------------------------------------------

URL = "http://shared.example/"
STORED_URL = "shared.example/"          # site and path only, see test_reports_shared_link.py


def stored_reports():
    """Report rows with the first number of their embedding."""
    return run_sql("SELECT url, message_text, report_count, message_embedding IS NULL AS no_vector,"
                   " (message_embedding::jsonb ->> 0)::float AS first FROM phishing_reports")


def confirm(user, url=URL, **body):
    response = user.report(scan_id(user, url=url, **body))
    assert response.status_code == 201


def insert_report(source, embedding, count=1):
    run_sql("INSERT INTO phishing_reports (url, message_embedding, attack_types, confidence,"
            " report_count, source) VALUES (:url, :vector, '[]', 0.5, :count, :source)",
            url=STORED_URL, vector=embedding, count=count, source=source)


def test_r3_message_text_is_not_copied_to_the_community_table(alice):
    confirm(alice, message=SECRET)
    [row] = stored_reports()
    assert row["message_text"] is None
    assert "Marker-7c1f" not in str(run_sql("SELECT t::text AS row FROM phishing_reports t"))


def test_another_user_cannot_replace_an_embedding(app, alice, bob):
    app.config["SENTENCE_ENCODER"] = FakeEncoder(value=1.0)
    confirm(alice, message="first")
    app.config["SENTENCE_ENCODER"] = FakeEncoder(value=2.0)
    confirm(bob, message="second")
    confirm(alice, message="third")
    assert [row["first"] for row in stored_reports()] == [1.0]


def test_a_user_cannot_replace_the_embedding_of_a_seed_row(app, alice):
    insert_report("seed", json.dumps([3.0] * 384))
    confirm(alice, message="mine")
    assert [row["first"] for row in stored_reports()] == [3.0]


@pytest.mark.parametrize("missing", [None, "null"], ids=["sql_null", "json_null"])
def test_a_missing_embedding_is_filled(app, alice, missing):
    insert_report("seed", missing)
    app.config["SENTENCE_ENCODER"] = FakeEncoder(value=2.0)
    confirm(alice, message="mine")
    assert [row["first"] for row in stored_reports()] == [2.0]


@pytest.mark.parametrize("classifier", [None, FakeClassifier(0.9, mode="keyword_baseline")],
                         ids=["missing", "keywords_only"])
def test_message_that_was_not_analysed_is_not_embedded(app, alice, classifier):
    app.config["NLP_CLASSIFIER"] = classifier
    own = scan_id(alice, url=URL, message=SECRET)
    app.config["NLP_CLASSIFIER"] = FakeClassifier()     # working again by now
    assert alice.report(own).status_code == 201
    assert [row["no_vector"] for row in stored_reports()] == [True]


def test_embedding_of_only_zeros_is_not_stored(app, alice):
    """The encoder returns zeros when it failed."""
    app.config["SENTENCE_ENCODER"] = FakeEncoder(value=0.0)
    confirm(alice, message="mine")
    assert [row["no_vector"] for row in stored_reports()] == [True]


def test_report_without_a_message_stores_a_real_null(alice):
    """Not the JSON value null, which "IS NULL" does not find."""
    confirm(alice)
    assert [row["no_vector"] for row in stored_reports()] == [True]


def test_json_null_from_an_older_version_is_ignored_silently(alice, logs):
    insert_report("community", "null")
    body = alice.scan(message="hello there").get_json()
    assert body["similarity_result"] is None
    assert "[WARNING]" not in logs.text and "[ERROR]" not in logs.text


def test_answer_is_stored_on_the_scan(alice):
    first, second, third = (scan_id(alice) for _ in range(3))
    alice.report(first, True)
    alice.report(second, False)
    assert run_sql("SELECT id, report_confirmed FROM scan_records ORDER BY id") == [
        {"id": first, "report_confirmed": True}, {"id": second, "report_confirmed": False},
        {"id": third, "report_confirmed": None}]


# --- report_count = different owners who confirmed (+1 for a seed row) -------

def counts():
    return [row["report_count"] for row in stored_reports()]


def test_report_count_is_the_number_of_different_owners(alice, bob):
    confirm(alice)
    confirm(alice)
    assert counts() == [1]
    confirm(bob)
    assert counts() == [2]
    confirm(alice)
    confirm(bob)
    assert counts() == [2]


def test_report_count_starts_at_one_for_a_seed_row(alice):
    insert_report("seed", None)
    confirm(alice)
    confirm(alice)
    assert counts() == [2]


def test_false_positive_answer_is_not_counted(alice, bob):
    confirm(alice)
    assert bob.report(scan_id(bob, url=URL), False).status_code == 200
    assert counts() == [1]
    confirm(bob)        # a later "yes" is his first confirmation
    assert counts() == [2]


def test_other_urls_do_not_affect_the_count(alice):
    confirm(alice, url="http://one.example/")
    confirm(alice, url="http://two.example/")
    assert counts() == [1, 1]


@pytest.mark.parametrize("owners", [6, 1])
def test_simultaneous_first_reports_of_one_url(app, new_user, owners):
    """
    Six scans of one URL are confirmed at the same moment, by six owners or by
    one.  Repeated, because a race does not show every time.
    """
    workers = 6
    users = [new_user(org=f"Org {n}", rpm=1000) for n in range(owners)]
    for attempt in range(3):
        url = f"http://race-{attempt}.example/"
        work = [(users[n % owners], scan_id(users[n % owners], url=url)) for n in range(workers)]
        start = threading.Barrier(workers)

        def send(job):
            user, own = job
            user = user.with_client(app.test_client())
            start.wait(timeout=5)
            return user.report(own).status_code

        with ThreadPoolExecutor(workers) as pool:
            assert list(pool.map(send, work)) == [201] * workers
        rows = run_sql("SELECT report_count FROM phishing_reports WHERE url = :url",
                       url=url.removeprefix("http://"))
        assert rows == [{"report_count": owners}]
