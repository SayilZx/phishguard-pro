"""What people say about their own scans: one answer each, counted once for a person, and taken back again."""

import threading

import pytest

from tests.admin_help import REASON
from tests.conftest import FakeClassifier, FakeEncoder, FakeUrlModel, attach_models, count_rows, run_sql

LINK, SHARED = "https://ada:pw@news.example/today?name=ada#top", "news.example/today"


def rows(kind):
    return run_sql(f"SELECT url, report_count AS n, improve_count AS improve FROM {kind}_reports ORDER BY url")


def scan_of(person, url=LINK, **body):
    return person.scan(url=url, **body).get_json()["scan_id"]


def counted(kind, n, improve=0, url=SHARED):
    return [] if n == 0 else [{"url": url, "n": n, "improve": improve}]


def at_once(*jobs):
    """Run all jobs at the same moment, and give back what they returned or raised."""
    ready, results = threading.Barrier(len(jobs)), [None] * len(jobs)

    def run(number, job):
        ready.wait()
        try:
            results[number] = job()
        except Exception as exc:  # noqa: BLE001
            results[number] = exc

    threads = [threading.Thread(target=run, args=pair) for pair in enumerate(jobs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


# --- One answer ---------------------------------------------------------------------------------

@pytest.mark.parametrize("answer, kind", [("phishing", "phishing"), ("genuine", "genuine")])
@pytest.mark.parametrize("may_improve", [False, True])
def test_an_answer_counts_for_site_and_path_only(account, answer, kind, may_improve):
    scan = scan_of(account)
    reply = account.answer(scan, answer, may_improve=may_improve)
    body = reply.get_json()
    assert reply.status_code == 201
    assert {name: body[name] for name in ("success", "answer", "may_improve", "shared_link")} == {
        "success": True, "answer": answer, "may_improve": may_improve, "shared_link": SHARED}
    assert rows(kind) == counted(kind, 1, int(may_improve))
    assert run_sql(f"SELECT id FROM {kind}_reports") == [{"id": body["report_id"]}]
    assert rows("genuine" if kind == "phishing" else "phishing") == []


def test_the_tables_of_reports_say_nothing_about_the_person(account):
    account.answer(scan_of(account, message="Dear Ada, pay now"), "genuine", may_improve=True)
    account.answer(scan_of(account, message="Dear Ada, pay now"), "phishing", may_improve=True)
    for kind in ("genuine", "phishing"):
        [row] = run_sql(f"SELECT to_jsonb(t) AS row FROM {kind}_reports t")
        assert not {"user_id", "consumer_id", "scan_id", "ip_address", "email"} & row["row"].keys()
        text = str(row)
        assert not any(part in text for part in ("ada", "pw", "Ada", "name=", "127.0.0.1", "Dear"))


def test_not_sure_counts_for_nothing(account):
    scan = scan_of(account)
    reply = account.answer(scan, "unsure", may_improve=True)
    assert reply.status_code == 200 and reply.get_json()["shared_link"] is None and reply.get_json()["report_id"] is None
    assert rows("phishing") == rows("genuine") == []
    assert run_sql("SELECT reported_at IS NOT NULL AS said, report_confirmed, feedback_link FROM scan_records") == [
        {"said": True, "report_confirmed": None, "feedback_link": None}]


def test_consent_is_off_unless_it_is_given(account):
    account.answer(scan_of(account), "genuine")
    assert run_sql("SELECT feedback_may_improve AS may FROM scan_records") == [{"may": False}]
    assert rows("genuine") == counted("genuine", 1, 0)
    for almost in (1, "true", "yes", None):
        assert account.answer(scan_of(account), "genuine", may_improve=almost).status_code == 422


@pytest.mark.parametrize("body", [
    {}, {"answer": "safe"}, {"answer": None}, {"answer": "phishing", "confirmed": True}, {"answer": "PHISHING"},
    {"confirmed": True, "may_improve": True}, {"answer": "phishing", "note": "x"}, {"answer": ["phishing"]}])
def test_bad_answers_are_refused(account, body):
    scan = scan_of(account)
    assert account.api_post("report", {"scan_id": scan, **body}).status_code == 422
    assert rows("phishing") == rows("genuine") == []


def test_someone_elses_scan_looks_like_none(account, new_account, new_user):
    scan, ben, key = scan_of(account), new_account("ben@example.com"), new_user()
    for stranger in (ben, key):
        reply = stranger.answer(scan)
        assert reply.status_code == 404 and reply.data == stranger.answer(999_999).data
    assert rows("phishing") == []


# --- Changing it -----------------------------------------------------------------------------------

def test_every_change_leaves_the_right_counts(account, new_account):
    ben = new_account("ben@example.com")
    ben.answer(scan_of(ben), "phishing", may_improve=True)
    ben.answer(scan_of(ben), "genuine")
    scan = scan_of(account)
    for answer, may_improve in [("phishing", False), ("phishing", True), ("genuine", True), ("genuine", False),
                                ("unsure", True), ("genuine", True), ("phishing", True), ("unsure", False)]:
        account.answer(scan, answer, may_improve=may_improve)
        mine = {kind: int(answer == kind) for kind in ("phishing", "genuine")}
        assert rows("phishing") == counted("phishing", 1 + mine["phishing"], 1 + mine["phishing"] * may_improve)
        assert rows("genuine") == counted("genuine", 1 + mine["genuine"], mine["genuine"] * may_improve)


def test_a_row_that_nobody_stands_behind_goes_away(account):
    scan = scan_of(account)
    account.answer(scan, "phishing")
    account.answer(scan, "genuine")
    assert rows("phishing") == [] and rows("genuine") == counted("genuine", 1)
    account.answer(scan, "unsure")
    assert rows("genuine") == []


def test_the_same_answer_again_is_nothing_new(account):
    scan = scan_of(account)
    assert [account.answer(scan, "genuine").status_code for _ in range(3)] == [201, 200, 200]
    assert rows("genuine") == counted("genuine", 1)


def test_a_seeded_example_stays(account):
    run_sql("INSERT INTO phishing_reports (url, attack_types, confidence, report_count, source)"
            " VALUES (:url, '[]', 0.9, 1, 'seed')", url=SHARED)
    scan = scan_of(account)
    account.answer(scan)
    assert rows("phishing") == counted("phishing", 2)
    account.answer(scan, "genuine")
    assert rows("phishing") == counted("phishing", 1)


# --- One person counts once ---------------------------------------------------------------------------

def test_one_person_counts_once_for_a_link(account, new_account, new_user):
    token = account.new_token()
    scans = [scan_of(account), scan_of(token), scan_of(account, "http://news.example/today?other")]
    # The last one is on another port for the list: http and https are the same site here
    assert [person.answer(scan).status_code for person, scan in zip((account, token, account), scans)] == [201, 200, 200]
    assert rows("phishing") == counted("phishing", 1)
    for person in (new_account("ben@example.com"), new_user("Kiwi Ltd")):
        assert person.answer(scan_of(person)).status_code == 201
    assert rows("phishing") == counted("phishing", 3)
    # It counts until the last of the three scans says something else
    for number, scan in enumerate(scans):
        account.answer(scan, "unsure")
        assert rows("phishing") == counted("phishing", 3 if number < 2 else 2)


def test_consent_counts_once_too(account):
    first, second = scan_of(account), scan_of(account)
    account.answer(first, may_improve=True)
    account.answer(second, may_improve=True)
    assert rows("phishing") == counted("phishing", 1, 1)
    account.answer(first, may_improve=False)
    assert rows("phishing") == counted("phishing", 1, 1)
    account.answer(second, may_improve=False)
    assert rows("phishing") == counted("phishing", 1, 0)


# --- What is shared ------------------------------------------------------------------------------------

def test_the_scan_says_before_what_would_be_shared(app, account):
    assert account.scan(url=LINK).get_json()["shares"] == {"phishing": SHARED, "genuine": SHARED}
    # A harmless link beside a dangerous message must not be listed as phishing
    attach_models(app, FakeUrlModel(0.05), FakeClassifier(0.95))
    body = account.scan(url=LINK, message="Pay now").get_json()
    assert body["shares"] == {"phishing": None, "genuine": SHARED}
    reply = account.answer(body["scan_id"], "phishing")
    assert reply.status_code == 200 and reply.get_json()["shared_link"] is None and rows("phishing") == []
    assert account.answer(body["scan_id"], "genuine").status_code == 201
    text_only = account.scan(url=None, message="Pay now").get_json()
    assert text_only["shares"] == {"phishing": None, "genuine": None}
    assert account.answer(text_only["scan_id"], "phishing").status_code == 200


def test_history_tells_the_answer(account):
    scans = {answer: scan_of(account) for answer in ("phishing", "genuine", "unsure")}
    for answer, scan in scans.items():
        account.answer(scan, answer, may_improve=answer == "genuine")
    silent = scan_of(account)
    found = {row["id"]: row for row in account.history().get_json()["scans"]}
    assert {answer: found[scan]["feedback"] for answer, scan in scans.items()} == {name: name for name in scans}
    assert found[silent]["feedback"] is None
    assert [found[scan]["may_improve"] for scan in (*scans.values(), silent)] == [False, True, False, False]
    assert all(row["shares"] == {"phishing": SHARED, "genuine": SHARED} for row in found.values())


# --- The older form --------------------------------------------------------------------------------------

def test_the_older_form_works_once(account):
    scan = scan_of(account)
    assert account.report(scan).status_code == 201 and rows("phishing") == counted("phishing", 1)
    assert account.report(scan).status_code == account.report(scan, False).status_code == 409
    # The new form can still change it
    assert account.answer(scan, "genuine").status_code == 201
    assert rows("phishing") == [] and rows("genuine") == counted("genuine", 1)
    other = scan_of(account)
    reply = account.report(other, False)
    assert reply.status_code == 200 and "No action taken" in reply.get_json()["message"]
    assert reply.get_json()["shared_link"] is None and rows("genuine") == counted("genuine", 1)


# --- No fingerprints of messages ---------------------------------------------------------------------------

def test_no_fingerprint_of_a_message_is_saved_or_used(app, account, new_account):
    encoder = FakeEncoder()
    attach_models(app, FakeUrlModel(), FakeClassifier(), encoder)
    account.answer(scan_of(account, message="Pay now or lose it"))
    assert run_sql("SELECT message_embedding, message_text FROM phishing_reports") == [
        {"message_embedding": None, "message_text": None}]
    # One of an older version is there, and raises nobody's score any more
    run_sql("UPDATE phishing_reports SET message_embedding = CAST(:vector AS json)", vector=str([1.0] * 384))
    checks = new_account("ben@example.com").scan(url=None, message="Pay now or lose it").get_json()
    assert checks["similarity_result"] is None and checks["checks"]["community_reports"]["status"] == "not_run"
    run_sql("UPDATE phishing_reports SET source = 'seed'")
    assert account.scan(url=None, message="Pay now").get_json()["similarity_result"] is not None


# --- Taking back ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path, field", [("/account/delete-scans", "password"), ("/account/delete", "password")])
def test_deleting_takes_the_answers_back(account, new_account, path, field):
    ben = new_account("ben@example.com")
    ben.answer(scan_of(ben), "genuine")
    account.answer(scan_of(account), "genuine", may_improve=True)
    account.answer(scan_of(account), "genuine")
    account.answer(scan_of(account, "https://only-mine.example/"), "phishing")
    account.answer(scan_of(account, "https://unsure.example/"), "unsure")
    assert rows("genuine") == counted("genuine", 2, 1)
    account.post(path, **{field: account.password})
    assert rows("genuine") == counted("genuine", 1) and rows("phishing") == []
    assert len(run_sql("SELECT 1 FROM scan_records")) == 1


def test_an_admin_who_deletes_an_account_takes_its_answers_back(admin, account):
    account.answer(scan_of(account), "phishing")
    admin.open()
    assert admin.post("/account/delete", account=str(account.id), sure="yes", reason=REASON,
                      code=admin.code()).status_code == 303
    assert rows("phishing") == [] and count_rows("scan_records") == 0


def test_a_removed_report_is_not_counted_down_later(admin, account, new_account):
    ben = new_account("ben@example.com")
    scan = scan_of(account)
    [report] = [account.answer(scan, "phishing").get_json()["report_id"]]
    genuine = scan_of(ben)
    ben.answer(genuine, "genuine")
    assert admin.post(f"/reports/{report}/remove", reason=REASON).status_code == 303
    assert rows("phishing") == rows("genuine") == []
    assert count_rows("scan_records") == 2          # the scans stay, with their answers
    ben.answer(scan_of(ben), "phishing")
    account.answer(scan, "unsure")                  # was not counted any more
    assert rows("phishing") == counted("phishing", 1)
    # The same answer counts again when it is sent again
    assert account.answer(scan, "phishing").status_code == 201
    assert rows("phishing") == counted("phishing", 2)


def test_many_links_do_not_use_up_the_locks(account):
    run_sql("INSERT INTO scan_records (url_scanned, combined_score, verdict, cues_detected, scan_type, user_id, reported_at,"
            " report_confirmed, feedback_link, feedback_may_improve) SELECT 'https://s' || n || '.example/', 0.9, 'phishing',"
            " '[]', 'url', :id, now(), n % 2 = 0, 's' || n || '.example/', TRUE FROM generate_series(1, 9000) n", id=account.id)
    for kind, half in (("phishing", 0), ("genuine", 1)):
        more, value = (", attack_types, confidence, source", ", '[]', 0.9, 'community'") if half == 0 else ("", "")
        run_sql(f"INSERT INTO {kind}_reports (url, report_count, improve_count{more}) SELECT 's' || n || '.example/',"
                f" 1 + (n % 3 = 0)::int, 1{value} FROM generate_series(1, 9000) n WHERE n % 2 = {half}")
    account.post("/account/delete-scans", password=account.password)
    assert count_rows("scan_records") == 0
    for kind in ("phishing", "genuine"):
        assert run_sql(f"SELECT count(*) AS n, max(report_count) AS most, max(improve_count) AS improve"
                       f" FROM {kind}_reports") == [{"n": 1500, "most": 1, "improve": 0}]


# --- Everything at once -----------------------------------------------------------------------------------------

def test_first_answers_of_many_people_at_once(new_account):
    people = [new_account(f"p{n}@example.com") for n in range(6)]
    scans = [scan_of(person) for person in people]
    replies = at_once(*(lambda p=p, s=s: p.answer(s, "genuine").status_code for p, s in zip(people, scans)))
    assert replies == [201] * 6 and rows("genuine") == counted("genuine", 6)


def test_one_person_with_many_scans_at_once_counts_once(account):
    browsers = [account.new_token(f"t{n}") for n in range(5)]
    scans = [scan_of(browser) for browser in browsers]
    replies = at_once(*(lambda b=b, s=s: b.answer(s, may_improve=True).status_code for b, s in zip(browsers, scans)))
    assert sorted(replies) == [200, 200, 200, 200, 201] and rows("phishing") == counted("phishing", 1, 1)
    at_once(*(lambda b=b, s=s: b.answer(s, "unsure") for b, s in zip(browsers, scans)))
    assert rows("phishing") == []


def test_different_answers_on_one_scan_at_once(account):
    scan = scan_of(account)
    tokens = [account.new_token(f"t{n}") for n in range(6)]
    for _ in range(3):
        at_once(*(lambda t=t, a=a: t.answer(scan, a)
                  for t, a in zip(tokens, ("phishing", "genuine", "unsure") * 2)))
        [last] = run_sql("SELECT report_confirmed AS yes FROM scan_records")
        assert rows("phishing") == counted("phishing", int(last["yes"] is True))
        assert rows("genuine") == counted("genuine", int(last["yes"] is False))


def test_the_older_form_at_once_works_once(account):
    scan, tokens = scan_of(account), [account.new_token(f"t{n}") for n in range(5)]
    assert sorted(at_once(*(lambda t=t: t.report(scan).status_code for t in tokens))) == [201, 409, 409, 409, 409]
    assert rows("phishing") == counted("phishing", 1)


def test_deleting_while_others_and_the_person_answer(account, new_account):
    """Whatever comes first: what is left is counted right, and nobody waits for ever."""
    others = [new_account(f"p{n}@example.com") for n in range(3)]
    token = account.new_token()
    for _ in range(3):
        links = ["https://a.example/x", "https://b.example/x", "https://c.example/x"]
        mine = [scan_of(account, link) for link in links]
        for scan in mine:
            account.answer(scan, "phishing")
        theirs = [(person, scan_of(person, link)) for person in others for link in links[:2]]
        at_once(lambda: account.post("/account/delete-scans", password=account.password),
                lambda: token.answer(mine[0], "genuine"),
                *(lambda p=p, s=s: p.answer(s, "phishing") for p, s in theirs))
        assert run_sql("SELECT 1 FROM scan_records WHERE user_id = :id", id=account.id) == []
        for kind, yes in (("phishing", "TRUE"), ("genuine", "FALSE")):
            assert run_sql(f"SELECT url, report_count AS n FROM {kind}_reports ORDER BY url") == run_sql(
                f"SELECT feedback_link AS url, count(DISTINCT user_id) AS n FROM scan_records"
                f" WHERE report_confirmed IS {yes} GROUP BY 1 ORDER BY 1")


def test_deleting_the_account_while_answering(account, new_account):
    ben, token = new_account("ben@example.com"), account.new_token()
    ben.answer(scan_of(ben))
    scans = [scan_of(account) for _ in range(4)]
    at_once(lambda: account.post("/account/delete", password=account.password),
            *(lambda s=s: token.answer(s) for s in scans))
    assert len(run_sql("SELECT 1 FROM users")) == 1 and rows("phishing") == counted("phishing", 1)


def test_changed_answers_and_a_removal_at_once(admin, new_account):
    people = [new_account(f"p{n}@example.com") for n in range(4)]
    scans = [scan_of(person) for person in people]
    for person, scan in zip(people, scans):
        person.answer(scan, "phishing")
    [report] = run_sql("SELECT id FROM phishing_reports")
    token = admin.csrf
    at_once(lambda: admin.raw_post(f"/reports/{report['id']}/remove", {"csrf_token": token, "reason": REASON}),
            *(lambda p=p, s=s: p.answer(s, "genuine") for p, s in zip(people, scans)))
    for kind, yes in (("phishing", "TRUE"), ("genuine", "FALSE")):
        assert run_sql(f"SELECT report_count AS n FROM {kind}_reports") == run_sql(
            f"SELECT count(*) AS n FROM scan_records WHERE report_confirmed IS {yes} AND feedback_link IS NOT NULL"
            " HAVING count(*) > 0")


# --- Limits, pauses and logs ---------------------------------------------------------------------------------------

def test_a_paused_account_cannot_answer(account):
    scan = scan_of(account)
    run_sql("UPDATE users SET paused_at = now()")
    assert account.answer(scan).status_code == 403 and rows("phishing") == []


def test_a_pause_that_came_during_the_request(account, monkeypatch):
    from backend.community_db import feedback

    scan, real = scan_of(account), feedback.lock_owner

    def paused_first(session, **owner):
        run_sql("UPDATE users SET paused_at = now()")
        return real(session, **owner)

    monkeypatch.setattr(feedback, "lock_owner", paused_first)
    assert account.answer(scan).status_code == 403 and rows("phishing") == []


def test_no_reported_address_in_the_log(account, logs):
    scan = scan_of(account)
    logs.lines.clear()
    for answer in ("phishing", "genuine", "unsure", "phishing"):
        account.answer(scan, answer)
    account.post("/account/delete-scans", password=account.password)
    assert "news.example" not in logs.text and "today" not in logs.text and f"#{scan}" not in logs.text


def test_the_log_file_does_not_say_who_answered_what(account, logs):
    scan = account.scan(url="https://news.example/").get_json()["scan_id"]
    logs.lines.clear()
    account.answer(scan, "genuine")
    assert "answer about a result" in logs.text
    assert "genuine" not in logs.text and f"#{scan}" not in logs.text and "news.example" not in logs.text


def test_no_consent_without_a_link(account):
    scan = account.scan(url="https://news.example/").get_json()["scan_id"]
    assert account.answer(scan, "unsure", may_improve=True).get_json()["may_improve"] is False
    assert run_sql("SELECT feedback_may_improve AS may FROM scan_records") == [{"may": False}]
