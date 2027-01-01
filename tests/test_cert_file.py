"""The file with the CERT list: what may replace it, what may not, and a person who accepts a change."""

import fcntl
import json
import os
import signal
import threading
import time

import pytest

from backend.known_lists.cert import fetch, list_file
from backend.known_lists.cert.list_file import CERT, INVENTED, NotUsed
from tests.cert_help import ago, as_bytes, cert_folder, child, fake_cert, many, write_list  # noqa: F401

FIRST = 10_000


def install(folder, names, **delta):
    raw = names if isinstance(names, bytes) else as_bytes(names)
    at = ago(**delta)
    return list_file.install(str(folder), raw, CERT, at, now=at)


def refuses(reason, *arguments, **named):
    with pytest.raises(NotUsed) as found:
        install(*arguments, **named)
    assert found.value.reason == reason


def names_of(folder, name=list_file.LIST):
    return list_file.read(str(folder), name).names


# --- What a download has to be -------------------------------------------------------------------

@pytest.mark.parametrize("raw, reason", [
    (b"", "empty"), (b"\n", "bad-lines"), (b"\xff\xfe.example\n", "not-text"),
    (b"<!DOCTYPE html>\n<html><body>Error</body></html>\n", "bad-lines"),
    (b"a.example\n" * 98 + b"no name\n" * 2, "bad-lines"), (b"a" * 300 + b".example\n", "bad-lines"),
    (b"203.0.113.7\n", "bad-lines"), (b"a.example " * 2_200_000, "too-big")])
def test_a_wrong_download_changes_nothing(cert_folder, raw, reason):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    before = (cert_folder / "list.txt").read_bytes()
    refuses(reason, cert_folder, raw)
    assert (cert_folder / "list.txt").read_bytes() == before and not (cert_folder / "refused.txt").exists()
    assert list_file.read_status(str(cert_folder))["result"] == reason


def test_too_many_names(cert_folder, monkeypatch):  # noqa: F811
    monkeypatch.setattr(list_file, "MAX_NAMES", FIRST)
    refuses("too-many-names", cert_folder, many(FIRST + 1))


def test_bad_lines_are_skipped_and_repeats_count_once(cert_folder):  # noqa: F811
    lines = [*many(FIRST), "site1.example", "SITE2.EXAMPLE", "site3.example.", "site4.example\r", "", "a b.example",
             "-x.example", "http://x.example", "x" * 64 + ".example", "a.example" * 5000, "\x00.example", "münchen.example"]
    copy = install(cert_folder, lines)
    assert copy.names == {*many(FIRST), "münchen.example"}


# --- Replacing it --------------------------------------------------------------------------------

def test_the_file_is_checked_again_when_it_is_read(cert_folder):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    path, good = cert_folder / "list.txt", (cert_folder / "list.txt").read_bytes()
    head, body = good.split(b"\n", 1)
    changed = json.loads(head)
    for bad in (b"", b"\n", good[:-1], good[:5000], good.replace(b"site5.", b"site6."), good + b"x.example\n", body,
                b"[" * 900 + b"\n" + body,
                *(json.dumps(changed | change).encode() + b"\n" + body for change in (
                    {"count": 5}, {"count": "10000"}, {"source": "other"}, {"format": 2}, {"fetched_at": "today"},
                    {"fetched_at": None}, {"sha256": "0" * 64}))):
        path.write_bytes(bad)
        with pytest.raises(NotUsed) as found:
            list_file.read(str(cert_folder))
        assert found.value.reason == "bad-file", bad[:80]
    path.write_bytes(good)
    assert len(names_of(cert_folder)) == FIRST


def test_only_a_normal_file_in_this_folder(cert_folder, tmp_path):  # noqa: F811
    install(cert_folder, many(FIRST))
    path, elsewhere = cert_folder / "list.txt", tmp_path / "elsewhere.txt"
    path.rename(elsewhere)

    def reason():
        with pytest.raises(NotUsed) as found:
            list_file.read(str(cert_folder))
        return found.value.reason

    assert reason() == "missing"
    path.symlink_to(elsewhere)
    assert reason() == "bad-file"
    path.unlink()
    os.link(elsewhere, path)                        # a second name of the same file
    assert reason() == "bad-file"
    path.unlink()
    os.mkfifo(path)                                 # would wait for ever
    assert reason() == "bad-file"
    path.unlink()
    path.mkdir()
    assert reason() == "bad-file"
    other = tmp_path / "link"
    other.symlink_to(cert_folder)
    with pytest.raises(NotUsed, match="no-folder"):
        list_file.read(str(other))
    for wrong in ("", "/no/such/folder", str(elsewhere), "a\0b"):
        with pytest.raises(NotUsed, match="no-folder"):
            list_file.read(wrong)


def test_a_file_that_grows_while_it_is_read(cert_folder, monkeypatch):  # noqa: F811
    install(cert_folder, many(FIRST))
    path, real, got = cert_folder / "list.txt", os.read, []
    most = path.stat().st_size + 1000
    monkeypatch.setattr(list_file, "MAX_BYTES", most)
    monkeypatch.setattr(list_file, "_MAX_HEADER", 0)

    def grow(handle, size):
        with path.open("ab") as file:
            file.write(b"x" * 100_000)
        got.append(real(handle, min(size, 50_000)))
        return got[-1]

    monkeypatch.setattr(list_file.os, "read", grow)
    with pytest.raises(NotUsed, match="bad-file"):
        list_file.read(str(cert_folder))
    assert sum(map(len, got)) == most + 1


@pytest.mark.parametrize("what", ["write", "fsync", "replace"])
def test_a_full_disk_leaves_the_old_list(cert_folder, monkeypatch, what):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    before = (cert_folder / "list.txt").read_bytes()

    def full(*arguments, **named):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(list_file.os, what, full)
        refuses("not-written", cert_folder, many(FIRST + 5))
    assert (cert_folder / "list.txt").read_bytes() == before and not list(cert_folder.glob(".*.new"))
    install(cert_folder, many(FIRST + 5))
    assert len(names_of(cert_folder)) == FIRST + 5


@pytest.mark.parametrize("moment", ["write", "replace"])
def test_a_program_that_is_killed_halfway(cert_folder, child, moment):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    before = (cert_folder / "list.txt").read_bytes()
    killed = child("-c", f"""
import os, signal
from datetime import datetime, timezone
from backend.known_lists.cert import list_file
real = os.write
def die(*a, **k):
    if {moment == "write"}:
        real(a[0], a[1][:len(a[1]) // 2])
    os.kill(os.getpid(), signal.SIGKILL)
list_file.os.{moment} = die
list_file.install({str(cert_folder)!r}, ("\\n".join(f"site{{n}}.example" for n in range({FIRST + 9})) + "\\n").encode(), "cert", datetime.now(timezone.utc))
""")
    assert killed.returncode == -signal.SIGKILL, killed.stderr
    assert (cert_folder / "list.txt").read_bytes() == before and list(cert_folder.glob(".list.txt.new"))
    install(cert_folder, many(FIRST + 9))
    assert len(names_of(cert_folder)) == FIRST + 9 and not list(cert_folder.glob(".*.new"))


def test_two_at_once(cert_folder):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    with open(cert_folder / ".lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        refuses("busy", cert_folder, many(FIRST + 5))
    assert len(names_of(cert_folder)) == FIRST


def test_somebody_reads_while_it_is_replaced_over_and_over(cert_folder):  # noqa: F811
    install(cert_folder, many(FIRST), hours=3)
    end, seen, wrong = time.monotonic() + 2, set(), []

    def read():
        while time.monotonic() < end:
            try:
                seen.add(len(names_of(cert_folder)))
            except NotUsed as exc:
                wrong.append(exc.reason)

    readers = [threading.Thread(target=read) for _ in range(3)]
    for reader in readers:
        reader.start()
    number = 0
    while time.monotonic() < end:
        number += 1
        install(cert_folder, many(FIRST + number % 2), seconds=9000 - number)
    for reader in readers:
        reader.join()
    assert not wrong and seen == {FIRST, FIRST + 1}


def test_an_older_download_and_another_kind_are_not_used(cert_folder):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    with pytest.raises(NotUsed, match="not-newer"):
        list_file.install(str(cert_folder), as_bytes(many(FIRST)), CERT, ago(hours=2))
    with pytest.raises(NotUsed, match="other-source"):
        list_file.install(str(cert_folder), as_bytes(["a.example"]), INVENTED, ago())
    assert len(names_of(cert_folder)) == FIRST


# --- Too large a change ----------------------------------------------------------------------------

def test_the_first_list(cert_folder):  # noqa: F811
    refuses("too-few-names", cert_folder, many(FIRST - 1), minutes=5)
    assert not (cert_folder / "list.txt").exists()
    install(cert_folder, many(FIRST))
    assert not (cert_folder / "refused.txt").exists()


@pytest.mark.parametrize("new, is_used", [
    (many(9_000), True), (many(8_999), False),                          # gone
    (many(11_111), True), (many(11_112), False),                        # new
    (many(FIRST, 1_000), True), (many(FIRST, 1_001), False)])           # both
def test_one_step(cert_folder, new, is_used):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    if is_used:
        install(cert_folder, new)
        assert names_of(cert_folder) == set(new)
    else:
        refuses("changed-too-much", cert_folder, new)
        assert names_of(cert_folder) == set(many(FIRST)) and names_of(cert_folder, "refused.txt") == set(new)


@pytest.mark.parametrize("new, is_used", [(many(12_500), True), (many(12_501), False), (many(8_999), False)])
def test_more_may_be_new_after_a_week(cert_folder, new, is_used):  # noqa: F811
    install(cert_folder, many(FIRST), days=8)
    if is_used:
        install(cert_folder, new)
    else:
        refuses("changed-too-much", cert_folder, new)


@pytest.mark.parametrize("gone, added", [(0.09, 0), (0, 0.09), (0.09, 0.09)])
def test_many_small_changes_in_a_row(cert_folder, gone, added):  # noqa: F811
    """About 9% every five minutes would replace everything within an hour.  There is no list of a day ago yet."""
    start = set(many(FIRST))
    install(cert_folder, start, hours=12)
    now, used, number = set(start), 0, 0
    for step in range(1, 60):
        oldest = sorted(now, key=lambda name: int(name[4:].partition(".")[0]))
        new = {*oldest[int(gone * len(now)):], *many(int(added * len(now)), 1_000_000 + step * 10_000)}
        try:
            install(cert_folder, new, minutes=12 * 60 - step * 5)
        except NotUsed as exc:
            assert exc.reason == "changed-in-a-day"
            number += 1
            continue
        now, used = new, used + 1
    assert used == 2 and number == 57
    left = names_of(cert_folder)
    assert len(start - left) <= 0.2 * len(start) and len(left - start) <= 0.2 * len(left)
    assert list_file.read_status(str(cert_folder))["result"] == "changed-in-a-day"


def test_it_compares_with_about_a_day_ago_and_not_with_the_start(cert_folder):  # noqa: F811
    """4% new names a day are ordinary growth, also over many days, and few files are kept."""
    for step in range(5 * 8):                                   # every 3 hours for 5 days
        install(cert_folder, many(FIRST + step * 50), hours=121 - step * 3)
        assert len(list(cert_folder.glob("day-*.txt"))) <= 9
    with list_file._opened(str(cert_folder)) as inside:
        day = list_file._a_day_ago(inside, ago(hours=4))
    assert len(day.names) == FIRST + 31 * 50                    # 24 hours before the last one
    # Small steps against the list of a day ago
    new = many(FIRST + 39 * 50)
    with pytest.raises(NotUsed, match="changed-in-a-day"):
        for step in range(1, 20):
            new = new[900:]
            install(cert_folder, new, minutes=230 - step * 5)
    assert len(day.names - names_of(cert_folder)) <= 0.2 * len(day.names)


def test_a_damaged_list_does_not_open_the_door(cert_folder):  # noqa: F811
    install(cert_folder, many(FIRST), hours=2)
    (cert_folder / "list.txt").write_bytes(b"nonsense")
    refuses("changed-too-much", cert_folder, many(FIRST, 50_000), hours=1)
    install(cert_folder, many(FIRST + 1))


def test_lists_from_a_wrong_clock_go(cert_folder):  # noqa: F811
    install(cert_folder, many(FIRST), hours=-50)
    install(cert_folder, many(FIRST + 1))
    assert len(names_of(cert_folder)) == FIRST + 1 and len(list(cert_folder.glob("day-*.txt"))) == 1


# --- A person accepts it ----------------------------------------------------------------------------

def test_only_the_list_that_was_shown_is_accepted(cert_folder):  # noqa: F811
    folder = str(cert_folder)
    install(cert_folder, many(FIRST), hours=5)
    assert list_file.refusal(folder) is None
    with pytest.raises(NotUsed, match="nothing-refused"):
        list_file.accept(folder, "0" * 12, 1)
    refuses("changed-too-much", cert_folder, many(5_000), hours=4)
    shown = list_file.refusal(folder)
    assert shown.numbers == {"before": FIRST, "now": 5_000, "gone": 5_000, "added": 0, "day_gone": 5_000, "day_added": 0}
    refuses("changed-too-much", cert_folder, many(5_000, 1), hours=3)       # as many names, but others
    assert len(list(cert_folder.glob("*refused*"))) == 1
    for fingerprint, count in ((shown.fingerprint, 5_000), (list_file.refusal(folder).fingerprint, 5_001)):
        with pytest.raises(NotUsed, match="another-file"):
            list_file.accept(folder, fingerprint, count)
    assert names_of(cert_folder) == set(many(FIRST))

    shown = list_file.refusal(folder)
    copy = list_file.accept(folder, shown.fingerprint, 5_000)
    assert names_of(cert_folder) == set(many(5_000, 1)) and list_file.refusal(folder) is None
    # It is as old as its download
    assert copy.fetched_at == shown.fetched_at == list_file.read(folder).fetched_at
    assert 3 * 3600 <= list_file.seconds_old(copy) < 3 * 3600 + 60
    # Both limits count from it
    install(cert_folder, many(4_600, 1), hours=2)
    install(cert_folder, many(4_200, 1), hours=1)
    refuses("changed-in-a-day", cert_folder, many(3_800, 1))


def test_a_newer_good_list_takes_the_place_of_a_refused_one(cert_folder):  # noqa: F811
    install(cert_folder, many(FIRST), hours=5)
    refuses("changed-too-much", cert_folder, many(5_000), hours=4)
    shown = list_file.refusal(str(cert_folder))
    kept = (cert_folder / "refused.txt").read_bytes()
    install(cert_folder, many(FIRST + 1), hours=3)
    assert list_file.refusal(str(cert_folder)) is None and list_file.read_status(str(cert_folder))["refused"] is None
    (cert_folder / "refused.txt").write_bytes(kept)
    with pytest.raises(NotUsed, match="not-newer"):
        list_file.accept(str(cert_folder), shown.fingerprint, 5_000)


def test_numbers_of_a_refused_list_stay_while_it_waits(cert_folder):  # noqa: F811
    install(cert_folder, many(FIRST), hours=5)
    refuses("changed-too-much", cert_folder, many(5_000), hours=4)
    list_file.note_failure(str(cert_folder), "unreachable")
    status = list_file.read_status(str(cert_folder))
    assert status["result"] == "unreachable" and status["refused"]["now"] == 5_000


def test_the_program(cert_folder, child, tmp_path):  # noqa: F811
    install(cert_folder, many(FIRST), hours=2)
    script = "scripts/cert_list.py"
    shown = child(script, "status", cert_folder)
    assert "In use: 10,000 names" in shown.stdout and "Refused: nothing" in shown.stdout, shown.stderr
    refuses("changed-too-much", cert_folder, many(5_000), hours=1)
    shown = child(script, "status", cert_folder).stdout
    fingerprint = list_file.refusal(str(cert_folder)).fingerprint
    assert "Refused: 5,000 names" in shown and fingerprint in shown and "gone 5,000" in shown
    refuses("changed-too-much", cert_folder, many(4_000), minutes=50)           # between the two
    late = child(script, "accept", cert_folder, fingerprint, input="5,000\n")
    assert late.returncode == 1 and "This is not the list that is refused now. Nothing was changed." in late.stderr
    assert len(names_of(cert_folder)) == FIRST
    fingerprint = list_file.refusal(str(cert_folder)).fingerprint
    assert child(script, "accept", cert_folder, fingerprint, input="\n").returncode == 1
    done = child(script, "accept", cert_folder, fingerprint, input="4,000\n")
    assert done.returncode == 0 and "4,000 names are in use" in done.stdout, done.stderr

    invented, names = tmp_path / "invented", tmp_path / "names.txt"
    invented.mkdir()
    names.write_text("a.example\nb.example\n")
    assert child(script, "invent", invented, names, "--hours-old", "30").returncode == 0
    assert "INVENTED" in (text := child(script, "status", invented).stdout) and "too old" in text
    assert child(script, "invent", cert_folder, names).returncode == 1          # a folder with a real one


# --- Downloading ---------------------------------------------------------------------------------------

def fetched(fake, folder):
    return fetch.run(str(folder), fake.connect)


def test_it_is_locked(cert_folder, child):  # noqa: F811
    """For everybody but the user of the job, who exists only on a server."""
    assert fetch.run(str(cert_folder)) == "locked"
    assert list_file.read_status(str(cert_folder))["result"] == "locked"
    done = child("-c", f"from backend.known_lists.cert import fetch; print(fetch.run({str(cert_folder)!r}))")
    assert done.stdout.strip() == "locked", done.stderr


def test_the_guard_for_programs_works(child):  # noqa: F811
    child.may_try = True
    done = child("-c", "import urllib.request; urllib.request.urlopen('https://cert.example/', timeout=2)")
    assert done.returncode == 1 and child.attempts() == ["cert.example"]
    done = child("-c", "import socket; socket.create_connection(('203.0.113.7', 443), 2)")
    assert done.returncode == 1 and "203.0.113.7" in child.attempts()


def test_it_needs_nothing_of_the_app(child):  # noqa: F811
    done = child("-c", "import sys; import backend.known_lists.cert.fetch; print(sorted({name.split('.')[0] for name in sys.modules}"
                       " - set(sys.stdlib_module_names) - {'__main__', 'sitecustomize'}), sorted(n for n in sys.modules if n.startswith('backend')))")
    loaded = ["backend", "backend.known_lists", "backend.known_lists.cert", "backend.known_lists.cert.fetch", "backend.known_lists.cert.list_file"]
    assert "'config'" not in done.stdout and "'dotenv'" not in done.stdout and "'flask'" not in done.stdout, done.stdout
    assert done.stdout.strip().endswith(str(loaded)), done.stdout + done.stderr


def test_the_program_of_the_timer(cert_folder, child):  # noqa: F811
    done = child("-E", "-s", "scripts/cert_download.py", cert_folder)
    assert (done.returncode, done.stdout) == (1, "CERT list: locked\n"), done.stderr
    assert child("scripts/cert_download.py").returncode == 2


@pytest.mark.parametrize("result, code", [("ok", 0), ("unreachable", 0), ("changed-too-much", 0), ("not-written", 0), ("no-folder", 1)])
def test_a_missed_download_is_no_failed_program(monkeypatch, capsys, result, code):
    from scripts import cert_download

    monkeypatch.setattr(cert_download.fetch, "run", lambda folder: result)
    monkeypatch.setattr(cert_download.sys, "argv", ["x", "/x"])
    assert cert_download.main() == code and capsys.readouterr().out == f"CERT list: {result}\n"


def test_a_good_download(cert_folder, fake_cert):  # noqa: F811
    fake_cert.says(as_bytes(many(FIRST)))
    assert fetched(fake_cert, cert_folder) == "ok"
    assert names_of(cert_folder) == set(many(FIRST))
    [asked] = fake_cert.asked
    assert asked.startswith("GET /domains/v2/domains.txt HTTP/1.1\r\n") and "Accept-Encoding: identity" in asked
    assert (fetch.HOST, fetch.PATH) == ("hole.cert.pl", "/domains/v2/domains.txt")


def test_a_download_in_pieces(cert_folder, fake_cert):  # noqa: F811
    fake_cert.says_in_pieces(as_bytes(many(FIRST)))
    assert fetched(fake_cert, cert_folder) == "ok"
    assert len(names_of(cert_folder)) == FIRST
    fake_cert.says_in_pieces(as_bytes(many(FIRST + 1)), is_cut=True)        # every line is there, but not the end
    assert fetched(fake_cert, cert_folder) == "cut-off"
    fake_cert.says_in_pieces(as_bytes(many(FIRST + 1)))
    fake_cert.answer = fake_cert.answer[:-3000]                             # in the middle of a piece
    assert fetched(fake_cert, cert_folder) == "cut-off"
    assert len(names_of(cert_folder)) == FIRST


GOOD = as_bytes(many(FIRST))


@pytest.mark.parametrize("says, reason", [
    ({"status": "301 Moved", "Location": "https://evil.example/"}, "redirect"), ({"status": "302 Found"}, "redirect"),
    ({"status": "404 Not Found"}, "bad-status"), ({"status": "206 Partial Content"}, "bad-status"), ({"status": "500 No"}, "bad-status"),
    ({"Content_Type": "text/html"}, "bad-type"), ({"without": ("Content-Type",)}, "bad-type"),
    ({"Content_Encoding": "gzip"}, "compressed"), ({"without": ("Content-Length",)}, "no-length"),
    ({"Content_Length": "many"}, "no-length"), ({"Content_Length": str(len(GOOD) + 1)}, "cut-off"),
    ({"Content_Length": "99999999"}, "too-big"), ({"clock": 700}, "wrong-clock"), ({"clock": -700}, "wrong-clock"),
    ({"without": ("Date",)}, "wrong-clock"), ({"Date": "yesterday"}, "wrong-clock")])
def test_a_wrong_answer(cert_folder, fake_cert, says, reason):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    before = (cert_folder / "list.txt").read_bytes()
    fake_cert.says(GOOD, **says)
    assert fetched(fake_cert, cert_folder) == reason and len(fake_cert.asked) == 1
    assert (cert_folder / "list.txt").read_bytes() == before
    assert list_file.read_status(str(cert_folder))["result"] == reason


def test_pieces_without_an_end(cert_folder, fake_cert, monkeypatch):  # noqa: F811
    monkeypatch.setattr(fetch, "MAX_BYTES", 50_000)
    fake_cert.says_in_pieces(GOOD)
    assert fetched(fake_cert, cert_folder) == "too-big"


def test_a_slow_server(cert_folder, fake_cert, monkeypatch):  # noqa: F811
    monkeypatch.setattr(fetch, "QUIET_SECONDS", 0.3)
    fake_cert.says(GOOD)
    fake_cert.wait = 1.0
    assert fetched(fake_cert, cert_folder) == "slow"
    monkeypatch.setattr(fetch, "TOTAL_SECONDS", 1.0)
    fake_cert.wait, fake_cert.drip = 0.0, 0.05          # never quiet, and never done
    began = time.monotonic()
    assert fetched(fake_cert, cert_folder) == "slow" and time.monotonic() - began < 3


def test_nobody_answers(cert_folder, fake_cert):  # noqa: F811
    fake_cert.close()
    assert fetched(fake_cert, cert_folder) == "unreachable"
    fake_cert.server.server_close()


# --- "Only if it changed" ----------------------------------------------------------------------------------

MARKS = {"ETag": '"abc-1"', "Last_Modified": "Fri, 01 Jan 2027 10:00:00 GMT"}


def first_download(fake, folder, minutes=10, **marks):
    """As if it had been made some minutes ago."""
    fake.says(GOOD, **(marks or MARKS))
    answer = fetch.download(fake.connect)
    list_file.install(str(folder), answer.raw, CERT, ago(minutes=minutes), marks=answer.marks)


def test_an_unchanged_list_gets_the_new_time(cert_folder, fake_cert):  # noqa: F811
    first_download(fake_cert, cert_folder)
    before = list_file.read(str(cert_folder))
    fake_cert.says(status="304 Not Modified", without=("Content-Type", "Content-Length"))
    assert fetched(fake_cert, cert_folder) == "ok"
    assert 'If-None-Match: "abc-1"' in fake_cert.asked[1] and "If-Modified-Since: Fri, 01 Jan 2027 10:00:00 GMT" in fake_cert.asked[1]
    after = list_file.read(str(cert_folder))
    assert after.names == before.names and after.fingerprint == before.fingerprint
    assert list_file.seconds_old(after) < 60 < list_file.seconds_old(before)
    assert fetched(fake_cert, cert_folder) in ("ok", "not-newer") and "If-None-Match" in fake_cert.asked[2]


def test_unchanged_is_only_believed_if_we_asked(cert_folder, fake_cert):  # noqa: F811
    install(cert_folder, many(FIRST), hours=1)
    fake_cert.says(status="304 Not Modified")
    assert fetched(fake_cert, cert_folder) == "redirect" and "If-" not in fake_cert.asked[0]
    first_download(fake_cert, cert_folder)
    fake_cert.says(status="304 Not Modified", clock=-700)
    assert fetched(fake_cert, cert_folder) == "wrong-clock"
    assert list_file.seconds_old(list_file.read(str(cert_folder))) > 500


def test_when_the_whole_list_is_asked_for(cert_folder, fake_cert):  # noqa: F811
    folder = str(cert_folder)
    first_download(fake_cert, cert_folder)
    fingerprint, marks = list_file.read_marks(folder)
    assert fingerprint and marks == {"etag": '"abc-1"', "last_modified": "Fri, 01 Jan 2027 10:00:00 GMT"}
    assert list_file.read_marks(folder, ago(hours=-23))[0] and not list_file.read_marks(folder, ago(hours=-25))[0]
    # A list without marks, and a list that a person accepted
    kept = (cert_folder / "marks.json").read_bytes()
    install(cert_folder, many(FIRST + 1))
    assert not (cert_folder / "marks.json").exists()
    (cert_folder / "marks.json").write_bytes(kept)
    assert list_file.read_marks(folder) == ("", {})
    for nonsense in (b"[]", b"{", b'{"whole_at": 5}', b"[" * 9000):
        (cert_folder / "marks.json").write_bytes(nonsense)
        assert list_file.read_marks(folder) == ("", {})


def test_confirming_never_renews_another_list(cert_folder, fake_cert):  # noqa: F811
    install(cert_folder, many(FIRST), hours=2)
    with pytest.raises(NotUsed, match="another-file"):
        list_file.confirm(str(cert_folder), "0" * 12, ago())
    assert list_file.seconds_old(list_file.read(str(cert_folder))) > 7000


@pytest.mark.parametrize("marks", [{"ETag": "abc"}, {"ETag": '"' + "a" * 300 + '"'}, {"ETag": '"a b"'}, {"Last_Modified": "yesterday"}])
def test_strange_marks_are_left_out(cert_folder, fake_cert, marks):  # noqa: F811
    first_download(fake_cert, cert_folder, **marks)
    assert not (cert_folder / "marks.json").exists() and len(names_of(cert_folder)) == FIRST
    assert "If-" not in str(fetch._question({"etag": '"a"\r\nHost: evil.example', "last_modified": "x\r\ny"}))


# --- What the owner of the server is told --------------------------------------------------------------------

def said(child, folder):
    done = child("scripts/cert_list.py", "check", folder)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def test_when_the_owner_is_told(cert_folder, child):  # noqa: F811
    assert said(child, cert_folder) == "There is no CERT list on the server."
    write_list(cert_folder, many(5), CERT, hours=1)
    list_file.note_failure(str(cert_folder), "unreachable")                 # one missed download, or many
    assert said(child, cert_folder) == ""
    write_list(cert_folder, many(5), CERT, hours=11, minutes=50)
    assert said(child, cert_folder) == ""
    write_list(cert_folder, many(5), CERT, hours=12, minutes=1)
    assert said(child, cert_folder) == ("The CERT list is 12 hours old. After 24 hours the site stops using it. "
                                        "The last try ended with: unreachable.")
    write_list(cert_folder, many(5), CERT, hours=25)
    assert "doesn't use it any more" in said(child, cert_folder)
    (cert_folder / "list.txt").write_bytes(b"nonsense")
    assert "can't be used (bad-file)" in said(child, cert_folder)
    write_list(cert_folder, many(5), INVENTED, hours=1)
    assert "invented" in said(child, cert_folder)


def test_a_refused_list_is_told_and_reviewed(cert_folder, child):  # noqa: F811
    install(cert_folder, many(FIRST), hours=2)
    refuses("changed-too-much", cert_folder, [*many(5_000), "github.io", "ghost.io"], hours=1)
    assert said(child, cert_folder) == "A new CERT list was refused, because too much changed. Run: sudo tabbas cert-list review"
    left = child("scripts/cert_list.py", "review", cert_folder, input="\n")
    assert left.returncode == 0 and "Nothing was changed." in left.stdout, left.stderr
    assert "5,002 names" in left.stdout and "  ghost.io\n  github.io\n" in left.stdout and "site1.example" not in left.stdout
    assert child("scripts/cert_list.py", "review", cert_folder, input="17\n").returncode == 1
    assert len(names_of(cert_folder)) == FIRST
    assert child("scripts/cert_list.py", "review", cert_folder, input="5,002\n").returncode == 0
    assert len(names_of(cert_folder)) == 5_002 and said(child, cert_folder) == ""


@pytest.mark.parametrize("source, hours, code", [(CERT, 1, 0), (CERT, 25, 1), (CERT, -2, 1), (INVENTED, 1, 1), (None, 0, 1)])
def test_what_is_usable(cert_folder, child, source, hours, code):  # noqa: F811
    if source:
        write_list(cert_folder, many(5), source, hours=hours)
    done = child("scripts/cert_list.py", "usable", cert_folder)
    assert done.returncode == code and bool(done.stderr) == bool(code)
