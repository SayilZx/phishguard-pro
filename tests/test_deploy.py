"""
The scripts and settings for a server, in deploy/.

Quick checks of the files, and of the few rules that decide what is kept and what is removed.
Everything else is tried on a test machine, see docs/hosting.md.  Nothing here connects to
anything or changes the computer outside a temporary folder.
"""

from __future__ import annotations

import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import backend.community_db.models  # noqa: F401  (registers the tables)
from admin.models import AdminBase
from backend.community_db.db_connector import Base

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"
SOURCED = {"common.sh", "restore-common.sh"}
SCRIPTS = sorted({*DEPLOY.rglob("*.sh"), DEPLOY / "tabbas"})
RUN = [path for path in SCRIPTS if path.name not in SOURCED and path.parent.name != "parts"]
UNITS = DEPLOY / "systemd"
GRANTS = (DEPLOY / "sql" / "grants.sql").read_text(encoding="utf-8")


def _read(name: str) -> str:
    return (DEPLOY / name).read_text(encoding="utf-8")


def _name(path: Path) -> str:
    return path.relative_to(DEPLOY).as_posix()


# --- Scripts -----------------------------------------------------------------------------

@pytest.mark.parametrize("path", SCRIPTS, ids=_name)
def test_bash_can_read_it(path):
    result = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("path", RUN, ids=_name)
def test_it_can_be_run_and_stops_at_the_first_error(path):
    text = path.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/bash\n") and path.stat().st_mode & 0o111
    if path.parent.name == "mac":
        assert re.search(r'^\. "\$\(dirname "\$(0|\{BASH_SOURCE\[0\]\})"\)/common\.sh"$', text, re.MULTILINE)
    else:
        assert re.search(r"^ *catch_errors$", text, re.MULTILINE)


def test_the_shared_files_turn_the_strict_mode_on():
    assert "set -Eeuo pipefail" in _read("common.sh")
    assert "\nset -euo pipefail\n" in _read("mac/common.sh")


@pytest.mark.parametrize("path", SCRIPTS, ids=_name)
def test_nothing_is_removed_through_a_variable_that_may_be_empty(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        for target in re.findall(r"\brm\s+(?:-\w+\s+)*(.*)", line.partition("#")[0]):
            assert not re.search(r'\$(?!\{\w+:\?\})', target), line


@pytest.mark.parametrize("path", sorted(path for path in DEPLOY.rglob("*") if path.is_file()), ids=_name)
def test_there_is_no_secret_in_it(path):
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"AGE-SECRET-KEY-\w|BEGIN [A-Z ]*PRIVATE KEY|\bage1[a-z0-9]{58}\b|hc-ping\.com/[0-9a-f]", text)
    # Long random strings, except the two fingerprints of the signing keys
    long = set(re.findall(r"\b(?:[0-9a-f]{32,}|[0-9A-F]{32,})\b", text))
    assert long <= {"F23C5A6CF475977595C89F51BA6932366A755776", "65760C51EDEA2017CEA2CA15155B6D79CA56EA34"}


def test_a_secret_is_never_an_argument_or_shown():
    """printf is a part of bash, so what it gets is in no list of processes."""
    for name in ("tabbas", "make-secrets.sh", "watch.sh"):
        for line in _read(name).splitlines():
            if "ANSWER" in line or "new_key)" in line or '"$address"' in line:
                assert not re.search(r"\b(echo|say|curl|age|rclone|psql\w*|logger)\b.*\$(\{?ANSWER|\(new_key|\{?address)", line)
    assert "read -r -s" in _read("tabbas")


# --- Rights in the database ----------------------------------------------------------------

def _granted(user: str) -> dict[str, set[str]]:
    """table -> what this user may do with it.  Rights on some columns count too."""
    rights: dict[str, set[str]] = {}
    text = re.sub(r"--.*", "", GRANTS)
    for what, tables, users in re.findall(r"\bGRANT\s+(.+?)\s+ON\s+(.+?)\s+TO\s+([^;]+);", text, re.DOTALL):
        if f'"{user}"' not in users or tables.startswith(("SEQUENCE", "SCHEMA")):
            continue
        words = {word.strip() for word in re.sub(r"\([^)]*\)", "", what).split(",")}
        for table in tables.split(","):
            rights.setdefault(table.strip(), set()).update(words)
    return rights


def test_the_public_site_gets_nothing_of_the_admins():
    rights = _granted("tabbas-web")
    assert rights and not [table for table in rights if table.startswith("admin")]
    assert rights["site_corrections"] == {"SELECT"}


def test_the_log_can_only_grow_and_nobody_changes_tables():
    assert _granted("tabbas-admin")["admin_log"] == {"SELECT", "INSERT"}
    for user in ("tabbas-web", "tabbas-admin"):
        for table, words in _granted(user).items():
            assert words <= {"SELECT", "INSERT", "UPDATE", "DELETE"}, (user, table)
    assert "ALL TABLES IN SCHEMA public TO" not in GRANTS and "WITH GRANT OPTION" not in GRANTS


def test_the_admin_site_cannot_read_what_people_checked():
    columns = re.findall(r"\(([^)]*)\)\s+ON scan_records TO \"tabbas-admin\"", GRANTS)
    assert columns and not re.search(r"url_scanned|message_scanned|ip_address", " ".join(columns))
    assert not re.search(r"GRANT [A-Z, ]+ ON [^;]*scan_records[^;]*TO \"tabbas-admin\"", re.sub(r"\([^)]*\)", "()", GRANTS))


def test_every_table_is_named_and_none_that_does_not_exist():
    """A new table is open to nobody until somebody decides here who needs it."""
    tables = set(Base.metadata.tables) | set(AdminBase.metadata.tables)
    named = set(_granted("tabbas-web")) | set(_granted("tabbas-admin"))
    # invitations comes with the update that adds them
    assert named - {"invitations"} == tables - {"invitations"}


# --- Services and settings --------------------------------------------------------------------

@pytest.mark.parametrize("site", ["web", "admin"])
def test_a_site_may_do_very_little(site):
    unit = _read(f"systemd/tabbas-{site}.service")
    for line in (f"User=tabbas-{site}", "Restart=always", "ProtectSystem=strict", "NoNewPrivileges=true",
                 "PrivateTmp=true", "CapabilityBoundingSet=", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
                 "LimitCORE=0", "WantedBy=multi-user.target", f"RuntimeDirectory=tabbas-{site}",
                 "RuntimeDirectoryMode=0750"):
        assert f"\n{line}\n" in unit, line
    assert re.search(r"^MemoryMax=\d", unit, re.MULTILINE) and re.search(r"^TasksMax=\d", unit, re.MULTILINE)
    assert "\nRequires=tabbas-egress.service\n" in unit and " OMP_NUM_THREADS=1\n" in unit
    assert ("admin-keys.env" in unit) == (site == "admin")
    assert not re.search(r"^Environment=.*(KEY|PASSWORD)", unit, re.MULTILINE)


def test_the_two_sites_only_differ_where_they_must():
    """So that a stricter setting is never forgotten for one of them."""
    def rest(site: str) -> list[str]:
        differ = ("Description", "After", "Wants", "User", "Group", "SupplementaryGroups", "ExecStart", "RuntimeDirectory=",
                  "Environment", "MemoryMax", "TasksMax")
        return [line for line in _read(f"systemd/tabbas-{site}.service").splitlines() if not line.startswith(differ)]
    assert rest("web") == rest("admin")


def test_caddy_keeps_the_admin_site_inside_and_logs_no_request():
    text = re.sub(r"(?m)^\s*#.*$", "", _read("Caddyfile"))
    public, admin = text.split("https://tabbas-admin.localhost:8443 {")
    assert "bind 127.0.0.1 [::1]" in admin and "/run/tabbas-admin/admin.sock" in admin
    assert "tabbas-admin" not in public and "/run/tabbas-web/web.sock" in public
    assert "redir https://{$DOMAIN}{uri} permanent" in public
    assert "request delete" in public and "trusted_proxies" not in text
    # A log inside a site would be a log of requests.  The only one is the general one.
    assert re.findall(r"(?m)^[ \t]*log\b.*$", text) == ["\tlog default {"]


def test_the_certificate_of_the_admin_site_can_sign_nothing():
    text = _read("admin-certificate.sh")
    assert "basicConstraints = critical, CA:FALSE" in text and "subjectAltName = DNS:$ADMIN_NAME" in text
    assert int(re.search(r"^DAYS=(\d+)$", text, re.MULTILINE)[1]) <= 820


def test_database_and_redis_have_no_network():
    assert "listen_addresses = ''" in _read("parts/database.sh")
    assert not re.search(r"^(host|hostssl)\b|\btrust$|\bmd5$", _read("parts/database.sh"), re.MULTILINE)
    redis = _read("parts/redis.sh")
    assert "\nport 0\n" in redis and "\nmaxmemory-policy noeviction\n" in redis
    assert "\nPrivateNetwork=yes\n" in redis and "\nRestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\n" in redis
    allowed = re.search(r"^user default .* -@all (.+)$", redis, re.MULTILINE)[1].split()
    assert "+evalsha" in allowed
    assert not {"+migrate", "+replicaof", "+slaveof", "+config", "+debug", "+module", "+acl", "+save", "+psync"} & set(allowed)
    assert not [word for word in allowed if "@" in word]


def test_logs_and_backups_go_after_14_days():
    """As the privacy page says.  journald removes whole files, which hold up to one day."""
    logs = _read("parts/logs.sh")
    assert "\nMaxRetentionSec=13day\nMaxFileSec=1day\n" in logs
    assert re.search(r"^KEEP_DAYS=14\b", _read("common.sh"), re.MULTILINE)
    assert re.search(r"^KEEP_DAYS=14\b", _read("mac/common.sh"), re.MULTILINE)


def test_a_crashed_program_leaves_no_copy_of_its_memory():
    logs = _read("parts/logs.sh")
    assert "\nkernel.core_pattern = |/bin/false\n" in logs and "systemctl mask" in logs and "apport.service" in logs


def test_locks_are_where_only_root_can_reach_them():
    text = _read("common.sh")
    assert "TABBAS_RUN=/run/tabbas " in text and "install -d -m 700 -o root -g root \"$TABBAS_RUN\"" in text
    assert not [path.name for path in SCRIPTS if "/run/lock/" in path.read_text(encoding="utf-8")]


def test_the_firewall_never_empties_or_removes_anything():
    code = re.sub(r"(?m)^\s*#.*$", "", _read("firewall.sh"))
    assert not re.search(r"\s(-F|-X|-D|-P|--flush|--delete|--policy)\s|\bufw\b|iptables-restore", code)
    assert "way-back.sh\" start firewall" in code


def test_ssh_is_checked_before_it_is_changed_and_has_a_way_back():
    text = _read("parts/ssh.sh")
    assert "PermitRootLogin no" in text and "PasswordAuthentication no" in text and "sshd -t" in text
    assert text.index('check_owner_key "$user"') < text.index("way-back.sh\" start ssh") < \
        text.index("ssh_settings | put") < text.index("reload ssh.service")
    assert "start ssh" in text and "restart ssh" not in text
    assert "OnActiveSec=10min" in _read("systemd/tabbas-way-back@.timer")


def test_only_the_named_packages_come_from_other_places():
    text = _read("parts/packages.sh")
    assert text.count("Pin-Priority: -10") == 2
    assert "Package: python3.11 python3.11-* libpython3.11 libpython3.11-*\n" in text and "Package: caddy\n" in text


def test_a_backup_is_encrypted_before_it_is_written():
    text = _read("backup.sh")
    assert re.search(r"pg_dump [^|]*\|\n\s+tee \"\$WORK/check\" \| age -r \"\$BACKUP_PUBLIC_KEY\" -o", text)
    assert "mkfifo" in text and "--no-large-objects" in text


def test_the_restore_test_refuses_other_databases():
    text = _read("restore-test.sh")
    assert "_restore_test$ ]]" in text
    body = text[text.index("remove_database() {"):]
    assert body.index("need_test_name") < body.index("[[ $MADE == yes ]]") < body.index("DROP DATABASE")


def test_the_example_settings_have_no_password():
    names = re.findall(r"^([A-Z_]+)=", _read("server.conf.example"), re.MULTILINE)
    assert "DOMAIN" in names and not [name for name in names if "PASSWORD" in name or "SECRET" in name]
    known = re.search(r'CONF_NAMES="([^"]+)"', _read("common.sh"))[1].split()
    assert sorted(names) == sorted(known)


# --- The rules for keeping and removing, run for real in an empty folder ----------------------------
# The scripts only do something when they are run.  Read with "." they are a set of functions, and
# the bash of macOS knows everything that these few need.

def _bash(script: str, *arguments: object) -> str:
    result = subprocess.run(["bash", "-euo", "pipefail", "-c", script, "test", *map(str, arguments)],
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    return result.stdout


VERSIONS = [f"2026010{day}-120000-{letter * 10}" for day, letter in enumerate("abcdef", 1)]


@pytest.fixture
def releases(tmp_path):
    """run(IN_USE, HISTORY, COMMAND): with the versions a to f in a folder."""
    folder = tmp_path / "opt" / "releases"
    for name in VERSIONS:
        (folder / name / "app").mkdir(parents=True)
    (folder / ".building-20260109-120000-abcdef0123").mkdir()

    def run(current: str, history: str, command: str) -> str:
        link = folder.parent / "current"
        link.unlink(missing_ok=True)
        link.symlink_to(folder / VERSIONS["abcdef".index(current)])
        (tmp_path / "versions-in-use").write_text("".join(VERSIONS["abcdef".index(one)] + "\n" for one in history))
        return _bash('. "$1/release.sh"; TABBAS_OPT=$2/opt; RELEASES=$TABBAS_OPT/releases; HISTORY=$2/versions-in-use\n'
                     + command, DEPLOY, tmp_path)

    run.left = lambda: "".join("abcdef"[VERSIONS.index(path.name)] for path in sorted(folder.glob("2*")))
    return run


@pytest.mark.parametrize("current, history, expected", [
    ("c", "abc", "b"),
    ("b", "abcb", "c"),         # back, and once more
    ("e", "ace", "c"),          # d is here but was never in use
    ("a", "fba", "b"),          # the names say something else than the history
    ("b", "ab", "a"),
    ("a", "a", ""),
    ("a", "", ""),
    ("c", "ab", "b"),           # cut off before the new one was written down
])
def test_back_goes_to_the_version_that_was_in_use_before(releases, current, history, expected):
    found = releases(current, history, "version_before").strip()
    assert found == (VERSIONS["abcdef".index(expected)] if expected else "")


@pytest.mark.parametrize("current, history, left", [
    ("f", "abcdef", "def"),
    ("a", "bcda", "acd"),       # an older name in use
    ("b", "abfb", "abf"),       # c, d and e were refused, a and f were in use
    ("a", "a", "a"),
])
def test_the_version_in_use_and_the_ones_before_it_stay(releases, current, history, left):
    releases(current, history, "remove_old")
    assert releases.left() == left


def test_the_version_in_use_cannot_be_removed(releases):
    releases("c", "abc", f"! (remove_version {VERSIONS[2]}) 2>/dev/null")
    assert "c" in releases.left()


def _backups(folder: Path, names: str) -> set[str]:
    folder.mkdir(exist_ok=True)
    for name in names.split():
        for ending in ("dump.age", "info"):
            (folder / f"{name}.{ending}").write_text("invented")
    return set(names.split())


def _left(folder: Path) -> set[str]:
    found = {path.name.split(".")[0] for path in folder.glob("*.dump.age")}
    assert found == {path.name.split(".")[0] for path in folder.glob("*.info")}
    return found


def _ago(days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y%m%d-%H%M%S")


PRUNE = '. "$1/backup.sh"; TABBAS_BACKUPS=$2; prune'


def test_old_backups_of_every_kind_go(tmp_path):
    keep = _backups(tmp_path, f"nightly-{_ago(0.1)} nightly-{_ago(12.9)} manual-{_ago(12)} release-{_ago(1)}")
    _backups(tmp_path, f"nightly-{_ago(13.1)} manual-{_ago(14)} release-{_ago(200)}")
    (tmp_path / "somebody-else.txt").write_text("stays")
    (tmp_path / f"nightly-{_ago(3)}.info").write_text("its backup never came")
    _bash(PRUNE, DEPLOY, tmp_path)
    assert _left(tmp_path) == keep and (tmp_path / "somebody-else.txt").exists()


def test_the_newest_backup_stays_however_old_it_is(tmp_path):
    keep = _backups(tmp_path, f"manual-{_ago(40)}")
    _backups(tmp_path, f"nightly-{_ago(41)} release-{_ago(42)}")
    _bash(PRUNE, DEPLOY, tmp_path)
    assert _left(tmp_path) == keep


def test_only_five_backups_of_releases_stay_but_every_nightly_one(tmp_path):
    keep = _backups(tmp_path, " ".join(f"nightly-{_ago(day)} release-{_ago(day / 10)}" for day in range(1, 6)))
    _backups(tmp_path, f"release-{_ago(3)} release-{_ago(4)}")
    keep |= _backups(tmp_path, f"nightly-{_ago(6)} nightly-{_ago(7)}")
    _bash(PRUNE, DEPLOY, tmp_path)
    assert _left(tmp_path) == keep


def test_no_backups_at_all_is_no_mistake(tmp_path):
    assert _bash(PRUNE, DEPLOY, tmp_path) == ""


def test_the_mac_removes_its_old_copies_but_never_keys_or_the_newest(tmp_path):
    old = f"keys-server-{_ago(300)}.tar.age"
    (tmp_path / old).write_text("invented")
    (tmp_path / "letter.dump.age").write_text("not ours")
    keep = _backups(tmp_path, f"nightly-{_ago(13.9)} manual-{_ago(2)}")
    _backups(tmp_path, f"nightly-{_ago(14.1)} release-{_ago(90)}")
    script = 'export TABBAS_BACKUP_FOLDER=$2; . "$1/mac/fetch-backups.sh"; remove_old'
    _bash(script, DEPLOY, tmp_path)
    (tmp_path / "letter.dump.age").unlink()
    assert _left(tmp_path) == keep and (tmp_path / old).exists()


GOOD = {"DOMAIN": "tabbas.test", "CONTACT_EMAIL": "hello@tabbas.test", "MAIL_FROM": "Tabbas <hello@tabbas.test>",
        "SMTP_HOST": "mail.tabbas.test"}


def _load(folder: Path, lines: str = "", **values: str) -> subprocess.CompletedProcess:
    text = "".join(f"{name}={value}\n" for name, value in {**GOOD, **values}.items()) + lines
    (folder / "server.conf").write_text(text)
    script = '. "$1/common.sh"; load_conf "$2/server.conf"; need_own_settings; echo "$DOMAIN|$SIGN_UP|$MAIL_FROM|$SMTP_PORT"'
    return subprocess.run(["bash", "-euo", "pipefail", "-c", script, "test", str(DEPLOY), str(folder)],
                          capture_output=True, text=True, timeout=20)


def test_the_settings_are_read_and_never_run(tmp_path):
    assert _load(tmp_path).stdout == "tabbas.test|invite|Tabbas <hello@tabbas.test>|587\n"
    assert _load(tmp_path, SIGN_UP="open", SMTP_PORT='"465"').stdout == "tabbas.test|open|Tabbas <hello@tabbas.test>|465\n"
    for line in (f"CONTACT_EMAIL=$(touch {tmp_path}/made)\n", f"touch {tmp_path}/made\n", "PATH=/tmp\n"):
        assert _load(tmp_path, line).returncode == 1
    assert not (tmp_path / "made").exists()


@pytest.mark.parametrize("name, value", [
    ("SIGN_UP", "invit"), ("SIGN_UP", ""), ("SIGN_UP", "Open"), ("DOMAIN", "https://tabbas.test"),
    ("DOMAIN", "tabbas.example.com"), ("CONTACT_EMAIL", "hello@example.com"), ("SMTP_HOST", "smtp.example.com"),
    ("MAIL_FROM", "Tabbas <hello@example.com>"), ("SMTP_USER", "hello@example.com"), ("SMTP_PORT", "smtp"),
    ("BACKUP_PUBLIC_KEY", "age1short"),
])
def test_a_wrong_setting_or_one_of_the_example_is_refused(tmp_path, name, value):
    result = _load(tmp_path, **{name: value})
    assert result.returncode == 1 and name in result.stderr


@pytest.mark.parametrize("has_people, there, refused", [
    (True, "", True), (True, "shared", True), (True, "admin", True), (True, "shared admin", False), (False, "", False),
])
def test_lost_keys_are_not_replaced_next_to_data(tmp_path, has_people, there, refused):
    if "shared" in there:
        (tmp_path / "shared-keys.env").write_text("FLASK_SECRET_KEY=invented\n")
    if "admin" in there:
        (tmp_path / "admin-keys.env").write_text("ADMIN_SECRET_KEY=invented\nADMIN_CODE_KEY=invented\n")
    script = f'. "$1/make-secrets.sh"; TABBAS_ETC=$2; has_people() {{ {str(has_people).lower()}; }}; refuse_if_lost'
    result = subprocess.run(["bash", "-euo", "pipefail", "-c", script, "test", str(DEPLOY), str(tmp_path)],
                            capture_output=True, text=True, timeout=20)
    assert (result.returncode == 1) == refused
    assert ("restore-keys.sh" in result.stderr) == refused
