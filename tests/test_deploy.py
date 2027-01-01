"""
The scripts and settings for a server, in deploy/.

Quick checks of the files, and of the few rules that decide what is kept and what is removed.
Everything else is tried on a test machine, see docs/hosting.md.  Nothing here connects to
anything or changes the computer outside a temporary folder.
"""

from __future__ import annotations

import hashlib
import os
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


def _is_ours(path):
    """Not what Python left behind when it ran a file of this folder."""
    return path.is_file() and "__pycache__" not in path.parts and path.suffix not in (".pyc", ".pyo")


def test_compiled_files_are_left_out(tmp_path):
    for name in ("__pycache__/ranges.cpython-311.pyc", "__pycache__/note.txt", "old.pyc", "old.pyo", "ranges.py", "tabbas"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"\xa7\r\r\n")
    assert {path.name for path in tmp_path.rglob("*") if _is_ours(path)} == {"ranges.py", "tabbas"}


@pytest.mark.parametrize("path", sorted(filter(_is_ours, DEPLOY.rglob("*"))), ids=_name)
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
                  "Environment=", "# Setup writes", "MemoryMax", "TasksMax", "EnvironmentFile=/", "EnvironmentFile=-/etc/tabbas/cert-list.env")
        return [line for line in _read(f"systemd/tabbas-{site}.service").splitlines() if not line.startswith(differ)]
    assert rest("web") == rest("admin")


@pytest.mark.parametrize("memory, limit", [
    (950, "750M"), (1830, "750M"), (1959, "750M"), (2999, "750M"), (3000, "1500M"), (3780, "1500M"), (3905, "1500M"), (4999, "1500M"),
    (5000, "2G"), (5910, "2G"), (11900, "2G")])
def test_the_limit_of_the_public_site_fits_the_server(memory, limit):
    """Servers sold with 2, 4 and 6 GB show a little less than that."""
    assert _bash('. "$1/parts/services.sh"; web_limit "$2"', DEPLOY, memory).strip() == limit


INSTALL = ('. "$1/common.sh"; . "$1/parts/services.sh"; TABBAS_LIB=$1; out=$2; memory_file=$3\n'
           'eval "real_$(declare -f server_memory)"; server_memory() { real_server_memory "$memory_file"; }\n'
           'systemctl() { :; }; put() { cat >"$out/${1##*/}"; }; install_units')


@pytest.mark.parametrize("memory, limit", [(1959, "750M"), (3905, "1500M"), (5910, "2G")])
def test_setup_writes_that_limit_and_changes_nothing_else(tmp_path, memory, limit):
    """Also for the trial copy of a release.  The admin site keeps its own limit."""
    (tmp_path / "units").mkdir()
    (tmp_path / "meminfo").write_text(f"MemTotal:        {memory * 1024} kB\nMemFree:          100000 kB\n")
    _bash(INSTALL, DEPLOY, tmp_path / "units", tmp_path / "meminfo")
    written = {path.name: path.read_text(encoding="utf-8") for path in (tmp_path / "units").iterdir()}
    ours = {path.name: path.read_text(encoding="utf-8") for path in (DEPLOY / "systemd").iterdir()}
    assert written.keys() == ours.keys() | {"tabbas-try-web@.service", "tabbas-try-admin@.service"}
    web = ours["tabbas-web.service"].replace("\nMemoryMax=2G\n", f"\nMemoryMax={limit}\n")
    assert {name: written[name] for name in ours} == {**ours, "tabbas-web.service": web}
    for name, its in (("tabbas-try-web@.service", limit), ("tabbas-try-admin@.service", "700M")):
        assert re.findall(r"^MemoryMax=(.*)", written[name], re.MULTILINE) == [its]


def test_memory_that_cannot_be_read_changes_no_service(tmp_path):
    (tmp_path / "units").mkdir()
    (tmp_path / "meminfo").write_text("nothing\n")
    done = _run(INSTALL, DEPLOY, tmp_path / "units", tmp_path / "meminfo")
    assert done.returncode != 0 and "could not be read" in done.stderr
    assert not list((tmp_path / "units").iterdir())


def _rules(name: str) -> set[str]:
    return {line for line in _read(name).splitlines() if re.match(r"(Protect|Restrict|Private|NoNew|Capab|Lock|MemoryDeny|RemoveIPC|SystemCall)", line)}


def test_the_download_may_do_less_than_a_site():
    unit = _read("cert/tabbas-cert.service")
    allowed = {"SystemCallFilter=@chown", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"}
    assert _rules("systemd/tabbas-web.service") - _rules("cert/tabbas-cert.service") == allowed
    for line in ("User=tabbas-cert", "Requires=tabbas-egress.service", "RestrictAddressFamilies=AF_INET AF_INET6", "LimitCORE=0",
                 "ReadWritePaths=/var/lib/tabbas-cert", "NoExecPaths=/var/lib/tabbas-cert"):
        assert f"\n{line}\n" in unit, line
    assert "EnvironmentFile" not in unit and "SupplementaryGroups" not in unit and "venv" not in unit
    hidden = re.search(r"^InaccessiblePaths=(.+)$", unit, re.MULTILINE)[1].split()
    assert {"-/etc/tabbas", "-/run/postgresql", "-/var/lib/postgresql", "-/var/backups/tabbas"} <= set(hidden)


def test_nobody_gets_the_download_without_asking_for_it():
    """setup.sh installs what is in systemd/, and keeps the job up to date only where it is already."""
    assert not list(UNITS.glob("tabbas-cert*"))
    assert "set_up_cert() {\n    if cert_is_here; then put_cert_parts; fi\n}" in _read("parts/cert.sh")
    assert "CERT" not in _read("server.conf.example") and "CERT" not in _read("parts/services.sh")


def test_what_the_download_needs_goes_to_the_server():
    parts = re.search(r"^PARTS=\((.+?)\)$", _read("mac/release.sh"), re.MULTILINE | re.DOTALL)[1]
    assert "scripts/cert_download.py" in parts and "scripts/cert_list.py" in parts


def _egress(command: str, *ports: str) -> list[str]:
    text = _read("egress.sh")
    script = text[text.index("INSIDE_iptables="):text.index("# fill_chain")]
    return _bash(script + '\nrules "${@:1}"', command, *ports).splitlines()


@pytest.mark.parametrize("command, ranges", [
    ("iptables", ["10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]),
    ("ip6tables", ["::1/128", "fc00::/7", "fe80::/10"])])
def test_the_download_reaches_only_https_outside(command, ranges):
    rules = _egress(command, "download")
    assert rules[-2:] == ["-p tcp --dport 443 -j ACCEPT", "-j REJECT"]
    open_rules = [rule for rule in rules[:-2] if rule.endswith("ACCEPT")]
    assert open_rules == ([f"-d 127.0.0.53/32 -p {kind} --dport 53 -j ACCEPT" for kind in ("udp", "tcp")] if command == "iptables" else [])
    assert "-o lo -j REJECT" in rules and all(f"-d {place} -j REJECT" in rules for place in ranges)


def test_the_rules_of_the_two_sites_are_as_they_were():
    assert _egress("iptables", "43", "587") == _egress("ip6tables", "43", "587") == [
        "-o lo -j ACCEPT", "-p udp --dport 53 -j ACCEPT", "-p tcp --dport 53 -j ACCEPT", "-p tcp --dport 43 -j ACCEPT",
        "-p tcp --dport 587 -j ACCEPT", "-j REJECT"]


CERT_LIST = """. "$1/cert-list.sh"; CERT_TIMER=$2/timer CERT_SWITCH=$2/switch CERT_FOLDER=$2/list
need_answers() { :; }; put() { cat >"$1"; }; version_has_it() { [[ ! -e $2/old-version ]]; }
systemctl() { echo "systemctl $*" >>"$FOLDER/ran"; if [[ $1 == is-active || $1 == is-enabled ]]; then [[ -e $FOLDER/running ]]; fi; }
list_tool() { echo "tool $1" >>"$FOLDER/ran"; if [[ $1 == check && -e $FOLDER/words ]]; then cat "$FOLDER/words"; fi; [[ $1 != usable || -e $FOLDER/usable ]]; }
"""


def _cert_list(folder: Path, command: str, there: str) -> subprocess.CompletedProcess:
    for name in there.split():
        (folder / name).write_text("The CERT list is 13 hours old.\n" if name == "words" else "")
    script = CERT_LIST.replace("$2/old-version", "$FOLDER/old-version")
    return _run(script + command, DEPLOY, folder, FOLDER=str(folder))


@pytest.mark.parametrize("there, works, words", [
    ("timer running usable", True, "uses the list from now on"), ("running usable", False, "cert-list start"),
    ("timer usable", False, "downloads are stopped"), ("timer running", False, "no list that can be used"),
    ("timer running usable old-version", False, "has no CERT list")])
def test_the_list_is_only_switched_on_if_it_is_there(tmp_path, there, works, words):
    result = _cert_list(tmp_path, "on", there)
    assert (result.returncode == 0) == works == (tmp_path / "switch").exists() and words in result.stdout + result.stderr
    if works:
        assert (tmp_path / "switch").read_text() == f"CERT_WARNING_LIST=on\nCERT_WARNING_LIST_FOLDER={tmp_path}/list\n"


def test_a_site_that_does_not_answer_with_the_list_gets_it_taken_away(tmp_path):
    result = _cert_list(tmp_path, 'need_answers() { [[ ! -e $CERT_SWITCH ]] || stop "no answer"; }; on', "timer running usable")
    assert result.returncode == 1 and "it is off again" in result.stderr and not (tmp_path / "switch").exists()


def test_off_stops_the_downloads_too(tmp_path):
    assert _cert_list(tmp_path, "off", "timer running usable switch").returncode == 0
    ran = (tmp_path / "ran").read_text()
    assert not (tmp_path / "switch").exists()
    assert "disable --quiet --now tabbas-cert.timer" in ran and "restart tabbas-web" in ran


@pytest.mark.parametrize("there, words", [
    ("", ""), ("timer", ""), ("timer running", ""), ("timer running words", "The CERT list is 13 hours old."), ("timer words", ""),
    ("timer switch", "The download of the CERT list is stopped."), ("switch", "its download is not set up"),
    ("timer running switch old-version", "has no CERT list")])
def test_what_the_alert_about_the_list_says(tmp_path, there, words):
    result = _cert_list(tmp_path, "check", there)
    assert result.returncode == 0, result.stderr
    assert (words in result.stdout) if words else result.stdout == ""


def test_one_missed_download_is_no_alert():
    text = _read("watch.sh")
    assert '$1 != "tabbas-cert.service"' in text and re.search(r"^CHECKS=\(.*\bcert-list\b", text, re.MULTILINE | re.DOTALL)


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


def test_matches_of_google_are_not_in_backups(app):
    """Google lets us keep them for a short time only.  The restore test has to find 0 rows."""
    text = _read("backup.sh")
    assert "--exclude-table-data=public.known_list_matches \\\n" in text
    from tests.conftest import run_sql

    run_sql("INSERT INTO known_list_matches VALUES ('google', 'x', 'MALWARE', now() + interval '1 hour')")
    run_sql("INSERT INTO known_list_usage VALUES ('google', '2026-01-01', 1)")
    question = re.search(r'COUNT_ROWS="(.*?);"', text, re.DOTALL)[1].replace("'public'", "current_schema()")
    rows = {row["line"] for row in run_sql(f"SELECT * FROM ({question}) AS counted(line)".replace(" ORDER BY c.relname", ""))}
    assert {"rows known_list_matches 0", "rows known_list_usage 1"} <= rows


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
            (folder / f"{name}.{ending}").write_text("rows users 3\n")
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


# --- "I do not know" is neither yes nor no ----------------------------------------------------------
# When PostgreSQL is just restarting, nothing may look empty, or it is removed or replaced next.

def _run(script: str, *arguments: object, **environment: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-euo", "pipefail", "-c", script, "test", *map(str, arguments)],
                          capture_output=True, text=True, timeout=20, env={**os.environ, **environment})


AWAY = "wait_for_database() { :; }; psql_as() { echo 'the database system is starting up' >&2; return 2; }\n"


@pytest.mark.parametrize("answer, status", [("echo t", 0), ("echo f", 1), ("return 2", 3), ("echo", 3), ("echo 1", 3)])
def test_only_a_clear_answer_of_the_database_counts(answer, status):
    script = (f'. "$1/common.sh"; wait_for_database() {{ :; }}; psql_as() {{ {answer}; }}\n'
              'if has_tables tabbas; then exit 0; else exit 1; fi')
    result = _run(script, DEPLOY)
    assert result.returncode == min(status, 1)
    assert ("did not answer" in result.stderr) == (status == 3)


def test_a_restore_stops_if_nobody_knows_whether_the_database_is_empty():
    script = f'. "$1/restore.sh"\n{AWAY}read_info() {{ echo went on; }}; restore'
    result = _run(script, DEPLOY)
    assert result.returncode == 1 and "went on" not in result.stdout and "did not answer" in result.stderr


@pytest.mark.parametrize("answer, dropped", [("echo f", True), ("echo t", False), ("return 2", False), ("echo", False)])
def test_the_database_of_before_only_goes_if_it_says_that_it_is_empty(answer, dropped):
    script = (f'. "$1/restore.sh"; wait_for_database() {{ :; }}; psql_as() {{ {answer}; }}\n'
              'in_postgres() { echo "ran: $*"; }; OLD=tabbas_before_20260101_120000; forget_if_empty')
    result = _run(script, DEPLOY)
    assert result.returncode == 0 and ("DROP DATABASE" in result.stdout) == dropped
    assert ("still there as tabbas_before_20260101_120000" in result.stdout) != dropped


@pytest.mark.parametrize("note, dropped", [("new\nold\n", True), ("new\nold\nkeep\n", False)])
def test_a_restored_database_that_the_sites_ran_on_is_never_dropped(tmp_path, note, dropped):
    (tmp_path / "note").write_text(note)
    script = """. "$1/restore.sh"; NOTE=$2/note NOTED=yes NEW=new OLD=old
    database_exists() { [[ $1 != old ]]; }; current_release() { :; }
    in_postgres() { echo "ran: $*"; }; (put_back)"""
    result = _run(script, DEPLOY, tmp_path)
    assert result.returncode == 0 and ("DROP DATABASE" in result.stdout) == dropped
    assert not (tmp_path / "note").exists()


def test_what_the_sites_saved_before_going_back_stays_under_another_name(tmp_path):
    """The new database has the real name already, and the one of before is still beside it."""
    (tmp_path / "note").write_text("new\nold\n")
    script = """. "$1/restore.sh"; NOTE=$2/note NOTED=yes NEW=new OLD=old
    database_exists() { :; }; current_release() { :; }; systemctl() { :; }; sync() { :; }; rename() { echo "$1 is now $2"; }
    in_postgres() { echo "ran: $*"; }; (put_back)"""
    result = _run(script, DEPLOY, tmp_path)
    assert result.returncode == 0 and "tabbas is now new\nold is now tabbas\n" in result.stdout
    assert "DROP DATABASE" not in result.stdout


def test_putting_back_is_tried_again_if_the_database_does_not_answer(tmp_path):
    (tmp_path / "note").write_text("new\nold\n")
    script = f'. "$1/restore.sh"; NOTE=$2/note NOTED=yes NEW=new OLD=old\n{AWAY}try_to_put_back'
    result = _run(script, DEPLOY, tmp_path)
    assert result.returncode == 1 and (tmp_path / "note").exists() and "tried again" in result.stdout


def test_no_new_keys_while_the_database_does_not_answer(tmp_path):
    script = f'. "$1/make-secrets.sh"; TABBAS_ETC=$2\n{AWAY}refuse_if_lost; echo went on'
    result = _run(script, DEPLOY, tmp_path)
    assert result.returncode == 1 and "went on" not in result.stdout


OLD_KEYS = {"shared-keys.env": "FLASK_SECRET_KEY=old\n", "admin-keys.env": "ADMIN_SECRET_KEY=old\nADMIN_CODE_KEY=old\n"}


def _import_keys(folder: Path, database: str) -> subprocess.CompletedProcess:
    """tabbas import-keys, with the keys of another server and this answer of the database."""
    (folder / "sent").mkdir()
    for name, text in OLD_KEYS.items():
        (folder / "sent" / name).write_text(text.replace("old", "sent"))
    script = f"""COMMAND=$2/tabbas
    . "$1/make-secrets.sh"
    TABBAS_ETC=$2/etc TABBAS_RUN=$2
    need_root() {{ :; }}; catch_errors() {{ :; }}; run_folder() {{ :; }}; use_settings() {{ :; }}; put() {{ cat >"$1"; }}
    wait_for_database() {{ :; }}
    psql_as() {{ {database}; }}
    if ! declare -F import >/dev/null; then
        # Where it was before
        eval "$(sed -n '/^KEY_FILES=/p; /^import-keys() {{/,/^}}/p' "$1/tabbas")"
        import-keys
    else
        import
    fi"""
    with subprocess.Popen(["tar", "-c", "-C", str(folder / "sent"), *OLD_KEYS], stdout=subprocess.PIPE) as tar:
        return subprocess.run(["bash", "-euo", "pipefail", "-c", script, "test", str(DEPLOY), str(folder)],
                              stdin=tar.stdout, capture_output=True, text=True, timeout=20)


def _key_files(folder: Path) -> dict[str, str]:
    return {path.name: path.read_text() for path in (folder / "etc").iterdir()}


@pytest.mark.parametrize("database", ["return 2", "echo t"])
def test_keys_that_belong_to_data_are_not_replaced(tmp_path, database):
    (tmp_path / "etc").mkdir()
    for name, text in OLD_KEYS.items():
        (tmp_path / "etc" / name).write_text(text)
    assert _import_keys(tmp_path, database).returncode == 1
    assert _key_files(tmp_path) == OLD_KEYS


def test_on_an_empty_server_the_keys_of_before_stay_as_a_copy(tmp_path):
    (tmp_path / "etc").mkdir()
    for name, text in OLD_KEYS.items():
        (tmp_path / "etc" / name).write_text(text)
    result = _import_keys(tmp_path, "echo f")
    assert result.returncode == 0, result.stderr
    found = _key_files(tmp_path)
    for name, text in OLD_KEYS.items():
        assert found.pop(name) == text.replace("old", "sent")
        copy = next(other for other in found if other.startswith(f"{name}.before-"))
        assert found.pop(copy) == text and copy in result.stdout
    assert not found


def test_only_the_file_that_lacks_a_key_comes_back_next_to_data(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "shared-keys.env").write_text(OLD_KEYS["shared-keys.env"])
    (tmp_path / "etc" / "admin-keys.env").write_text("ADMIN_SECRET_KEY=old\n")
    assert _import_keys(tmp_path, "echo t").returncode == 0
    found = _key_files(tmp_path)
    assert found["shared-keys.env"] == OLD_KEYS["shared-keys.env"]
    assert found["admin-keys.env"] == OLD_KEYS["admin-keys.env"].replace("old", "sent")


# --- Backups and keys of more than one server, on the Mac -------------------------------------------

def _copy(folder: Path, name: str, accounts: int | None) -> str:
    (folder / f"{name}.dump.age").write_text("invented")
    (folder / f"{name}.info").write_text("made x\n" + (f"rows users {accounts}\n" if accounts is not None else ""))
    return name


REMOVE_OLD = 'export TABBAS_BACKUP_FOLDER=$2; . "$1/mac/fetch-backups.sh"; remove_old'


def test_backups_of_an_empty_new_server_do_not_push_out_the_real_ones(tmp_path):
    """Without ids in the names, as they were first."""
    real = _copy(tmp_path, f"nightly-{_ago(20)}", 12)
    gone = _copy(tmp_path, f"nightly-{_ago(21)}", 12)
    empty = _copy(tmp_path, f"nightly-{_ago(0.1)}", 0)
    out = _bash(REMOVE_OLD, DEPLOY, tmp_path)
    assert _left(tmp_path) == {real, empty}
    assert f"removed from this Mac: {gone}" in out and real in out


def test_the_newest_backup_of_each_server_stays(tmp_path):
    keep = {_copy(tmp_path, f"nightly-{_ago(30)}-aaaaaaaa", 3), _copy(tmp_path, f"nightly-{_ago(16)}-bbbbbbbb", 5),
            _copy(tmp_path, f"manual-{_ago(15)}-bbbbbbbb", 0), _copy(tmp_path, f"nightly-{_ago(1)}-cccccccc", 7),
            _copy(tmp_path, f"release-{_ago(40)}-cccccccc", None)}      # nobody knows what is in it
    for name in (f"nightly-{_ago(31)}-aaaaaaaa", f"nightly-{_ago(17)}-bbbbbbbb", f"nightly-{_ago(15)}-cccccccc"):
        _copy(tmp_path, name, 9)
    _bash(REMOVE_OLD, DEPLOY, tmp_path)
    assert _left(tmp_path) == keep


def test_the_newest_backup_for_a_restore_has_accounts_in_it(tmp_path):
    script = 'export TABBAS_BACKUP_FOLDER=$2; . "$1/mac/common.sh"; newest_backup'
    _copy(tmp_path, f"nightly-{_ago(0.1)}-bbbbbbbb", 0)
    (tmp_path / f"nightly-{_ago(0.2)}-bbbbbbbb.dump.age").write_text("invented")       # without its .info file
    no_tables = _copy(tmp_path, f"manual-{_ago(0.05)}-bbbbbbbb", 0)
    (tmp_path / f"{no_tables}.info").write_text("made x\nrelease \nsha256 x\n")
    assert _bash(script.replace("newest_backup", f"accounts_in {no_tables}"), DEPLOY, tmp_path) == "0"
    assert _bash(script, DEPLOY, tmp_path).strip().split(".")[0] == no_tables
    real = _copy(tmp_path, f"nightly-{_ago(5)}-aaaaaaaa", 4)
    assert _bash(script, DEPLOY, tmp_path).strip().split(".")[0] == real


@pytest.fixture
def mac(tmp_path):
    """run(SCRIPT, ARGUMENTS): a script for the Mac, with stand-ins for ssh and age."""
    programs, folder = tmp_path / "bin", tmp_path / "backups"
    programs.mkdir()
    folder.mkdir()
    (tmp_path / "key").write_text("invented")
    data = tmp_path / "server"
    data.mkdir()
    (programs / "ssh").write_text(f"""#!/bin/bash
echo "${{*:2}}" >>"{tmp_path}/asked"
case "${{*:2}}" in
    *server-id) cat "{data}/id" ;;
    *backups) cd "{data}" && ls | sed -n 's/\\.dump\\.age$/  9 bytes/p' ;;
    *send-backup*) cat "{data}/${{@: -1}}" ;;
    *export-keys) printf age-encryption.org/v1 ;;
    *import-keys) cat >"{tmp_path}/imported" ;;
esac
""")
    (programs / "age").write_text('#!/bin/bash\ncat "${@: -1}"\n')
    for path in programs.iterdir():
        path.chmod(0o755)

    def run(script: str, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(DEPLOY / "mac" / script), *arguments], capture_output=True, text=True, timeout=20,
                              env={**os.environ, "PATH": f"{programs}:{os.environ['PATH']}", "TABBAS_KEY": str(tmp_path / "key"),
                                   "TABBAS_BACKUP_FOLDER": str(folder)})

    run.folder, run.server, run.imported = folder, data, tmp_path / "imported"
    return run


def test_two_servers_behind_the_same_name_get_their_own_files(mac):
    for server in ("aaaaaaaa", "bbbbbbbb"):
        (mac.server / "id").write_text(server + "\n")
        name = f"nightly-{_ago(1)}-{server}"
        (mac.server / f"{name}.dump.age").write_text("invented")
        (mac.server / f"{name}.info").write_text(f"sha256 {hashlib.sha256(b'invented').hexdigest()}\nrows users 2\n")
        result = mac("fetch-backups.sh", "tabbas")
        assert result.returncode == 0, result.stderr
        assert [path for path in mac.folder.iterdir() if re.fullmatch(rf"keys-tabbas-{server}-\d{{8}}-\d{{6}}\.tar\.age", path.name)]
    result = mac("restore-keys.sh", "tabbas")
    assert result.returncode == 1 and "more than one server" in result.stderr and not mac.imported.exists()
    assert "server aaaaaaaa" in result.stderr and "server bbbbbbbb" in result.stderr and " UTC " in result.stderr


def test_a_damaged_copy_is_not_kept(mac):
    (mac.server / "id").write_text("aaaaaaaa\n")
    name = f"nightly-{_ago(1)}-aaaaaaaa"
    (mac.server / f"{name}.dump.age").write_text("half")
    (mac.server / f"{name}.info").write_text("sha256 0\nrows users 2\n")
    for _ in range(2):
        assert mac("fetch-backups.sh", "tabbas").returncode == 1
    assert not list(mac.folder.glob("nightly-*"))


@pytest.mark.parametrize("names, used", [
    (["keys-20260101.tar.age", "keys-20260301.tar.age"], "keys-20260301.tar.age"),
    (["keys-tabbas-20260101-120000.tar.age", "keys-tabbas-20260301-120000.tar.age"], "keys-tabbas-20260301-120000.tar.age"),
    (["keys-tabbas-1a2b3c4d-20260101-120000.tar.age", "keys-other-1a2b3c4d-20260301-120000.tar.age"],
     "keys-other-1a2b3c4d-20260301-120000.tar.age"),
    (["keys-tabbas-1a2b3c4d-20260101-120000.tar.age", "keys-tabbas-12345678-20260301-120000.tar.age"], None),
    (["keys-20260101.tar.age", "keys-tabbas-1a2b3c4d-20260301-120000.tar.age"], None),
])
def test_the_newest_keys_are_only_taken_if_all_are_of_one_server(mac, names, used):
    for name in names:
        (mac.folder / name).write_text(name)
    result = mac("restore-keys.sh", "tabbas")
    assert (mac.imported.read_text() if mac.imported.exists() else None) == used
    if used is None:
        assert result.returncode == 1 and all(name in result.stderr for name in names)
    assert mac("restore-keys.sh", "tabbas", names[0]).returncode == 0
    assert mac.imported.read_text() == names[0]


# --- Ways out that must stay open ------------------------------------------------------------------

def _owner_command(folder: Path, before: str, after: str) -> tuple[int, str]:
    """sudo tabbas settings, on a terminal, with an editor that writes AFTER into the file."""
    (folder / "server.conf").write_text(before)
    (folder / "after").write_text(after)
    (folder / "editor").write_text(f'#!/bin/bash\ncat "{folder}/after" >"$1"\n')
    (folder / "setup.sh").write_text(f'#!/bin/bash\necho "setup ran" >>"{folder}/ran"\n')
    for name in ("editor", "setup.sh"):
        (folder / name).chmod(0o755)
    text = _read("tabbas")
    line = ". /usr/local/lib/tabbas/common.sh\n"
    assert text.count(line) == 1
    (folder / "tabbas").write_text(text.replace(line, f'. "{DEPLOY}/common.sh"\n'
                                   "need_root() { :; }; catch_errors() { set -euo pipefail; }\n"
                                   f'TABBAS_ETC="{folder}" TABBAS_CONF="{folder}/server.conf" TABBAS_LIB="{folder}"\n'))
    ours, theirs = os.openpty()
    try:
        result = subprocess.run(["bash", str(folder / "tabbas"), "settings"], stdin=theirs, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=20,
                                env={**os.environ, "EDITOR": str(folder / "editor")})
    finally:
        os.close(ours)
        os.close(theirs)
    return result.returncode, result.stdout


GOOD_TEXT = "".join(f"{name}={value}\n" for name, value in GOOD.items())


def test_a_mistake_in_the_settings_can_be_put_right_with_the_command_for_it(tmp_path):
    status, words = _owner_command(tmp_path, GOOD_TEXT + "oops\n", GOOD_TEXT)
    assert status == 0, words
    assert (tmp_path / "server.conf").read_text() == GOOD_TEXT and (tmp_path / "ran").exists()


def test_settings_that_are_still_wrong_are_named_and_not_used(tmp_path):
    status, words = _owner_command(tmp_path, GOOD_TEXT + "oops\n", GOOD_TEXT + "SIGN_UP=opne\n")
    assert status == 1 and "still a mistake" in words and "SIGN_UP" in words
    assert (tmp_path / "server.conf").read_text() == GOOD_TEXT + "oops\n" and not (tmp_path / "ran").exists()


@pytest.mark.parametrize("works", [False, True])
def test_a_first_version_that_was_cut_off_is_not_in_the_way_of_the_next(releases, tmp_path, works):
    (tmp_path / "unfinished-change").write_text(f"\n{VERSIONS[0]}\n")
    releases("a", "", 'CHANGE=$2/unfinished-change; systemctl() { :; }; give_rights() { :; }; sync() { :; }; stop_tries() { :; }\n'
             f'restart_and_wait() {{ {str(works).lower()}; }}; TABBAS_STATE=$2; recover')
    assert not (tmp_path / "unfinished-change").exists()
    assert (tmp_path / "opt" / "current").is_symlink() == works
    assert ("a" in releases.left()) == works
