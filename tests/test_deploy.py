"""
The scripts and settings for a server, in deploy/.

These are quick checks of the files.  What they do is tried on a test machine, see
docs/hosting.md.  Nothing here connects to anything or changes the computer.
"""

from __future__ import annotations

import re
import subprocess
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
        assert '. "$(dirname "$0")/common.sh"' in text
    else:
        assert "\ncatch_errors\n" in text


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


def test_the_firewall_never_empties_or_removes_anything():
    code = re.sub(r"(?m)^\s*#.*$", "", _read("firewall.sh"))
    assert not re.search(r"\s(-F|-X|-D|-P|--flush|--delete|--policy)\s|\bufw\b|iptables-restore", code)
    assert "way-back.sh\" start firewall" in code


def test_ssh_is_checked_before_it_is_changed_and_has_a_way_back():
    text = _read("parts/ssh.sh")
    assert "PermitRootLogin no" in text and "PasswordAuthentication no" in text and "sshd -t" in text
    assert text.index('check_owner_key "$user"') < text.index("ssh_settings | put") < text.index("reload ssh.service")
    assert "start ssh" in text and "restart ssh" not in text
    assert "OnActiveSec=10min" in _read("systemd/tabbas-way-back@.timer")


def test_only_the_named_packages_come_from_other_places():
    text = _read("parts/packages.sh")
    assert text.count("Pin-Priority: -10") == 2
    assert "Package: python3.11 python3.11-* libpython3.11 libpython3.11-*\n" in text and "Package: caddy\n" in text


def test_a_backup_is_encrypted_before_it_is_written():
    text = _read("backup.sh")
    assert re.search(r"pg_dump [^\n]*\|\n\s+tee \"\$WORK/check\" \| age -r \"\$BACKUP_PUBLIC_KEY\" -o", text)
    assert "mkfifo" in text and "KEEP_NIGHTLY=14" in text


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
