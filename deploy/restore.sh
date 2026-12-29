#!/bin/bash
# Puts a backup in the place of the real database: on a new server, or after a disaster.
#
# Run it from the Mac, where the private key is:  deploy/mac/restore.sh SERVER BACKUP
#
# A database that has something in it is only replaced with --keep-old, and even then it stays
# on the server under another name.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
# shellcheck source=deploy/restore-common.sh
. "$(dirname "$(readlink -f "$0")")/restore-common.sh"
catch_errors

NOW=$(date -u +%Y%m%d_%H%M%S)
NEW=tabbas_new_$NOW
OLD=tabbas_before_$NOW

has_tables() {
    [[ -n $(psql_as tabbas-owner -d "$TABBAS_DB" -Atc "SELECT 1 FROM pg_tables WHERE schemaname = 'public' LIMIT 1" </dev/null) ]]
}

in_postgres() { psql_as postgres -d postgres "$@" </dev/null; }

need_root
load_conf
one_at_a_time release
if has_tables && [[ ${1:-} != --keep-old ]]; then
    stop "the database is not empty. To replace it and keep the old one under another name, add: --keep-old"
fi
read_info
# Everything is read and checked first.  Until then the old database stays in use.
new_database "$NEW" </dev/null
fill_database "$NEW"
compare_rows "$NEW"
check_log_triggers "$NEW"

systemctl stop tabbas-web tabbas-admin
in_postgres -Atc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('$TABBAS_DB', '$NEW')" >/dev/null
in_postgres -c "ALTER DATABASE \"$TABBAS_DB\" RENAME TO \"$OLD\""
in_postgres -c "ALTER DATABASE \"$NEW\" RENAME TO \"$TABBAS_DB\""
in_postgres -c "GRANT CONNECT ON DATABASE \"$TABBAS_DB\" TO \"tabbas-web\", \"tabbas-admin\""
say "The backup is in use now. The database of before is still there as $OLD."
if [[ -n $(current_release) ]]; then
    exec {TABBAS_LOCK}>&-
    "$TABBAS_LIB/release.sh" refresh
else
    say "Next: send the models and the first version, see docs/hosting.md."
fi
