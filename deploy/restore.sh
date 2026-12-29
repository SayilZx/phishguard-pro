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

is_there() { [[ $(in_postgres -Atc "SELECT 1 FROM pg_database WHERE datname = '$1'") == 1 ]]; }

# rename FROM TO: nobody can connect meanwhile, not even a program that tries again and again
rename() {
    in_postgres -c "ALTER DATABASE \"$1\" ALLOW_CONNECTIONS false"
    in_postgres -Atc "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE datname = '$1'" >/dev/null
    in_postgres -c "ALTER DATABASE \"$1\" RENAME TO \"$2\""
    in_postgres -c "ALTER DATABASE \"$2\" ALLOW_CONNECTIONS true"
}

# Whatever goes wrong: the database of before is in its place again and the sites run
put_back() {
    local status=$?
    trap - EXIT ERR
    set +e
    if ((status)); then
        if is_there "$OLD"; then
            systemctl stop tabbas-web tabbas-admin
            if is_there "$TABBAS_DB"; then rename "$TABBAS_DB" "$NEW"; fi
            rename "$OLD" "$TABBAS_DB"
        fi
        in_postgres -c "ALTER DATABASE \"$TABBAS_DB\" ALLOW_CONNECTIONS true"
        if is_there "$NEW"; then in_postgres -c "DROP DATABASE \"$NEW\" WITH (FORCE)"; fi
        if [[ -n $(current_release) ]]; then systemctl start tabbas-web tabbas-admin; fi
        say "The backup is not in use. The database of before is in its place, with everything that is in it."
    fi
    last_words
    exit "$status"
}

need_root
load_conf
one_at_a_time release
# No backup may read the database while it changes its name
one_at_a_time backup
WAS_EMPTY=yes
if has_tables; then WAS_EMPTY=no; fi
if [[ $WAS_EMPTY == no && ${1:-} != --keep-old ]]; then
    stop "the database is not empty. To replace it and keep the old one under another name, add: --keep-old"
fi
read_info
finish_alone "$TABBAS_STATE/last-restore.log"
trap put_back EXIT
# Everything is read and checked first.  Until then the old database stays in use.
CURRENT_STEP="reading the backup"
new_database "$NEW" </dev/null
fill_database "$NEW"
compare_rows "$NEW"
check_log_triggers "$NEW"

CURRENT_STEP="changing the databases"
systemctl stop tabbas-web tabbas-admin
rename "$TABBAS_DB" "$OLD"
rename "$NEW" "$TABBAS_DB"
in_postgres -c "GRANT CONNECT ON DATABASE \"$TABBAS_DB\" TO \"tabbas-web\", \"tabbas-admin\""
if [[ -n $(current_release) ]]; then
    CURRENT_STEP="starting the sites with the backup"
    "$TABBAS_LIB/release.sh" refresh </dev/null
else
    say "Next: send the models and the first version, see docs/hosting.md."
fi
if [[ $WAS_EMPTY == yes ]]; then
    in_postgres -c "DROP DATABASE \"$OLD\" WITH (FORCE)"
    say "The backup is in use now."
    exit 0
fi
say "The backup is in use now. The database of before is still there as $OLD."
say "People's data is in it. When you do not need it any more: sudo tabbas forget-old-database $OLD"
