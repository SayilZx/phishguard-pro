#!/bin/bash
# Proves that a backup can be used: reads it into an empty database, compares, and removes
# that database again.  The real database is not touched.
#
# Run it from the Mac, where the private key is:  deploy/mac/restore-test.sh SERVER
#
# It only works with a database that it makes itself and whose name ends in _restore_test.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
# shellcheck source=deploy/restore-common.sh
. "$(dirname "$(readlink -f "$0")")/restore-common.sh"
catch_errors

NAME=${1:-tabbas_$(date -u +%Y%m%d_%H%M%S)_restore_test}
MADE=no

need_test_name() {
    [[ $NAME =~ ^[a-z0-9_]{1,40}_restore_test$ ]] ||
        stop "the database for the test must have a name that ends in _restore_test."
}

remove_database() {
    need_test_name
    [[ $MADE == yes ]] || return 0
    MADE=no
    psql_as postgres -d postgres -c "DROP DATABASE \"$NAME\" WITH (FORCE)" </dev/null
    say "The database of the test was removed."
}

need_root
need_test_name
one_at_a_time restore-test
[[ -z $(psql_as postgres -d postgres -Atc "SELECT 1 FROM pg_database WHERE datname = '$NAME'" </dev/null) ]] ||
    stop "there is a database $NAME already. This test only uses one that it makes itself."
read_info
trap remove_database EXIT
new_database "$NAME" </dev/null
MADE=yes
fill_database "$NAME"
compare_rows "$NAME"
check_log_triggers "$NAME"
date -u +%s >"$TABBAS_STATE/last-restore-test"
say "The backup of $(sed -n 's/^made //p' <<<"$INFO") can be used."
