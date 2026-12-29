# shellcheck shell=bash
# Reading a backup that the Mac has decrypted.  Sourced by restore-test.sh and restore.sh.
#
# The private key stays on the Mac.  It opens the backup there, and what comes through SSH is
# the file NAME.info, an empty line, and then the copy of the database.  It goes from the
# connection straight into PostgreSQL and is never saved as a file.

# shellcheck source=deploy/parts/database.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/parts/database.sh"

INFO=

read_info() {
    local line
    [[ ! -t 0 ]] || stop "run this from your Mac, see \"Backups\" in docs/hosting.md."
    while IFS= read -r line && [[ -n $line ]]; do
        [[ $line =~ ^(made|release|sha256|rows)\ [A-Za-z0-9_:.\ -]*$ ]] || stop "this is not a backup of Tabbas."
        INFO+=$line$'\n'
    done
    grep -q '^rows ' <<<"$INFO" || stop "this is not a backup of Tabbas."
}

new_database() {
    psql_as postgres -d postgres -c "CREATE DATABASE \"$1\" OWNER \"tabbas-owner\" TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C.UTF-8'"
    psql_as tabbas-owner -d "$1" -c "REVOKE ALL ON DATABASE \"$1\" FROM PUBLIC"
    no_large_objects "$1"
}

# Reads the rest of the input
fill_database() {
    as tabbas-owner pg_restore --exit-on-error --single-transaction -d "$1" ||
        stop "the backup could not be read completely. Is it the right key, and did the connection hold?"
}

rows_now() {
    local table
    psql_as tabbas-owner -d "$1" -Atc \
        "SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY relname" |
        while IFS= read -r table; do
            printf 'rows %s %s\n' "$table" \
                "$(psql_as tabbas-owner -d "$1" -Atc "SELECT count(*) FROM \"$table\"" </dev/null)"
        done
}

compare_rows() {
    local now
    now=$(rows_now "$1")
    if ! diff <(grep '^rows ' <<<"$INFO" | sort) <(sort <<<"$now") >&2; then
        stop "the tables do not have the rows that they had when the backup was made (< then, > now)."
    fi
    say "Tables and rows are the same as when the backup was made:"
    awk '{ printf "    %-24s %s\n", $2, $3 }' <<<"$now"
}

# The triggers that keep the action log from being changed have to come back too, switched on
check_log_triggers() {
    local found answer
    found=$(psql_as tabbas-owner -d "$1" -Atc \
        "SELECT string_agg(tgname, ' ' ORDER BY tgname) FROM pg_trigger
         WHERE tgrelid = to_regclass('admin_log') AND NOT tgisinternal AND tgenabled = 'A'")
    [[ $found == "admin_log_no_change admin_log_no_truncate" ]] || stop "the action log is not protected in the restored copy."
    if answer=$(psql_as tabbas-owner -d "$1" -c 'BEGIN; TRUNCATE admin_log; ROLLBACK' 2>&1); then
        stop "the action log could be emptied in the restored copy."
    fi
    [[ $answer == *"can only grow"* ]] || stop "the protection of the action log did not answer as expected."
    say "The action log is protected: emptying it was refused."
}
