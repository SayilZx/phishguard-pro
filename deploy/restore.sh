#!/bin/bash
# Puts a backup in the place of the real database: on a new server, or after a disaster.
#
# Run it from the Mac, where the private key is:  deploy/mac/restore.sh SERVER BACKUP
#
# A database that has something in it is only replaced with --keep-old, and even then it stays
# on the server under another name.
#
#   restore.sh recover    puts right what a restore left behind that was cut off, for example by a
#                         loss of power.  Run by the setup and by the watch.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"
# shellcheck source=deploy/restore-common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/restore-common.sh"

# While the databases change: a line with NEW and one with OLD.  release.sh removes it at the
# moment when the sites answer.  "keep" is added if the new one had the real name already: the
# sites may have run on it, so what people saved then must not get lost.
NOTE=$TABBAS_STATE/unfinished-restore
NOTED=          # yes once there was a note in this run

in_postgres() { psql_as postgres -d postgres "$@" </dev/null; }

# rename FROM TO: nobody can connect meanwhile, not even a program that tries again and again
rename() {
    in_postgres -c "ALTER DATABASE \"$1\" ALLOW_CONNECTIONS false" &&
        in_postgres -Atc "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE datname = '$1'" >/dev/null &&
        in_postgres -c "ALTER DATABASE \"$1\" RENAME TO \"$2\"" &&
        in_postgres -c "ALTER DATABASE \"$2\" ALLOW_CONNECTIONS true"
}

# The database of before is in its place again and the sites run.  Always called in a shell of
# its own, which ends at the first thing that does not work.  Then the note stays, and the next
# check goes on from there.
put_back() {
    local not_yet="the database of before is not back in its place yet." note=''
    if [[ -e $NOTE ]]; then note=$(<"$NOTE") || stop "$not_yet"; fi
    if database_exists "$OLD"; then
        systemctl stop tabbas-web tabbas-admin || stop "$not_yet"
        if database_exists "$TABBAS_DB"; then
            note+=$'\n'keep
            printf 'keep\n' >>"$NOTE" && sync -f "$NOTE" || stop "$not_yet"
            rename "$TABBAS_DB" "$NEW" || stop "$not_yet"
        fi
        rename "$OLD" "$TABBAS_DB" || stop "$not_yet"
    fi
    if ! database_exists "$TABBAS_DB"; then
        # Not by these scripts.  Only the owner can know what happened, so nothing is made up here
        stop "neither $TABBAS_DB nor $OLD is there any more. If you removed them yourself, remove $NOTE and run: sudo tabbas setup. Then bring back a backup, see section 15 in docs/hosting.md."
    fi
    in_postgres -c "ALTER DATABASE \"$TABBAS_DB\" ALLOW_CONNECTIONS true" || stop "$not_yet"
    if database_exists "$NEW"; then
        if [[ $note == *keep* ]]; then
            say "The sites may have run on the restored one for a moment, so it stays too, as $NEW."
        else
            in_postgres -c "DROP DATABASE \"$NEW\" WITH (FORCE)" || stop "the unfinished copy $NEW could not be removed."
        fi
    fi
    rm -f "${NOTE:?}"
    if [[ -n $(current_release) ]]; then systemctl start tabbas-web tabbas-admin || stop "the sites do not start. See: sudo tabbas logs"; fi
    say "The backup is not in use. The database of before is in its place, with everything that is in it."
}

try_to_put_back() {
    if (put_back); then return 0; fi
    if [[ -e $NOTE ]]; then
        say "It is tried again at the next check, within 15 minutes, and by: sudo tabbas setup"
    else
        say "The database of before was not changed. If an unfinished copy is left, sudo tabbas status names it."
    fi
    return 1
}

# Whatever goes wrong
clean_up() {
    local status=$?
    trap - EXIT ERR
    speak_again
    set +e
    # A signal ends this with the status of the last command, which may have gone well
    if [[ -n $NOTED && ! -e $NOTE ]]; then
        ((status == 0)) || say "The backup is in use all the same, and the database of before is there as $OLD."
    else
        ((status)) || status=1
        try_to_put_back
    fi
    last_words
    exit "$status"
}

new_names() {
    local now
    now=$(date -u +%Y%m%d_%H%M%S)
    NEW=tabbas_new_$now OLD=tabbas_before_$now
}

recover() {
    [[ -s $NOTE ]] || return 0
    say "A restore was cut off."
    { read -r NEW; read -r OLD; } <"$NOTE"
    NOTED=yes
    try_to_put_back || exit 1
    NOTED=
}

# Only without anything in it.  Asked at the very end and of this database itself: what was
# found at the beginning may have been wrong.  Without a clear answer it stays.
is_empty() { if has_tables "$1"; then return 1; fi; }

forget_if_empty() {
    if (is_empty "$OLD") 2>/dev/null && in_postgres -c "DROP DATABASE \"$OLD\" WITH (FORCE)"; then return 0; fi
    say "The database of before is still there as $OLD."
    say "People's data is in it. When you do not need it any more: sudo tabbas forget-old-database $OLD"
}

restore() {
    if has_tables "$TABBAS_DB" && [[ ${1:-} != --keep-old ]]; then
        stop "the database is not empty. To replace it and keep the old one under another name, add: --keep-old"
    fi
    read_info
    finish_alone "$TABBAS_STATE/last-restore.log"
    trap clean_up EXIT
    trap 'exit 143' TERM INT      # or nothing is put back
    # Everything is read and checked first.  Until then the old database stays in use.
    CURRENT_STEP="reading the backup"
    new_database "$NEW" </dev/null
    fill_database "$NEW"
    compare_rows "$NEW"
    check_log_triggers "$NEW"

    CURRENT_STEP="changing the databases"
    printf '%s\n%s\n' "$NEW" "$OLD" >"$NOTE"
    NOTED=yes
    sync -f "$NOTE"
    systemctl stop tabbas-web tabbas-admin
    rename "$TABBAS_DB" "$OLD"
    rename "$NEW" "$TABBAS_DB"
    in_postgres -c "GRANT CONNECT ON DATABASE \"$TABBAS_DB\" TO \"tabbas-web\", \"tabbas-admin\""
    if [[ -n $(current_release) ]]; then
        CURRENT_STEP="starting the sites with the backup"
        "$TABBAS_LIB/release.sh" refresh </dev/null
    else
        rm -f "${NOTE:?}"
        say "Next: send the models and the first version, see docs/hosting.md."
    fi
    CURRENT_STEP="looking at the database of before"
    say "The backup is in use now."
    forget_if_empty
}

main() {
    catch_errors
    need_root
    load_conf
    # The usual case, without waiting for anybody
    if [[ ${1:-} == recover && ! -s $NOTE ]]; then exit 0; fi
    one_at_a_time release
    # No backup may read the database while it changes its name
    one_at_a_time backup
    recover
    [[ ${1:-} != recover ]] || exit 0
    new_names
    restore "$@"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
