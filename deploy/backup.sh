#!/bin/bash
# Backups of the database, encrypted before they reach the disk.
#
#   backup.sh make KIND    KIND is nightly, manual or release
#   backup.sh prune        removes the old ones, as after every new one
#   backup.sh list         what there is
#   backup.sh send NAME    writes one file to the output, for the Mac
#
# A name says the kind, when (UTC) and on which server: nightly-20260131-023000-1a2b3c4d.
#
# The server only knows the PUBLIC key of the owner.  It can lock a backup and not open it, so
# whoever steals the files or the server gets nothing from them.  Next to each backup there is a
# file NAME.info with the number of rows in each table at the same moment, for the restore test.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

KEEP_OTHERS=5           # of each other kind than the nightly ones, or the disk fills up
WORK=

# One question that counts every table.  The matches of Google's list are not copied, because Google
# lets us keep them only for a short time, so they count as none
COUNT_ROWS="SELECT 'rows ' || c.relname || ' ' || (xpath('/row/n/text()', query_to_xml(
    format('SELECT count(*) AS n FROM %I.%I WHERE %L <> ''known_list_matches''', n.nspname, c.relname, c.relname), false, true, '')))[1]::text
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY c.relname;"

# Holds the database at one moment while it is counted and copied, so that both fit together
open_snapshot() {
    local line=''
    CURRENT_STEP="counting the rows of the database"
    mkfifo -m 600 "$WORK/ask" "$WORK/answer"
    psql_as tabbas-owner -d "$TABBAS_DB" -At <"$WORK/ask" >"$WORK/answer" 2>/dev/null &
    SNAPSHOT_PID=$!
    exec {ASK}>"$WORK/ask" {ANSWER}<"$WORK/answer"
    printf "SET lock_timeout = '60s';\nBEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSELECT pg_export_snapshot();\n" >&"$ASK"
    IFS= read -r -t 30 -u "$ANSWER" SNAPSHOT_ID || stop "the database does not answer."
    printf "%s\nSELECT 'end';\n" "$COUNT_ROWS" >&"$ASK"
    while IFS= read -r -t 120 -u "$ANSWER" line && [[ $line != end ]]; do
        printf '%s\n' "$line"
    done >"$WORK/rows"
    [[ $line == end ]] || stop "the rows of the tables could not be counted."
}

close_snapshot() {
    exec {ASK}>&- {ANSWER}<&-
    wait "$SNAPSHOT_PID" || true
}

# pg_dump -> age -> disk.  A second reader on the way checks that the copy is complete, because
# afterwards nobody on this server can look into the file any more.  Rights are not in it, they
# come from grants.sql.  It waits a minute for a table that somebody holds, and not for ever.
write_encrypted() {
    local target=$1 reader
    CURRENT_STEP="copying and encrypting the database. Is the disk full?"
    mkfifo -m 600 "$WORK/check"
    pg_restore -f /dev/null <"$WORK/check" &
    reader=$!
    as tabbas-owner pg_dump -d "$TABBAS_DB" --format=custom --snapshot="$SNAPSHOT_ID" \
        --exclude-table-data=public.known_list_matches \
        --no-large-objects --no-privileges --lock-wait-timeout=60s |
        tee "$WORK/check" | age -r "$BACKUP_PUBLIC_KEY" -o "$target"
    wait "$reader" || stop "the copy of the database is not complete."
}

check_file() {
    [[ $(head -c 21 "$1") == age-encryption.org/v1 ]] || stop "the backup is not encrypted as it should be."
    (($(stat -c %s "$1") > 1000)) || stop "the backup is empty."
}

clean_up() {
    rm -f "${WORK:?}/rows" "${WORK:?}/check" "${WORK:?}/ask" "${WORK:?}/answer" "${PART:?}"
    rmdir "${WORK:?}"
}

make() {
    local kind=$1 name file sum
    [[ $kind =~ ^(nightly|manual|release)$ ]] || stop "say nightly, manual or release."
    [[ -n $BACKUP_PUBLIC_KEY ]] ||
        stop "there is no backup key yet. Put the PUBLIC key (age1...) into BACKUP_PUBLIC_KEY with: sudo tabbas settings"
    one_at_a_time backup
    name=$kind-$(date -u +%Y%m%d-%H%M%S)-$(server_id)
    file=$TABBAS_BACKUPS/$name.dump.age
    PART=$file.part
    remove_unfinished
    run_folder
    WORK=$(mktemp -d "$TABBAS_RUN/backup.XXXXXX")
    trap clean_up EXIT
    open_snapshot
    write_encrypted "$PART"
    close_snapshot
    check_file "$PART"
    CURRENT_STEP="saving the backup"
    sum=$(sha256sum "$PART" | cut -d' ' -f1)
    {
        printf 'made %s\nrelease %s\nsha256 %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(current_release)" "$sum"
        cat "$WORK/rows"
    } | put "$TABBAS_BACKUPS/$name.info" 600 root:root >/dev/null
    sync "$PART"
    # Only a complete backup ever gets the real name
    mv "$PART" "$file"
    sync -f "$file"
    say "Backup made: $name ($(stat -c %s "$file") bytes)"
    prune
    upload "$name"
}

# What a backup that was killed or lost its power left behind.  Only with the lock.
remove_unfinished() {
    rm -f "${TABBAS_BACKUPS:?}"/*.part
    rm -rf "${TABBAS_RUN:?}"/backup.*
}

names() {
    local path
    for path in "$TABBAS_BACKUPS/${1:-}"*-*.dump.age; do
        if [[ -f $path ]]; then path=${path##*/}; printf '%s\n' "${path%.dump.age}"; fi
    done
}

# The part of the name that says when, in front, so that all kinds sort together
by_time() { sed 's/^\([a-z]*\)-\(.*\)$/\2 \1-\2/' | sort -r; }

# Names, the newest first, of what is too old or too much.  The newest one of all always stays:
# if backups fail for weeks, the last good one must not go too.
# It runs once a day, so the limit is one day earlier: nothing gets older than KEEP_DAYS.
too_old() {
    names | by_time | awk -v limit="$(time_before $((KEEP_DAYS - 1)))" -v most="$KEEP_OTHERS" '
        { split($2, part, "-"); kind = part[1]; number[kind]++ }
        NR > 1 && ($1 < limit || (kind != "nightly" && number[kind] > most)) { print $2 }'
}

prune() {
    local name path
    too_old | while IFS= read -r name; do
        rm -f "${TABBAS_BACKUPS:?}/${name:?}.dump.age" "${TABBAS_BACKUPS:?}/${name:?}.info"
        say "Older backup removed: $name"
    done
    # An .info file whose backup never came
    for path in "$TABBAS_BACKUPS"/*.info; do
        if [[ -f $path && ! -f ${path%.info}.dump.age ]]; then rm -f "${path:?}"; fi
    done
}

# A second place, if there is one.  Old files there are removed by the rules of the bucket, not
# from here: so somebody on this server cannot delete them.  If it cannot be reached, the backup
# here is still good.  So that stops nothing, but "tabbas status" and the messages say it.
upload() {
    [[ -n $BACKUP_REMOTE ]] || return 0
    local file
    : >"$TABBAS_STATE/upload-failed"
    if [[ ! -s $TABBAS_ETC/rclone.conf ]]; then
        warn "the second place for backups has no key yet, so nothing was copied there. Run: sudo tabbas backup-place"
        return 0
    fi
    for file in "$TABBAS_BACKUPS/$1.dump.age" "$TABBAS_BACKUPS/$1.info"; do
        if ! timeout 15m rclone --config "$TABBAS_ETC/rclone.conf" --retries 3 --log-level ERROR \
            copy --immutable "$file" "$BACKUP_REMOTE"; then
            warn "the backup is on this server, but it could not be copied to $BACKUP_REMOTE."
            return 0
        fi
    done
    rm -f "${TABBAS_STATE:?}/upload-failed"
    date -u +%s >"$TABBAS_STATE/last-upload"
    say "Copied to $BACKUP_REMOTE"
}

list() {
    local name
    names | while IFS= read -r name; do
        printf '%s  %s bytes\n' "$name" "$(stat -c %s "$TABBAS_BACKUPS/$name.dump.age")"
    done
}

send() {
    [[ ${1:-} =~ ^(nightly|manual|release)-[0-9]{8}-[0-9]{6}(-[0-9a-f]{8})?\.(dump\.age|info)$ && -f $TABBAS_BACKUPS/$1 ]] ||
        stop "there is no such backup."
    cat "$TABBAS_BACKUPS/$1"
}

main() {
    catch_errors
    need_root
    umask 077
    load_conf
    case ${1:-} in
        make) make "${2:-manual}" ;;
        prune) one_at_a_time backup; prune ;;
        list) list ;;
        send) send "${2:-}" ;;
        *) stop "say make, prune, list or send." ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
