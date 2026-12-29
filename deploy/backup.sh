#!/bin/bash
# Backups of the database, encrypted before they reach the disk.
#
#   backup.sh make KIND    KIND is nightly, manual or release
#   backup.sh list         what there is
#   backup.sh send NAME    writes one file to the output, for the Mac
#
# The server only knows the PUBLIC key of the owner.  It can lock a backup and not open it, so
# whoever steals the files or the server gets nothing from them.  Next to each backup there is a
# file NAME.info with the number of rows in each table at the same moment, for the restore test.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

KEEP_NIGHTLY=14
KEEP_OTHERS=5
WORK=

# One question that counts every table
COUNT_ROWS="SELECT 'rows ' || c.relname || ' ' || (xpath('/row/n/text()', query_to_xml(
    format('SELECT count(*) AS n FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY c.relname;"

# Holds the database at one moment while it is counted and copied, so that both fit together
open_snapshot() {
    local line=''
    mkfifo -m 600 "$WORK/ask" "$WORK/answer"
    psql_as tabbas-owner -d "$TABBAS_DB" -At <"$WORK/ask" >"$WORK/answer" 2>/dev/null &
    SNAPSHOT_PID=$!
    exec {ASK}>"$WORK/ask" {ANSWER}<"$WORK/answer"
    printf 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSELECT pg_export_snapshot();\n' >&"$ASK"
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
# afterwards nobody on this server can look into the file any more.
write_encrypted() {
    local target=$1 reader
    mkfifo -m 600 "$WORK/check"
    pg_restore -f /dev/null <"$WORK/check" &
    reader=$!
    as tabbas-owner pg_dump -d "$TABBAS_DB" --format=custom --snapshot="$SNAPSHOT_ID" |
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
    local kind=$1 name file
    [[ $kind =~ ^(nightly|manual|release)$ ]] || stop "say nightly, manual or release."
    [[ -n $BACKUP_PUBLIC_KEY ]] ||
        stop "there is no backup key yet. Put the PUBLIC key (age1...) into BACKUP_PUBLIC_KEY with: sudo tabbas settings"
    one_at_a_time backup
    name=$kind-$(date -u +%Y%m%d-%H%M%S)
    file=$TABBAS_BACKUPS/$name.dump.age
    PART=$file.part
    WORK=$(mktemp -d /run/tabbas-backup.XXXXXX)
    trap clean_up EXIT
    open_snapshot
    write_encrypted "$PART"
    close_snapshot
    check_file "$PART"
    {
        printf 'made %s\nrelease %s\nsha256 %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(current_release)" \
            "$(sha256sum "$PART" | cut -d' ' -f1)"
        cat "$WORK/rows"
    } | put "$TABBAS_BACKUPS/$name.info" 600 root:root >/dev/null
    sync "$PART"
    # Only a complete backup ever gets the real name
    mv "$PART" "$file"
    say "Backup made: $name ($(stat -c %s "$file") bytes)"
    prune nightly "$KEEP_NIGHTLY"
    prune manual "$KEEP_OTHERS"
    prune release "$KEEP_OTHERS"
    upload "$name"
}

names() { find "$TABBAS_BACKUPS" -maxdepth 1 -name "${1:-*}-*.dump.age" -printf '%f\n' | sed 's/\.dump\.age$//' | sort; }

# Removes the oldest of one kind
prune() {
    local name
    names "$1" | head -n "-$2" | while IFS= read -r name; do
        rm -f "${TABBAS_BACKUPS:?}/${name:?}.dump.age" "${TABBAS_BACKUPS:?}/${name:?}.info"
        say "Older backup removed: $name"
    done
}

# A second place, if there is one.  Old files there are removed by the rules of the bucket, not
# from here: so somebody on this server cannot delete them.
upload() {
    [[ -n $BACKUP_REMOTE ]] || return 0
    [[ -s $TABBAS_ETC/rclone.conf ]] || stop "the second place for backups has no key yet. Run: sudo tabbas backup-place"
    local file
    for file in "$TABBAS_BACKUPS/$1.dump.age" "$TABBAS_BACKUPS/$1.info"; do
        rclone --config "$TABBAS_ETC/rclone.conf" --retries 3 --log-level ERROR \
            copy --immutable "$file" "$BACKUP_REMOTE" ||
            stop "the backup is on this server, but it could not be copied to $BACKUP_REMOTE."
    done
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
    [[ ${1:-} =~ ^(nightly|manual|release)-[0-9]{8}-[0-9]{6}\.(dump\.age|info)$ && -f $TABBAS_BACKUPS/$1 ]] ||
        stop "there is no such backup."
    cat "$TABBAS_BACKUPS/$1"
}

need_root
umask 077
load_conf
case ${1:-} in
    make) make "${2:-manual}" ;;
    list) list ;;
    send) send "${2:-}" ;;
    *) stop "say make, list or send." ;;
esac
