#!/bin/bash
# Copies the backups that are not here yet from the server to this Mac, and the encrypted keys.
#
#   deploy/mac/fetch-backups.sh ubuntu@203.0.113.5
#
# They stay encrypted.  Backups that are older than 14 days are removed from the folder on this
# Mac, because the privacy page says so.  Of each server the newest one always stays, and the
# newest one with accounts in it: after a disaster the backups of an empty server are newer than
# the ones that you need.  Files with keys all stay.  They are small, and without the right one
# no admin can sign in.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

# fetch NAME: both files, complete and checked, or none
fetch() {
    local part=$BACKUP_FOLDER/.new
    on_server sudo tabbas send-backup "$1.info" </dev/null >"$part.info"
    on_server sudo tabbas send-backup "$1.dump.age" </dev/null >"$part.dump.age"
    need_good_copy "$part.dump.age"
    mv "$part.info" "$BACKUP_FOLDER/$1.info"
    mv "$part.dump.age" "$BACKUP_FOLDER/$1.dump.age"
}

# "remove NAME" or "keep NAME" for each backup that is too old.  One whose .info file does not
# say how many accounts it has is never removed.
sort_out() {
    backups_here | awk -v limit="$1" '
        {
            newest = !($2 in seen); seen[$2] = 1
            if ($3 != "0" && $3 != "unknown" && !($2 in people)) { newest = 1; people[$2] = 1 }
            if ($1 < limit) print (newest || $3 == "unknown" ? "keep" : "remove"), $4
        }'
}

remove_old() {
    local limit list what name
    limit=$(time_before "$KEEP_DAYS")
    [[ $limit =~ ^[0-9]{8}-[0-9]{6}$ ]] || stop "the date of this Mac cannot be read. Nothing was removed."
    list=$(sort_out "$limit")
    [[ -n $list ]] || return 0
    while read -r what name; do
        if [[ $what == remove ]]; then
            rm -f "${BACKUP_FOLDER:?}/${name:?}.dump.age" "${BACKUP_FOLDER:?}/${name:?}.info"
            say "Older than $KEEP_DAYS days, removed from this Mac: $name"
        else
            say "Older than $KEEP_DAYS days and still here, because it may be the last good one of its server: $name"
            say "   When you are sure that you do not need it, put its two files into the Trash yourself."
        fi
    done <<<"$list"
}

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return 0; fi

need_server fetch-backups.sh "${1:-}"
umask 077
mkdir -p "$BACKUP_FOLDER"
chmod 700 "$BACKUP_FOLDER"
get_server_id
NAMES=$(on_server sudo tabbas backups </dev/null | cut -d ' ' -f 1)
[[ -n $NAMES ]] || stop "there are no backups on the server yet."
for name in $NAMES; do
    [[ $name =~ ^$BACKUP_NAME$ ]] || stop "the list of backups cannot be read."
    [[ -s $BACKUP_FOLDER/$name.dump.age && -s $BACKUP_FOLDER/$name.info ]] && continue
    fetch "$name"
    say "Copied and checked: $name"
done

on_server sudo tabbas export-keys </dev/null >"$BACKUP_FOLDER/.keys.part"
[[ $(head -c 21 "$BACKUP_FOLDER/.keys.part") == age-encryption.org/v1 ]] || stop "the encrypted keys did not arrive."
KEYS=$BACKUP_FOLDER/keys-$(server_name)-$SERVER_ID-$(date -u +%Y%m%d-%H%M%S).tar.age
mv -n "$BACKUP_FOLDER/.keys.part" "$KEYS"
[[ ! -e $BACKUP_FOLDER/.keys.part ]] || stop "there is a file $KEYS already. Run it again."
say "The encrypted keys of the server are here too."
remove_old
say "Everything is in $BACKUP_FOLDER"
