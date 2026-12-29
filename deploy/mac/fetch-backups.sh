#!/bin/bash
# Copies the backups that are not here yet from the server to this Mac, and the encrypted keys.
#
#   deploy/mac/fetch-backups.sh ubuntu@203.0.113.5
#
# They stay encrypted.  Backups that are older than 14 days are removed from the folder on this
# Mac, because the privacy page says so.  The newest one always stays, and so do all files with
# keys: they are small, and without the right one no admin can sign in.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

# fetch NAME: complete or not at all
fetch() {
    on_server sudo tabbas send-backup "$1" </dev/null >"$BACKUP_FOLDER/.$1.part"
    mv "$BACKUP_FOLDER/.$1.part" "$BACKUP_FOLDER/$1"
}

# Names of backups here that are too old, but never the newest one.  Only files that this script
# has made can match.
too_old() {
    local path name
    for path in "$BACKUP_FOLDER"/*.dump.age; do
        name=${path##*/} name=${name%.dump.age}
        if [[ $name =~ ^(nightly|manual|release)-([0-9]{8}-[0-9]{6})$ ]]; then printf '%s %s\n' "${BASH_REMATCH[2]}" "$name"; fi
    done | sort -r | awk -v limit="$(time_before "$KEEP_DAYS")" 'NR > 1 && $1 < limit { print $2 }'
}

remove_old() {
    local name
    too_old | while IFS= read -r name; do
        rm -f "${BACKUP_FOLDER:?}/${name:?}.dump.age" "${BACKUP_FOLDER:?}/${name:?}.info"
        say "Older than $KEEP_DAYS days, removed from this Mac: $name"
    done
}

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return 0; fi

need_server fetch-backups.sh "${1:-}"
umask 077
mkdir -p "$BACKUP_FOLDER"
chmod 700 "$BACKUP_FOLDER"
NAMES=$(on_server sudo tabbas backups </dev/null | cut -d ' ' -f 1)
[[ -n $NAMES ]] || stop "there are no backups on the server yet."
for name in $NAMES; do
    [[ $name =~ ^[a-z]+-[0-9]+-[0-9]+$ ]] || stop "the list of backups cannot be read."
    [[ -s $BACKUP_FOLDER/$name.dump.age && -s $BACKUP_FOLDER/$name.info ]] && continue
    fetch "$name.info"
    fetch "$name.dump.age"
    need_good_copy "$BACKUP_FOLDER/$name.dump.age"
    say "Copied and checked: $name"
done

on_server sudo tabbas export-keys </dev/null >"$BACKUP_FOLDER/.keys.part"
[[ $(head -c 21 "$BACKUP_FOLDER/.keys.part") == age-encryption.org/v1 ]] || stop "the encrypted keys did not arrive."
KEYS=$BACKUP_FOLDER/keys-$(server_name)-$(date -u +%Y%m%d-%H%M%S).tar.age
mv -n "$BACKUP_FOLDER/.keys.part" "$KEYS"
[[ ! -e $BACKUP_FOLDER/.keys.part ]] || stop "there is a file $KEYS already. Run it again."
say "The encrypted keys of the server are here too."
remove_old
say "Everything is in $BACKUP_FOLDER"
