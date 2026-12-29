#!/bin/bash
# Copies the backups that are not here yet from the server to this Mac, and the encrypted keys.
#
#   deploy/mac/fetch-backups.sh ubuntu@203.0.113.5
#
# They stay encrypted.  Nothing is deleted here, so look into the folder now and then.
. "$(dirname "$0")/common.sh"

# fetch NAME: complete or not at all
fetch() {
    on_server sudo tabbas send-backup "$1" </dev/null >"$BACKUP_FOLDER/.$1.part"
    mv "$BACKUP_FOLDER/.$1.part" "$BACKUP_FOLDER/$1"
}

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
mv "$BACKUP_FOLDER/.keys.part" "$BACKUP_FOLDER/keys-$(date +%Y%m%d).tar.age"
say "The encrypted keys of the server are here too."
say "Everything is in $BACKUP_FOLDER"
