#!/bin/bash
# Puts a backup from this Mac into use on a server: a new one, or after a disaster.
#
#   deploy/mac/restore.sh ubuntu@203.0.113.5 NAME
#   deploy/mac/restore.sh ubuntu@203.0.113.5 NAME --keep-old    if the server has data already
#
# On a new server run deploy/mac/restore-keys.sh first.
. "$(dirname "$0")/common.sh"

need_server restore.sh "${1:-}"
need_age
need_private_key
[[ -n ${2:-} ]] || stop "say which backup. The newest here is: $(newest_backup)"
[[ -z ${3:-} || $3 == --keep-old ]] || stop "the only word that can follow is --keep-old"
FILE=$BACKUP_FOLDER/$(basename "$2" .dump.age).dump.age
need_good_copy "$FILE"
say "This puts the backup of $(value_of "${FILE%.dump.age}.info" made) into use on $SERVER."
say "It has $(accounts_in "$(basename "$FILE" .dump.age)") accounts in it."
say "Everything that people saved after that time will be missing."
read -r -p "Type yes to go on: " answer
[[ $answer == yes ]] || stop "nothing was changed."
open_backup "$FILE" | on_server sudo tabbas restore "${3:-}"
