#!/bin/bash
# Proves that a backup on this Mac can be used.  Do it once a month.
#
#   deploy/mac/restore-test.sh ubuntu@203.0.113.5            the newest one
#   deploy/mac/restore-test.sh ubuntu@203.0.113.5 NAME       a certain one
#
# Your private key opens the backup here.  The server gets the open copy through SSH, reads it
# into an empty database, compares every table, and removes that database again.  It never sees
# the key.
. "$(dirname "$0")/common.sh"

need_server restore-test.sh "${1:-}"
need_age
need_private_key
NAME=${2:-$(newest_backup)}
[[ -n $NAME ]] || stop "there are no backups on this Mac yet. Run: deploy/mac/fetch-backups.sh $SERVER"
FILE=$BACKUP_FOLDER/${NAME%.dump.age}.dump.age
need_good_copy "$FILE"
say "Testing $(basename "$FILE") ..."
open_backup "$FILE" | on_server sudo tabbas restore-test
