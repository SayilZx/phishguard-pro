#!/bin/bash
# Brings the keys of the old server to a new one that is still empty.  Without them no admin can
# sign in there.
#
#   deploy/mac/restore-keys.sh ubuntu@203.0.113.5
. "$(dirname "$0")/common.sh"

need_server restore-keys.sh "${1:-}"
need_age
need_private_key
FILE=$(find "$BACKUP_FOLDER" -name 'keys-*.tar.age' | sort | tail -n 1)
[[ -n $FILE ]] || stop "there are no encrypted keys in $BACKUP_FOLDER."
say "Using $(basename "$FILE")"
age -d -i "$KEY" "$FILE" | on_server sudo tabbas import-keys
