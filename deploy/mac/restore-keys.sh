#!/bin/bash
# Brings the keys of the old server to a new one that is still empty.  Without them no admin can
# sign in there.
#
#   deploy/mac/restore-keys.sh ubuntu@203.0.113.5          the newest file with keys
#   deploy/mac/restore-keys.sh ubuntu@203.0.113.5 NAME     a certain one
#
# It also brings back a file with keys that a server has lost.  Keys that are there stay.
. "$(dirname "$0")/common.sh"

# "TIME NAME" for each file, the newest last.  The time is the last part of the name.
key_files() {
    local path name
    for path in "$BACKUP_FOLDER"/keys-*.tar.age; do
        name=${path##*/}
        if [[ $name =~ ([0-9]{8}(-[0-9]{6})?)\.tar\.age$ ]]; then printf '%s %s\n' "${BASH_REMATCH[1]}" "$name"; fi
    done | sort
}

need_server restore-keys.sh "${1:-}"
need_age
need_private_key
NAME=${2:-}
if [[ -z $NAME ]]; then
    SERVERS=$(key_files | sed -e 's/^[^ ]* keys-//' -e 's/-*[0-9]\{8\}\(-[0-9]\{6\}\)*\.tar\.age$//' | sort -u | wc -l)
    if ((SERVERS > 1)); then
        key_files | cut -d ' ' -f 2 >&2
        stop "there are keys of more than one server. Say which file: deploy/mac/restore-keys.sh $SERVER NAME"
    fi
    NAME=$(key_files | tail -n 1 | cut -d ' ' -f 2)
fi
[[ -n $NAME ]] || stop "there are no encrypted keys in $BACKUP_FOLDER."
FILE=$BACKUP_FOLDER/$(basename "$NAME" .tar.age).tar.age
[[ -s $FILE ]] || stop "there is no file $FILE."
say "Using $(basename "$FILE")"
age -d -i "$KEY" "$FILE" | on_server sudo tabbas import-keys
