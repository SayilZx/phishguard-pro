#!/bin/bash
# Brings the keys of the old server to a new one that is still empty.  Without them no admin can
# sign in there.
#
#   deploy/mac/restore-keys.sh ubuntu@203.0.113.5          the newest file with keys
#   deploy/mac/restore-keys.sh ubuntu@203.0.113.5 NAME     a certain one
#
# It also brings back a file with keys that a server has lost.  Keys that are there stay.
. "$(dirname "$0")/common.sh"

# "TIME SERVER NAME" for each file, the newest last.  Names look like
# keys-tabbas-1a2b3c4d-20260131-120000.tar.age, and older ones have no id or only the day.
key_files() {
    local path name when rest
    for path in "$BACKUP_FOLDER"/keys-*.tar.age; do
        name=${path##*/}
        [[ $name =~ ^keys-(.*-)?([0-9]{8}(-[0-9]{6})?)\.tar\.age$ ]] || continue
        rest=${BASH_REMATCH[1]%-} when=${BASH_REMATCH[2]}
        if [[ $rest =~ (^|-)([0-9a-f]{8})$ ]]; then rest=${BASH_REMATCH[2]}; fi
        printf '%s %s %s\n' "$when" "${rest:-unknown}" "$name"
    done | sort
}

# With the time in a form that people read
show_key_files() {
    local when server name
    while read -r when server name; do
        printf '  %s-%s-%s %s UTC   server %s   %s\n' "${when:0:4}" "${when:4:2}" "${when:6:2}" \
            "$([[ -n ${when:9} ]] && printf '%s:%s' "${when:9:2}" "${when:11:2}" || printf '     ')" "$server" "$name"
    done
}

need_server restore-keys.sh "${1:-}"
need_age
need_private_key
NAME=${2:-}
if [[ -z $NAME ]]; then
    FILES=$(key_files)
    if (($(cut -d ' ' -f 2 <<<"$FILES" | sort -u | wc -l) > 1)); then
        show_key_files <<<"$FILES" >&2
        stop "there are keys of more than one server. Take the one of the server that the backup comes from: deploy/mac/restore-keys.sh $SERVER NAME"
    fi
    NAME=$(tail -n 1 <<<"$FILES" | cut -d ' ' -f 3)
fi
[[ -n $NAME ]] || stop "there are no encrypted keys in $BACKUP_FOLDER."
FILE=$BACKUP_FOLDER/$(basename "$NAME" .tar.age).tar.age
[[ -s $FILE ]] || stop "there is no file $FILE."
say "Using $(basename "$FILE")"
age -d -i "$KEY" "$FILE" | on_server sudo tabbas import-keys
