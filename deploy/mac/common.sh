# shellcheck shell=bash
# Helpers for the scripts that run on the Mac.  Sourced, never run.  Works with the bash of macOS.

set -euo pipefail

PROJECT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
BACKUP_FOLDER=${TABBAS_BACKUP_FOLDER:-$HOME/Documents/Tabbas-Backups}
KEEP_DAYS=14            # copies of backups on this Mac, as on the server
SSH=(ssh)
# Another file with SSH settings than ~/.ssh/config, if there is one
if [[ -n ${TABBAS_SSH_CONFIG:-} ]]; then SSH=(ssh -F "$TABBAS_SSH_CONFIG"); fi

say() { printf '%s\n' "$*"; }

stop() {
    printf '\nStopped: %s\n' "$*" >&2
    exit 1
}

# need_server SCRIPT NAME: the first argument of every script, such as ubuntu@203.0.113.5
need_server() {
    SERVER=${2:-}
    [[ -n $SERVER && $SERVER != -* ]] || stop "say which server, for example: deploy/mac/$1 ubuntu@203.0.113.5"
}

# Backups and keys carry the id that a server got at its setup, 8 signs such as 1a2b3c4d.  The
# name in the SSH settings can lead to another server later, and the id cannot.
get_server_id() {
    SERVER_ID=$(on_server sudo tabbas server-id </dev/null) || stop "the server did not say its id. Bring its scripts up to date: section 14 in docs/hosting.md"
    [[ $SERVER_ID =~ ^[0-9a-f]{8}$ ]] || stop "the server did not say its id."
}

# The name of the server as a part of a file name: ubuntu@203.0.113.5 is 203.0.113.5
server_name() { printf '%s' "${SERVER##*@}" | tr -c 'A-Za-z0-9.' '_'; }

# time_before DAYS: that moment as it stands in the names of backups.  The first way of asking
# is the one of Linux.
time_before() {
    local then=$(($(date +%s) - $1 * 86400))
    date -u -d "@$then" +%Y%m%d-%H%M%S 2>/dev/null || date -u -r "$then" +%Y%m%d-%H%M%S
}

on_server() { "${SSH[@]}" "$SERVER" "$@"; }

need_age() { command -v age >/dev/null || stop "age is missing. See step 3.2 in docs/hosting.md"; }

need_private_key() {
    KEY=${TABBAS_KEY:-$HOME/.config/tabbas/backup-key.txt}
    [[ -f $KEY ]] || stop "your private backup key is not in $KEY. If it is somewhere else: TABBAS_KEY=/path/to/key deploy/mac/..."
}

# sha256 of a file, only the number
checksum() { shasum -a 256 "$1" | cut -d ' ' -f 1; }

value_of() { sed -n "s/^$2 //p" "$1"; }

# need_good_copy FILE.dump.age: the file is what the server made
need_good_copy() {
    local info=${1%.dump.age}.info
    [[ -s $1 && -s $info ]] || stop "the backup $1 or its .info file is missing."
    [[ $(checksum "$1") == "$(value_of "$info" sha256)" ]] || stop "$1 is damaged. Get it again with: deploy/mac/fetch-backups.sh"
}

BACKUP_NAME='(nightly|manual|release)-([0-9]{8}-[0-9]{6})(-([0-9a-f]{8}))?'

# accounts_in NAME: how many accounts a backup has, or "unknown"
accounts_in() {
    local info number
    info=$(cat "$BACKUP_FOLDER/$1.info" 2>/dev/null) || info=
    number=$(sed -n 's/^rows users //p' <<<"$info")
    # A new server has no tables at all before its first version
    if [[ $info == *"sha256 "* && $info != *"rows "* ]]; then number=0; fi
    if [[ $number =~ ^[0-9]+$ ]]; then printf '%s' "$number"; else printf 'unknown'; fi
}

# "TIME SERVER ACCOUNTS NAME" for each backup here, the newest first.  Backups from the time
# before there were ids count as those of one server, called "old".
backups_here() {
    local path name
    for path in "$BACKUP_FOLDER"/*.dump.age; do
        name=${path##*/} name=${name%.dump.age}
        [[ $name =~ ^$BACKUP_NAME$ ]] || continue
        printf '%s %s %s %s\n' "${BASH_REMATCH[2]}" "${BASH_REMATCH[4]:-old}" "$(accounts_in "$name")" "$name"
    done | sort -r
}

# The newest one that has accounts in it for sure, or else simply the newest
newest_backup() {
    backups_here | awk '$3 != "0" && $3 != "unknown" && !found { found = $4 } !any { any = $4 } END { print found ? found : any }'
}

# open_backup FILE: the .info file, an empty line and the open copy, for the server.  Nothing
# of it is written to a disk here.
open_backup() {
    cat "${1%.dump.age}.info"
    printf '\n'
    age -d -i "$KEY" "$1"
}
