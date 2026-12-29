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

newest_backup() { find "$BACKUP_FOLDER" -name '*.dump.age' -exec basename {} \; | sort -t - -k 2 | tail -n 1; }

# open_backup FILE: the .info file, an empty line and the open copy, for the server.  Nothing
# of it is written to a disk here.
open_backup() {
    cat "${1%.dump.age}.info"
    printf '\n'
    age -d -i "$KEY" "$1"
}
