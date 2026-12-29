#!/bin/bash
# Makes the secret keys of the two sites, once.  Keys that are there are never replaced and
# nothing is ever printed.  Run by setup.sh.
#
#   make-secrets.sh          makes what is missing, on a server without people's data
#   make-secrets.sh anyway   also on one with data: the old keys are lost for good
#
#   shared-keys.env   FLASK_SECRET_KEY, for both sites
#   admin-keys.env    ADMIN_SECRET_KEY and ADMIN_CODE_KEY, for the admin site only
#
# Without the same ADMIN_CODE_KEY no admin can sign in any more, see "tabbas export-keys".
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

# printf and read are parts of bash itself, so no key shows up in the list of processes
new_key() {
    local key
    key=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    [[ $key =~ ^[0-9a-f]{64}$ ]] || stop "no random key could be made."
    printf '%s' "$key"
}

# add_key FILE NAME
add_key() {
    local file=$TABBAS_ETC/$1 name=$2
    if [[ -f $file ]] && grep -q "^$name=." "$file"; then
        return 0
    fi
    {
        if [[ -f $file ]]; then cat "$file"; fi
        printf '%s=%s\n' "$name" "$(new_key)"
    } | put "$file" 600 root:root
}

# Does the database have accounts or admins that belong to the keys of before?
has_people() {
    local table
    for table in admins users; do
        if [[ $(psql_as postgres -d "$TABBAS_DB" -Atc "SELECT to_regclass('public.$table') IS NOT NULL" </dev/null) == t &&
            $(psql_as postgres -d "$TABBAS_DB" -Atc "SELECT EXISTS (SELECT FROM $table)" </dev/null) == t ]]; then return 0; fi
    done
    return 1
}

KEYS=("shared-keys.env FLASK_SECRET_KEY" "admin-keys.env ADMIN_SECRET_KEY" "admin-keys.env ADMIN_CODE_KEY")

lost_keys() {
    local file name
    for name in "${KEYS[@]}"; do
        file=${name% *} name=${name#* }
        grep -q "^$name=." "$TABBAS_ETC/$file" 2>/dev/null || printf '%s\n' "$name"
    done
}

# New keys next to old data would do harm that nobody notices at first
refuse_if_lost() {
    local lost
    lost=$(lost_keys)
    [[ -n $lost ]] && has_people || return 0
    stop "a secret key of this server is lost: ${lost//$'\n'/, }. Nothing was replaced.
Bring it back from your Mac:  deploy/mac/restore-keys.sh
If there is no copy anywhere:  sudo tabbas new-keys"
}

main() {
    local key
    catch_errors
    need_root
    umask 077
    [[ ${1:-} == anyway ]] || refuse_if_lost
    for key in "${KEYS[@]}"; do add_key "${key% *}" "${key#* }"; done
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
