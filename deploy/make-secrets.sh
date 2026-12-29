#!/bin/bash
# Makes the secret keys of the two sites, once.  Keys that are there are never replaced and
# nothing is ever printed.  Run by setup.sh.
#
#   shared-keys.env   FLASK_SECRET_KEY, for both sites
#   admin-keys.env    ADMIN_SECRET_KEY and ADMIN_CODE_KEY, for the admin site only
#
# Without the same ADMIN_CODE_KEY no admin can sign in any more, see "tabbas export-keys".
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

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

need_root
umask 077
add_key shared-keys.env FLASK_SECRET_KEY
add_key admin-keys.env ADMIN_SECRET_KEY
add_key admin-keys.env ADMIN_CODE_KEY
