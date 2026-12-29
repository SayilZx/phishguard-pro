#!/bin/bash
# The secret keys of the two sites.  They are made once, no key that works is ever replaced, and
# nothing is ever printed.
#
#   make-secrets.sh          makes what is missing, on a server without people's data (setup.sh)
#   make-secrets.sh anyway   also on one with data: the old keys are lost for good (tabbas new-keys)
#   make-secrets.sh lost     which ones are missing: "FILE NAME" in each line
#   make-secrets.sh import   reads the open keys of an old server from the Mac (tabbas import-keys)
#
#   shared-keys.env   FLASK_SECRET_KEY, for both sites
#   admin-keys.env    ADMIN_SECRET_KEY and ADMIN_CODE_KEY, for the admin site only
#
# Without the same ADMIN_CODE_KEY no admin can sign in any more, see "tabbas export-keys".
# Before a file is replaced, a copy of it stays next to it as FILE.before-DATE-TIME.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

# printf and read are parts of bash itself, so no key shows up in the list of processes
new_key() {
    local key
    key=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    [[ $key =~ ^[0-9a-f]{64}$ ]] || stop "no random key could be made."
    printf '%s' "$key"
}

KEY_FILES=(shared-keys.env admin-keys.env email.env rclone.conf watch.env)

# has_key FILE NAME: yes or no.  A file that cannot be read is not a file without the key.
has_key() {
    local text
    [[ -e $1 ]] || return 1
    text=$(cat "$1") || stop "$1 cannot be read. Nothing was changed."
    grep "^$2=." >/dev/null <<<"$text"
}

# With the same rights, so only for root
keep_copy() {
    local copy
    [[ -s $1 ]] || return 0
    copy=$1.before-$(date -u +%Y%m%d-%H%M%S)
    cp -p "$1" "$copy"
    say "The file of before is kept as $copy"
}

# add_key FILE NAME
add_key() {
    local file=$TABBAS_ETC/$1 name=$2 key old=''
    if has_key "$file" "$name"; then return 0; fi
    # Both first, so that nothing half is ever written.  What is in the file stays in it.
    key=$(new_key)
    if [[ -s $file ]]; then old=$(cat "$file")$'\n'; fi
    printf '%s%s=%s\n' "$old" "$name" "$key" | put "$file" 600 root:root
}

# table_has_rows NAME: no, too, if there is no such table yet
table_has_rows() {
    database_says "$TABBAS_DB" "SELECT to_regclass('public.$1') IS NOT NULL" &&
        database_says "$TABBAS_DB" "SELECT EXISTS (SELECT FROM $1)"
}

# Does the database have accounts or admins that belong to the keys of before?
has_people() { table_has_rows admins || table_has_rows users; }

KEYS=("shared-keys.env FLASK_SECRET_KEY" "admin-keys.env ADMIN_SECRET_KEY" "admin-keys.env ADMIN_CODE_KEY")

lost_keys() {
    local key
    for key in "${KEYS[@]}"; do
        if ! has_key "$TABBAS_ETC/${key% *}" "${key#* }"; then printf '%s\n' "$key"; fi
    done
}

# New keys next to old data would do harm that nobody notices at first
refuse_if_lost() {
    local lost
    lost=$(lost_keys)
    if [[ -z $lost ]] || ! has_people; then return 0; fi
    stop "secret keys of this server are lost: $(cut -d ' ' -f 2 <<<"$lost" | paste -sd ' ' -). Nothing was replaced.
Bring them back from your Mac:  deploy/mac/restore-keys.sh
If there is no copy anywhere:  sudo tabbas new-keys"
}

remove_work() { rm -rf "${WORK:?}"; }

# For a new server, before the backup is read, or for one that lost a file with keys.  Keys that
# belong to people's data and are complete are never replaced.
import() {
    local file lost has_data=
    [[ ! -t 0 ]] || stop "run this from your Mac: deploy/mac/restore-keys.sh"
    lost=$(lost_keys)
    if has_tables "$TABBAS_DB"; then has_data=yes; fi
    if [[ -n $has_data && -z $lost ]]; then
        stop "this server has data already, which belongs to the keys that are here. Nothing was changed."
    fi
    run_folder
    # /run is in memory, so the open keys are not on the disk before they are in their place
    WORK=$(mktemp -d "$TABBAS_RUN/keys.XXXXXX")
    trap remove_work EXIT
    tar -x --no-same-owner --no-same-permissions -C "$WORK"
    for file in "${KEYS[@]}"; do
        [[ -f $WORK/${file% *} && ! -L $WORK/${file% *} ]] && has_key "$WORK/${file% *}" "${file#* }" ||
            stop "these are not the complete keys of Tabbas. Nothing was changed."
    done
    for file in "${KEY_FILES[@]}"; do
        [[ -f $WORK/$file && ! -L $WORK/$file ]] || continue
        if [[ -n $has_data && -s $TABBAS_ETC/$file && $lost != *"$file "* ]]; then continue; fi
        if cmp -s "$WORK/$file" "$TABBAS_ETC/$file"; then continue; fi
        keep_copy "$TABBAS_ETC/$file"
        put "$TABBAS_ETC/$file" 600 root:root <"$WORK/$file"
    done
}

main() {
    local key
    catch_errors
    need_root
    umask 077
    case ${1:-} in
        '') refuse_if_lost ;;
        anyway) ;;
        lost) lost_keys; return 0 ;;
        import) import; return 0 ;;
        *) stop "say anyway, lost, import, or nothing." ;;
    esac
    for key in "${KEYS[@]}"; do add_key "${key% *}" "${key#* }"; done
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
