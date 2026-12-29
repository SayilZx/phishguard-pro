#!/bin/bash
# Versions of the app on the server.
#
#   release.sh install ID < FILES   a new version, sent by deploy/mac/release.sh
#   release.sh use ID               go to a version that is here already
#   release.sh back                 the same with the version before
#   release.sh list
#   release.sh refresh              check tables and rights again and restart
#   release.sh models FOLDER < SUMS a new set of model files, sent by deploy/mac/send-models.sh
#
#   /opt/tabbas/releases/ID/app and venv   one version with its packages, never changed later
#   /opt/tabbas/current                    points to the version in use
#   /opt/tabbas/shared/models/SET          five model files that were checked together
#
# The version in use keeps running until the new one has answered on a socket of its own.  If
# anything fails before or after the change, the old one is in use at the end.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

RELEASES=$TABBAS_OPT/releases
MODELS=$TABBAS_OPT/shared/models
KEEP=3
NEW=            # a version that is being built, removed again if that fails
GRANTS_OF=      # the version whose rights in the database must come back if the new one fails

ids() { find "$RELEASES" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort; }
need_id() { [[ $1 =~ ^[0-9]{8}-[0-9]{6}-[0-9a-f]{7,40}$ ]] || stop "this is not the name of a version."; }

# Never the one in use
remove_version() {
    need_id "$1"
    [[ $1 != "$(current_release)" ]] || stop "the version in use cannot be removed."
    rm -rf "${RELEASES:?}/${1:?}"
}

# --- Building ------------------------------------------------------------------------------

unpack() {
    local app=$RELEASES/$1/app
    install -d -m 755 "$RELEASES/$1" "$app"
    tar -xz --no-same-owner --no-same-permissions -C "$app"
    [[ -f $app/requirements-server.txt && -f $app/deploy/sql/grants.sql && ! -e $app/.env && ! -e $app/models ]] ||
        stop "the files of the new version did not arrive completely."
}

# Only finished packages whose checksum is in the list, so nothing is built or run here
run_pip() {
    "$RELEASES/$1/venv/bin/pip" install --quiet --cache-dir /var/cache/tabbas-pip --disable-pip-version-check \
        --no-input --timeout 30 --require-hashes --no-deps --only-binary :all: \
        -r "$RELEASES/$1/app/requirements-server.txt"
}

install_packages_of() {
    local folder=$RELEASES/$1
    python3.11 -m venv "$folder/venv"
    # What was downloaded already is kept, so a second try goes on where the first one ended
    run_pip "$1" || { sleep 10; run_pip "$1"; } || { sleep 30; run_pip "$1"; } ||
        stop "the packages could not be downloaded. Try again later."
    # The services cannot write, so the compiled files are made now
    "$folder/venv/bin/python" -m compileall -q "$folder/app" >/dev/null
    chmod -R u=rwX,go=rX "$folder"
}

python_of() { printf '%s' "$RELEASES/$1/venv/bin/python"; }

# models_fit ID SET: the version itself says if these are the files that were approved for it
models_fit() {
    in_app "$1" tabbas-web "" python3.11 scripts/check_models.py --folder "$MODELS/$2"
}

check_models_of() {
    local set
    set=$(readlink "$MODELS/latest") || stop "there are no model files yet. On your Mac run: deploy/mac/send-models.sh"
    models_fit "$1" "$set" ||
        stop "the model files on the server are damaged or do not fit this version. On your Mac run: deploy/mac/send-models.sh"
    ln -s "$MODELS/$set" "$RELEASES/$1/app/models"
}

# --- Database --------------------------------------------------------------------------------

give_rights() { psql_as tabbas-owner -d "$TABBAS_DB" -f - <"$RELEASES/$1/app/deploy/sql/grants.sql"; }

update_database() {
    as tabbas-owner PYTHONDONTWRITEBYTECODE=1 LOG_TO_FILE=off FLASK_ENV=production DB_HOST=/var/run/postgresql \
        DB_NAME="$TABBAS_DB" DB_USER=tabbas-owner "$(python_of "$1")" "$RELEASES/$1/app/scripts/migrate_database.py"
}

# --- Checking ---------------------------------------------------------------------------------

web_is_well() {
    runuser -u tabbas-web -- env -i PATH=/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 LOG_TO_FILE=off \
        "$(python_of "$1")" "$RELEASES/$1/app/scripts/check_health.py" --socket "$2" --host "$DOMAIN" >/dev/null 2>&1
}

# wait_until_well ID WEB-SOCKET ADMIN-SOCKET
wait_until_well() {
    local until=$((SECONDS + 120))
    while ((SECONDS < until)); do
        if [[ -S $2 && -S $3 ]] && web_is_well "$1" "$2" && admin_answers "$3"; then return 0; fi
        sleep 2
    done
    return 1
}

# The new version has to show that it works while the old one still answers everybody
try_out() {
    local works=yes
    if ! systemctl start "tabbas-try-web@$1" "tabbas-try-admin@$1" ||
        ! wait_until_well "$1" /run/tabbas-try-web/web.sock /run/tabbas-try-admin/admin.sock; then
        works=no
    fi
    systemctl stop "tabbas-try-web@$1" "tabbas-try-admin@$1"
    systemctl reset-failed "tabbas-try-web@$1" "tabbas-try-admin@$1" 2>/dev/null || true
    [[ $works == yes ]] || stop "the new version does not work here. See: sudo tabbas logs try"
}

# --- Changing the version ------------------------------------------------------------------------

point_to() {
    ln -sfn "$RELEASES/$1" "$TABBAS_OPT/.current.new"
    mv -T "$TABBAS_OPT/.current.new" "$TABBAS_OPT/current"
}

restart_and_wait() {
    systemctl restart tabbas-web tabbas-admin || return 1
    wait_until_well "$1" /run/tabbas-web/web.sock /run/tabbas-admin/admin.sock
}

switch_to() {
    local new=$1 old=$2
    point_to "$new"
    if restart_and_wait "$new"; then return 0; fi
    if [[ -z $old || $old == "$new" ]]; then stop "the version $new does not answer. See: sudo tabbas logs"; fi
    warn "The version $new did not answer after the change. Going back to $old."
    point_to "$old"
    give_rights "$old"
    restart_and_wait "$old" || stop "the version $old does not answer either. See: sudo tabbas logs"
    stop "the version $new did not work. The one before, $old, is in use again."
}

clean_up() {
    local status=$? current
    trap - EXIT ERR
    set +e
    current=$(current_release)
    if ((status)); then
        if [[ -n $GRANTS_OF && $current == "$GRANTS_OF" ]]; then give_rights "$GRANTS_OF"; fi
        if [[ -n $NEW && $current != "$NEW" ]]; then remove_version "$NEW"; fi
        if [[ -n $current ]]; then say "Nothing changed for your visitors: $current is still in use." >&2; fi
    fi
    exit "$status"
}

# Older versions, and sets of models that no version uses any more
remove_old() {
    local current id set latest
    current=$(current_release)
    { ids | grep -vx "$current" || true; } | head -n "-$((KEEP - 1))" | while IFS= read -r id; do
        remove_version "$id"
        say "Older version removed: $id"
    done
    latest=$(readlink "$MODELS/latest")
    find "$MODELS" -mindepth 1 -maxdepth 1 -type d ! -name '.*' -printf '%f\n' | while IFS= read -r set; do
        [[ $set == "$latest" || ! $set =~ ^[0-9a-f]{16}$ ]] && continue
        if ! find "$RELEASES" -mindepth 3 -maxdepth 3 -name models -type l -printf '%l\n' | grep -x "$MODELS/$set" >/dev/null; then
            rm -rf "${MODELS:?}/${set:?}"
        fi
    done
}

# --- Commands -----------------------------------------------------------------------------------------

install_version() {
    local id=$1 old
    need_id "$id"
    one_at_a_time release
    [[ ! -e $RELEASES/$id ]] || stop "this version is here already. To use it: sudo tabbas use $id"
    old=$(current_release)
    trap clean_up EXIT
    step "Backup of the database"
    "$TABBAS_LIB/backup.sh" make release </dev/null
    NEW=$id
    step "Files of $id"
    unpack "$id"
    step "Model files"
    check_models_of "$id" </dev/null
    step "Packages (a few minutes)"
    install_packages_of "$id"
    step "Tables of the database, and who may do what"
    GRANTS_OF=$old
    update_database "$id"
    give_rights "$id"
    step "Trying the new version next to the old one"
    try_out "$id"
    step "Changing to the new version"
    switch_to "$id" "$old"
    NEW='' GRANTS_OF=''
    remove_old
    printf '\n%s\n' "Done. The version $id is in use."
}

use() {
    local id=$1 old
    need_id "$id"
    one_at_a_time release
    old=$(current_release)
    [[ -d $RELEASES/$id/venv ]] || stop "there is no version $id here. See: sudo tabbas versions"
    [[ $id != "$old" ]] || stop "this version is in use already."
    # An older version keeps the model files that it came with
    models_fit "$id" "$(basename "$(readlink "$RELEASES/$id/app/models")")" >/dev/null ||
        stop "the model files of the version $id are damaged. The version in use was not changed."
    GRANTS_OF=$old
    trap clean_up EXIT
    give_rights "$id"
    switch_to "$id" "$old"
    say "The version $id is in use. The database was not changed back: nothing that people saved is lost."
}

back() {
    local before
    before=$(ids | awk -v current="$(current_release)" '$0 < current' | tail -n 1)
    [[ -n $before ]] || stop "there is no older version here."
    use "$before"
}

list() {
    local id
    ids | while IFS= read -r id; do
        if [[ $id == "$(current_release)" ]]; then say "$id   <- in use"; else say "$id"; fi
    done
}

refresh() {
    local id
    id=$(current_release)
    [[ -n $id ]] || stop "there is no version here yet."
    one_at_a_time release
    update_database "$id"
    give_rights "$id"
    restart_and_wait "$id" || stop "the version $id does not answer. See: sudo tabbas logs"
    say "The version $id is running."
}

remove_unfinished_set() { rm -rf "${UNFINISHED:?}"; }

# Reads "checksum  name" for each file from the input and takes only files that fit
models() {
    local from=$1 sum name set number=0
    one_at_a_time release
    UNFINISHED=$(mktemp -d "$MODELS/.new.XXXXXX")
    trap remove_unfinished_set EXIT
    while read -r sum name; do
        [[ $sum =~ ^[0-9a-f]{64}$ && $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || stop "the list of model files cannot be read."
        [[ -f $from/$name && ! -L $from/$name ]] || stop "the model file $name did not arrive."
        install -m 644 -o root -g root "$from/$name" "$UNFINISHED/$name"
        printf '%s  %s\n' "$sum" "$name" >>"$UNFINISHED/.sums"
        number=$((number + 1))
    done
    ((number == 5)) || stop "there must be 5 model files, not $number."
    (cd "$UNFINISHED" && sha256sum --quiet --check .sums) || stop "a model file was damaged on the way. Run it again."
    set=$(sort "$UNFINISHED/.sums" | sha256sum | cut -c1-16)
    rm "${UNFINISHED:?}/.sums"
    chmod 755 "$UNFINISHED"
    if [[ -d $MODELS/$set ]]; then
        # The same files again: put them in one by one, in case one of them was damaged since
        for name in "$UNFINISHED"/*; do
            cmp -s "$name" "$MODELS/$set/${name##*/}" || mv -f "$name" "$MODELS/$set/${name##*/}"
        done
    else
        cp -a "$UNFINISHED" "$MODELS/$set"
    fi
    ln -sfn "$set" "$MODELS/latest"
    say "The 5 model files are on the server. The next version will use them."
}

need_root
load_conf
case ${1:-} in
    install) install_version "${2:-}" ;;
    use) use "${2:-}" ;;
    back) back ;;
    list) list ;;
    refresh) refresh ;;
    models) models "${2:-}" ;;
    *) stop "say install, use, back, list, refresh or models." ;;
esac
