#!/bin/bash
# Versions of the app on the server.
#
#   release.sh install ID < FILES   a new version, sent by deploy/mac/release.sh
#   release.sh use ID               go to a version that is here already
#   release.sh back                 the same with the version that was in use before
#   release.sh list
#   release.sh refresh              check tables and rights again and restart, for restore.sh
#   release.sh recover              clean up after a change that was cut off, if there was one
#   release.sh models FOLDER < SUMS a new set of model files, sent by deploy/mac/send-models.sh
#
#   /opt/tabbas/releases/ID/app and venv   one version with its packages, never changed later
#   /opt/tabbas/releases/.building-ID      one that is not ready yet
#   /opt/tabbas/current                    points to the version in use
#   /opt/tabbas/shared/models/SET          five model files that were checked together
#   /var/lib/tabbas/versions-in-use        every version that was put into use, the newest last
#
# The version in use keeps running until the new one has answered on a socket of its own.  If
# anything fails before or after the change, the old one is in use at the end.  A connection
# that breaks ends nothing: the change goes on, and "tabbas logs release" shows how it went.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

RELEASES=$TABBAS_OPT/releases
MODELS=$TABBAS_OPT/shared/models
HISTORY=$TABBAS_STATE/versions-in-use
CHANGE=$TABBAS_STATE/unfinished-change  # two lines while a change runs: the old version, the new one
KEEP=3
OLD=            # the version in use before this change
SWITCHED=       # yes once visitors may have noticed something

need_id() { [[ $1 =~ ^[0-9]{8}-[0-9]{6}-[0-9a-f]{7,40}$ ]] || stop "this is not the name of a version."; }

ids() {
    local path
    for path in "$RELEASES"/*; do
        if [[ -d $path ]]; then printf '%s\n' "${path##*/}"; fi
    done
}

# --- Which version was in use when -----------------------------------------------------------
# Not from the names: they come from the clock of the Mac, and a version that is here may be
# one that was refused.

remember() { printf '%s\n' "$1" >>"$HISTORY"; }

# The versions that are still here, the one that was in use last first, each once
in_order() {
    [[ -f $HISTORY ]] || return 0
    awk '{ line[NR] = $0 } END { for (n = NR; n > 0; n--) if (!seen[line[n]]++) print line[n] }' "$HISTORY" |
        while IFS= read -r id; do
            if [[ -n $id && -d $RELEASES/$id ]]; then printf '%s\n' "$id"; fi
        done
}

version_before() { in_order | awk -v current="$(current_release)" '$0 != current && !found { print; found = 1 }'; }

# Never the one in use
remove_version() {
    need_id "$1"
    [[ $1 != "$(current_release)" ]] || stop "the version in use cannot be removed."
    rm -rf "${RELEASES:?}/${1:?}"
}

# Keeps the version in use and the ones that were in use before it, and nothing else
remove_old() {
    local current keep id
    current=$(current_release)
    [[ -n $current ]] || stop "no version is in use, so no older one is removed."
    keep=$(printf '%s\n' "$current"; in_order | awk -v current="$current" -v most="$((KEEP - 1))" '$0 != current && ++n <= most')
    ids | while IFS= read -r id; do
        if grep -qxF "$id" <<<"$keep"; then continue; fi
        remove_version "$id"
        say "Older version removed: $id"
    done
}

# Sets of models that no version uses any more
remove_old_models() {
    local set latest used
    # First the whole list: if it cannot be read, no set may look unused
    used=$(find "$RELEASES" -mindepth 3 -maxdepth 3 -name models -type l -printf '%l\n')
    latest=$(readlink "$MODELS/latest")
    find "$MODELS" -mindepth 1 -maxdepth 1 -type d ! -name '.*' -printf '%f\n' | while IFS= read -r set; do
        [[ $set == "$latest" || ! $set =~ ^[0-9a-f]{16}$ ]] && continue
        if ! grep -xF "$MODELS/$set" >/dev/null <<<"$used"; then
            rm -rf "${MODELS:?}/${set:?}"
        fi
    done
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

# The new version has to show that it works while the old one still answers everybody
try_out() {
    local works=yes
    if ! systemctl start "tabbas-try-web@$1" "tabbas-try-admin@$1" ||
        ! wait_until_well "$1" /run/tabbas-try-web/web.sock /run/tabbas-try-admin/admin.sock; then
        works=no
    fi
    stop_tries
    [[ $works == yes ]] || stop "the new version does not work here. See: sudo tabbas logs try"
}

# --- Changing the version ------------------------------------------------------------------------

# Everything is on the disk before and after: a power cut leaves the old version or the new one,
# never half of one
point_to() {
    sync -f "$RELEASES"
    ln -sfn "$RELEASES/$1" "$TABBAS_OPT/.current.new"
    mv -T "$TABBAS_OPT/.current.new" "$TABBAS_OPT/current"
    sync -f "$TABBAS_OPT"
}

restart_and_wait() {
    systemctl restart tabbas-web tabbas-admin || return 1
    wait_until_well "$1"
}

switch_to() {
    local new=$1
    SWITCHED=yes
    point_to "$new"
    if restart_and_wait "$new"; then return 0; fi
    if [[ -z $OLD || $OLD == "$new" ]]; then stop "the version $new does not answer. See: sudo tabbas logs"; fi
    warn "The version $new did not answer after the change. Going back to $OLD."
    point_to "$OLD"
    give_rights "$OLD"
    restart_and_wait "$OLD" || stop "the version $OLD does not answer either. See: sudo tabbas logs"
    stop "the version $new did not work."
}

# From here on another run knows what to put right if this one is cut off
begin_change() {
    printf '%s\n%s\n' "$OLD" "$1" >"$CHANGE"
    sync "$CHANGE"
}

end_change() {
    remember "$1"
    rm -f "${CHANGE:?}"
    sync -f "$TABBAS_STATE"
}

stop_tries() {
    systemctl stop 'tabbas-try-web@*' 'tabbas-try-admin@*'
    systemctl reset-failed 'tabbas-try-web@*' 'tabbas-try-admin@*' 2>/dev/null || true
}

remove_unfinished() {
    local path
    stop_tries
    for path in "$RELEASES"/.building-*; do
        if [[ -e $path ]]; then rm -rf "${path:?}"; fi
    done
}

clean_up() {
    local status=$? current
    trap - EXIT ERR
    speak_again
    set +e
    if ((status)); then
        remove_unfinished
        current=$(current_release)
        if [[ -n $current && -e $CHANGE ]]; then give_rights "$current"; fi
        if [[ -n ${NEW:-} && $NEW != "$current" && -d $RELEASES/$NEW ]]; then remove_version "$NEW"; fi
        rm -f "${CHANGE:?}"
        if [[ -z $current ]]; then
            say "There is no version in use yet."
        elif [[ -n $SWITCHED ]]; then
            say "The site was away for up to some minutes. The version in use is $current."
        else
            say "Nothing changed for your visitors: $current is still in use."
        fi
    fi
    last_words
    exit "$status"
}

# A change that was killed or lost its power leaves files, services that were only for trying,
# and perhaps the rights of the other version.  This puts it right, with the lock held.
recover() {
    local new='' current used
    remove_unfinished
    [[ -f $CHANGE ]] || return 0
    { IFS= read -r OLD && IFS= read -r new; } <"$CHANGE" || true
    current=$(current_release)
    say "A change to the version ${new:-?} was cut off."
    if [[ -n $current && $current == "$new" && -z $OLD ]]; then
        # The first version of all, so there is none to go back to.  If it does not work it has to
        # go, or it would be in the way of every other one.
        give_rights "$new"
        if restart_and_wait "$new"; then
            end_change "$new"
        else
            systemctl stop tabbas-web tabbas-admin
            rm -f "${TABBAS_OPT:?}/current"
            current=
            say "It does not answer, so it is removed. There is no version in use yet."
        fi
    elif [[ -n $current && $current == "$new" ]]; then
        # It was tried before it got its place.  Now it has to answer, or the old one comes back.
        give_rights "$new"
        switch_to "$new"
        end_change "$new"
    elif [[ -n $current ]]; then
        give_rights "$current"
    fi
    used=$(in_order)
    if [[ -n $new && $new != "$current" && -d $RELEASES/$new ]] && ! grep -xF "$new" >/dev/null <<<"$used"; then
        remove_version "$new"
    fi
    rm -f "${CHANGE:?}"
    if [[ -n $current ]]; then say "The version $current is in use."; fi
}

needs_recovery() {
    [[ -f $CHANGE ]] || compgen -G "$RELEASES/.building-*" >/dev/null ||
        [[ -n $(systemctl list-units --plain --no-legend 'tabbas-try-*') ]]
}

# The tables may be the wrong ones then
need_no_unfinished_restore() {
    [[ ! -s $TABBAS_STATE/unfinished-restore ]] || stop "a restore was cut off. Run first: sudo tabbas setup"
}

start_change() {
    one_at_a_time release
    finish_alone "$TABBAS_STATE/last-release.log"
    trap last_words EXIT
    recover
    OLD=$(current_release)
    # The first time with this list: what is in use now
    if [[ -n $OLD && ! -f $HISTORY ]]; then remember "$OLD"; fi
    trap clean_up EXIT
    trap 'exit 143' TERM INT      # or nothing is cleaned up
}

# --- Commands -----------------------------------------------------------------------------------------

install_version() {
    local id=$1 building=.building-$1
    need_id "$id"
    need_no_unfinished_restore
    start_change
    [[ ! -e $RELEASES/$id ]] || stop "this version is here already. To use it: sudo tabbas use $id"
    step "Files of $id"
    unpack "$building"
    step "Backup of the database"
    "$TABBAS_LIB/backup.sh" make release </dev/null
    step "Model files"
    check_models_of "$building" </dev/null
    step "Packages (a few minutes)"
    install_packages_of "$building"
    step "Tables of the database, and who may do what"
    begin_change "$id"
    update_database "$building"
    give_rights "$building"
    step "Trying the new version next to the old one"
    try_out "$building"
    step "Changing to the new version"
    NEW=$id
    sync -f "$RELEASES"
    mv -T "$RELEASES/$building" "$RELEASES/$id"
    switch_to "$id"
    end_change "$id"
    remove_old
    remove_old_models
    printf '\n'
    say "Done. The version $id is in use."
}

use() {
    local id=$1
    need_id "$id"
    need_no_unfinished_restore
    start_change
    [[ -d $RELEASES/$id/venv ]] || stop "there is no version $id here. See: sudo tabbas versions"
    [[ $id != "$OLD" ]] || stop "this version is in use already."
    # An older version keeps the model files that it came with
    models_fit "$id" "$(basename "$(readlink "$RELEASES/$id/app/models")")" >/dev/null ||
        stop "the model files of the version $id are damaged. The version in use was not changed."
    begin_change "$id"
    give_rights "$id"
    switch_to "$id"
    end_change "$id"
    say "The version $id is in use. The database was not changed back: nothing that people saved is lost."
    if [[ -n $OLD ]]; then say "Another \"sudo tabbas back\" would bring you to $OLD again, and not to a still older one."; fi
}

back() {
    local before
    before=$(version_before)
    [[ -n $before ]] || stop "there is no version here that was in use before."
    use "$before"
}

list() {
    local id current before
    current=$(current_release) before=$(version_before)
    ids | while IFS= read -r id; do
        case $id in
            "$current") say "$id   <- in use" ;;
            "$before") say "$id   <- \"tabbas back\" goes here" ;;
            *) say "$id" ;;
        esac
    done
}

refresh() {
    start_change
    [[ -n $OLD ]] || stop "there is no version here yet."
    update_database "$OLD"
    give_rights "$OLD"
    SWITCHED=yes
    restart_and_wait "$OLD" || stop "the version $OLD does not answer. See: sudo tabbas logs"
    # From here on people save new data, so restore.sh must not go back any more
    rm -f "${TABBAS_STATE:?}/unfinished-restore"
    say "The version $OLD is running."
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

main() {
    catch_errors
    need_root
    load_conf
    case ${1:-} in
        install) install_version "${2:-}" ;;
        use) use "${2:-}" ;;
        back) back ;;
        list) list ;;
        refresh) refresh ;;
        recover) if needs_recovery && lock release; then recover; fi ;;
        models) models "${2:-}" ;;
        *) stop "say install, use, back, list, refresh or models." ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
