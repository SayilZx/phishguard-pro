#!/bin/bash
# The CERT Polska Warning List on this server.  For the owner:  sudo tabbas cert-list ...
#
#   cert-list.sh start    sets up the download every 5 minutes.  Visitors see nothing of it.
#   cert-list.sh on       the public site uses the list
#   cert-list.sh off      it does not, and the downloads stop
#   cert-list.sh status
#   cert-list.sh review   look at a list that was refused because too much changed
#   cert-list.sh remove   takes away everything that start made
#   cert-list.sh check    for watch.sh: what is wrong, and nothing if all is well
#
# The job is a user of its own that reaches neither the database nor the keys, and that may only
# connect to https addresses outside, see egress.sh.  Nothing here prints a name from the list
# except entries that are held back.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"
# shellcheck source=deploy/parts/users.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/parts/users.sh"
# shellcheck source=deploy/parts/services.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/parts/services.sh"
# shellcheck source=deploy/parts/cert.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/parts/cert.sh"

APP=$TABBAS_OPT/current

# list_tool COMMAND: as the user of the job, who can't read anything of the two sites
list_tool() {
    as "$CERT_USER" PYTHONDONTWRITEBYTECODE=1 LOG_TO_FILE=off "$APP/venv/bin/python" "$APP/app/scripts/cert_list.py" "$1" "$CERT_FOLDER"
}

version_has_it() { [[ -f $APP/app/scripts/cert_download.py && -f $APP/app/scripts/cert_list.py ]]; }
need_version() { version_has_it || stop "the version of the app in use has no CERT list, or there is none yet. On your Mac run: deploy/mac/release.sh"; }
need_start() { cert_is_here || stop "the download is not set up. Run first: sudo tabbas cert-list start"; }

start() {
    need_version
    put_cert_parts
    say "The first download runs now ..."
    systemctl start tabbas-cert.service || warn "The download did not work. See: sudo tabbas logs cert"
    systemctl enable --quiet --now tabbas-cert.timer
    list_tool status || true
    if list_tool usable; then
        say "From now on it is checked every 5 minutes. Visitors see nothing of it yet."
        if [[ ! -e $CERT_SWITCH ]]; then say "To use it on the public site: sudo tabbas cert-list on"; fi
    else
        say "There is no usable list yet. It is tried again every 5 minutes. See: sudo tabbas cert-list status"
    fi
}

use_switch() {
    systemctl restart tabbas-web
    need_answers
}

on() {
    need_version
    need_start
    is_running tabbas-cert.timer || stop "the downloads are stopped. Run first: sudo tabbas cert-list start"
    list_tool usable || stop "nothing was changed, because there is no list that can be used. See: sudo tabbas cert-list status"
    if [[ -e $CERT_SWITCH ]]; then
        say "The public site uses the list already."
        return 0
    fi
    printf 'CERT_WARNING_LIST=on\nCERT_WARNING_LIST_FOLDER=%s\n' "$CERT_FOLDER" | put "$CERT_SWITCH" 600 root:root >/dev/null
    # In a shell of its own: a site that does not answer must not end this before the switch is back
    if ! (use_switch); then
        rm -f "${CERT_SWITCH:?}"
        use_switch
        stop "the public site did not answer with the list, so it is off again."
    fi
    say "The public site uses the list from now on. It shows there within a minute."
}

off() {
    local was_on=
    if [[ -e $CERT_SWITCH ]]; then was_on=yes; fi
    rm -f "${CERT_SWITCH:?}"
    if cert_is_here; then
        systemctl disable --quiet --now tabbas-cert.timer
        systemctl stop tabbas-cert.service
    fi
    if [[ -n $was_on ]]; then use_switch; fi
    say "The public site does not use the list, and nothing is downloaded. To begin again: sudo tabbas cert-list start"
}

status() {
    say "Public site: $([[ -e $CERT_SWITCH ]] && echo "uses the list" || echo "does not use the list")"
    if ! cert_is_here; then
        say "Downloads:   not set up. Run: sudo tabbas cert-list start"
        return 0
    fi
    say "Downloads:   $(is_running tabbas-cert.timer && echo "every 5 minutes" || echo "stopped")"
    if version_has_it; then list_tool status; else say "The version of the app in use has no CERT list."; fi
}

start_timer_again() { systemctl start tabbas-cert.timer; }

review() {
    need_version
    need_start
    [[ -t 0 ]] || stop "run this in a Terminal window."
    # While somebody reads, no other list may take the place of this one.  A closed window ends the pause too.
    if is_running tabbas-cert.timer; then
        trap start_timer_again EXIT
        trap 'exit 1' HUP INT TERM
        systemctl stop tabbas-cert.timer tabbas-cert.service
    fi
    list_tool review
}

remove() {
    off >/dev/null
    rm -f "${CERT_TIMER:?}" /etc/systemd/system/tabbas-cert.service
    systemctl daemon-reload
    systemctl reset-failed tabbas-cert.service 2>/dev/null || true
    if id -u "$CERT_USER" >/dev/null 2>&1; then
        "$TABBAS_LIB/egress.sh" forget "$CERT_USER"
        userdel "$CERT_USER"
    fi
    rm -rf "${CERT_FOLDER:?}"
    say "The download, its user and its copy of the list are gone."
}

# What the age of the copy says counts, and not one download that did not work
check() {
    if [[ -e $CERT_SWITCH ]] && ! cert_is_here; then
        say "The public site should use the CERT list, but its download is not set up. Run: sudo tabbas cert-list start"
        return 0
    fi
    cert_is_here || return 0
    if [[ ! -e $CERT_SWITCH ]] && ! systemctl is-enabled --quiet tabbas-cert.timer; then return 0; fi
    is_running tabbas-cert.timer || printf 'The download of the CERT list is stopped. Run: sudo tabbas cert-list start '
    if ! version_has_it; then
        say "The version of the app in use has no CERT list. Use a newer one, or run: sudo tabbas cert-list off"
        return 0
    fi
    list_tool check
}

main() {
    catch_errors
    need_root
    load_conf
    case ${1:-} in
        start | on | off | review | remove)
            one_at_a_time release       # the version of the app must not change meanwhile
            CURRENT_STEP="cert-list $1"
            "$1"
            ;;
        status) status ;;
        check) check ;;
        *) stop "say start, on, off, status, review or remove." ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
