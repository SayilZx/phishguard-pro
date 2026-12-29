#!/bin/bash
# Sets up a server with Ubuntu 24.04 for Tabbas, or brings one up to date.
#
#   sudo bash setup.sh
#
# It is safe to run again at any time: what is right already stays as it is.  It stops at the
# first problem and says in which step.  It never asks for a password and never shows a secret.
# The settings are in /etc/tabbas/server.conf.  docs/hosting.md explains every step.
HERE=$(dirname "$(readlink -f "$0")")
# shellcheck source=deploy/common.sh
. "$HERE/common.sh"
catch_errors

first_settings() {
    [[ -f $TABBAS_CONF ]] && return 0
    install -d -m 700 "$TABBAS_ETC"
    install -m 600 "$HERE/server.conf.example" "$TABBAS_CONF"
    say "Your settings file is ready. Fill it in now:"
    say "    sudo nano $TABBAS_CONF"
    say "Then run this again."
    exit 0
}

# From now on the server uses its own copy, so nobody but root can change what root runs
copy_scripts() {
    [[ $HERE == "$TABBAS_LIB" ]] && return 0
    local file name mode
    while IFS= read -r file; do
        name=${file#"$HERE"/} mode=644
        [[ $name == *.sh || $name == tabbas ]] && mode=755
        folder "$(dirname "$TABBAS_LIB/$name")" 755 root:root
        put "$TABBAS_LIB/$name" "$mode" root:root <"$file"
    done < <(find "$HERE" -type f ! -path '*/mac/*' ! -name 'gunicorn_*' ! -name '.*' | sort)
    if [[ -f $TABBAS_LIB/tabbas ]]; then put /usr/local/sbin/tabbas 755 root:root <"$TABBAS_LIB/tabbas"; fi
}

load_parts() {
    local part
    for part in "$TABBAS_LIB"/parts/*.sh; do
        # shellcheck source=/dev/null
        . "$part"
    done
}

name_open_questions() {
    local what
    for what in ssh firewall; do
        [[ -e $TABBAS_STATE/unconfirmed-$what ]] || continue
        cat <<TEXT

IMPORTANT: the new $what settings hold for 10 minutes only, in case they lock you out.
  1. Leave this window open.
  2. Open a second Terminal window and connect to the server again.
  3. There, run:   sudo tabbas keep-$what
TEXT
    done
}

need_root
first_settings
load_conf
[[ $DOMAIN != *.example.com ]] || stop "$TABBAS_CONF still has the settings of the example. Fill it in: sudo nano $TABBAS_CONF"
one_at_a_time setup
TABBAS_CHANGE_LIST=$(mktemp)
export TABBAS_CHANGE_LIST
trap 'rm -f "${TABBAS_CHANGE_LIST:?}"' EXIT

step "Copying the scripts to $TABBAS_LIB"
copy_scripts
load_parts
step "Programs and automatic updates (a few minutes the first time)"
set_up_packages
step "Users and folders"
set_up_users
step "Logs: 14 days in the journal"
set_up_logs
step "Database: only on this server, no passwords"
set_up_database
step "Redis: counts tries and checks"
set_up_redis
step "The two sites: settings, keys and services"
set_up_services
step "Caddy: https, and the way to the admin site"
set_up_caddy
step "Backups every night, checks every 15 minutes"
set_up_timers
step "Firewall: only SSH, http and https from outside"
"$TABBAS_LIB/firewall.sh"
step "SSH: only with a key, never as root"
set_up_ssh

CURRENT_STEP="the end"
printf '\n'
number=$(wc -l <"$TABBAS_CHANGE_LIST")
if ((number)); then
    say "Done. Set up or changed: $number"
else
    say "Done. Everything was right already, nothing was changed."
fi
name_open_questions
