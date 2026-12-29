# shellcheck shell=bash
# Users of the system and the folders.  Sourced by setup.sh.
#
#   tabbas-web     runs the public site
#   tabbas-admin   runs the admin site
#   tabbas-owner   owns the tables, changes them in an update and reads them for a backup
#
# Nobody can log in as one of them.  Only Caddy is in the groups of the two sites, so only
# Caddy can open their sockets.

system_user() {
    id -u "$1" >/dev/null 2>&1 && return 0
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$1"
    changed "user $1"
}

system_group() {
    getent group "$1" >/dev/null && return 0
    groupadd --system "$1"
    changed "group $1"
}

in_group() {
    id -nG "$1" | tr ' ' '\n' | grep -qx "$2" && return 0
    usermod -aG "$2" "$1"
    changed "user $1 is in the group $2"
}

set_up_users() {
    local before=${#CHANGES[@]}
    system_user tabbas-web
    system_user tabbas-admin
    system_user tabbas-owner
    in_group caddy tabbas-web
    in_group caddy tabbas-admin
    # A running program keeps the groups that it was started with
    if since "$before"; then systemctl try-restart caddy; fi
    system_group redis-web
    system_group redis-admin

    folder "$TABBAS_ETC" 700 root:root
    server_id >/dev/null
    folder "$TABBAS_STATE" 700 root:root
    folder "$TABBAS_BACKUPS" 700 root:root
    folder "$TABBAS_OPT" 755 root:root
    folder "$TABBAS_OPT/releases" 755 root:root
    folder "$TABBAS_OPT/shared" 755 root:root
    folder "$TABBAS_OPT/shared/models" 755 root:root
}
