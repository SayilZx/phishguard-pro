# shellcheck shell=bash
# The settings of the two sites and their services.  Sourced by setup.sh and tabbas.

# What both sites need to know.  The user name for the mail server only counts together with
# its password, because the sites refuse to start with one of the two.
_site_settings() {
    cat <<CONF
FLASK_ENV=production
LOG_TO_FILE=off
SIGN_UP=$SIGN_UP
DB_HOST=/var/run/postgresql
DB_NAME=$TABBAS_DB
DB_USER=$1
RATE_LIMIT_STORAGE_URI=redis+unix:///run/redis-$2/redis.sock?db=0
TRUSTED_PROXY_COUNT=1
SITE_URL=https://$DOMAIN
MAIL_FROM="$MAIL_FROM"
CONTACT_EMAIL=$CONTACT_EMAIL
SMTP_HOST=$SMTP_HOST
SMTP_PORT=$SMTP_PORT
SMTP_SECURITY=$SMTP_SECURITY
CONF
    if [[ -s $TABBAS_ETC/email.env ]]; then printf 'SMTP_USER="%s"\n' "$SMTP_USER"; fi
}

write_settings() {
    _site_settings tabbas-web web | put "$TABBAS_ETC/web-settings.env" 600 root:root
    {
        _site_settings tabbas-admin admin
        printf 'ADMIN_SITE_URL=https://%s:%s\n' "$ADMIN_NAME" "$ADMIN_PORT"
        printf 'ADMIN_TRUSTED_PROXY_COUNT=1\n'
    } | put "$TABBAS_ETC/admin-settings.env" 600 root:root
}

# server_memory [FILE]: what the system has, in MB.  A server sold with 4 GB shows about 3900.
server_memory() { awk '$1 == "MemTotal:" { print int($2 / 1024); found = 1 } END { exit !found }' "${1:-/proc/meminfo}"; }

# web_limit MB: the most that the public site may use on a server with this memory.  It needs about
# 350 MB.  The limit has to be well below what the server has, or it protects nothing.
web_limit() {
    if (($1 < 3000)); then
        echo 750M
    elif (($1 < 5000)); then
        echo 1500M
    else
        echo 2G
    fi
}

# The service file of a site, with the limit for this server in WEB_LIMIT
_site_unit() {
    local unit=$TABBAS_LIB/systemd/tabbas-$1.service
    if [[ $1 == web ]]; then sed "s|^MemoryMax=.*|MemoryMax=$WEB_LIMIT|" "$unit"; else cat "$unit"; fi
}

# The same service for a version that is not in use yet, with a socket of its own
_try_unit() {
    _site_unit "$1" | sed -e '/^\[Install\]/,$d' \
        -e "s|/opt/tabbas/current|/opt/tabbas/releases/%i|g" \
        -e "s|/run/tabbas-$1/|/run/tabbas-try-$1/|" \
        -e "s|^RuntimeDirectory=.*|RuntimeDirectory=tabbas-try-$1|" \
        -e 's|^Restart=.*|Restart=no|' \
        -e 's|^Description=.*|& (trying version %i)|'
}

install_units() {
    local before=${#CHANGES[@]} file memory
    # Before any file is touched, so that a problem here leaves the services as they are
    memory=$(server_memory) || stop "the memory of this server could not be read, so nothing was changed in the services"
    WEB_LIMIT=$(web_limit "$memory")
    for file in "$TABBAS_LIB"/systemd/*.service "$TABBAS_LIB"/systemd/*.timer; do
        case ${file##*/} in
            tabbas-web.service | tabbas-admin.service) ;;
            *) put "/etc/systemd/system/${file##*/}" 644 root:root <"$file" ;;
        esac
    done
    for file in web admin; do
        _site_unit "$file" | put "/etc/systemd/system/tabbas-$file.service" 644 root:root
        _try_unit "$file" | put "/etc/systemd/system/tabbas-try-$file@.service" 644 root:root
    done
    if since "$before"; then systemctl daemon-reload; fi
}

# Restart what runs already.  Before the first release there is nothing to start.
restart_sites() {
    [[ -e $TABBAS_OPT/current ]] || return 0
    systemctl restart tabbas-web tabbas-admin
}

# A wrong setting can keep a site from starting
need_answers() {
    local id
    id=$(current_release)
    [[ -n $id ]] || return 0
    wait_until_well "$id" || stop "the sites do not answer with these settings. See: sudo tabbas logs"
}

set_up_services() {
    local before=${#CHANGES[@]}
    "$TABBAS_LIB/make-secrets.sh" || exit 1      # it has said why
    write_settings
    install_units
    if since "$before"; then
        systemctl reload-or-restart tabbas-egress
        restart_sites
    fi
    systemctl enable --quiet --now tabbas-egress
    systemctl enable --quiet tabbas-web tabbas-admin
}
