#!/bin/bash
# Looks after the server.
#
#   watch.sh report   every 15 minutes, by a timer: saves the result and tells healthchecks.io
#   watch.sh show     the same checks, for "sudo tabbas status"
#
# healthchecks.io gets one short message every 15 minutes: that all is well, or the names of the
# checks that failed, such as "disk backup".  Nothing else leaves the server.  If no message
# arrives any more, because the server is down, it writes to the owner too.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

DISK_FULL=85            # percent
BACKUP_AGE=26           # hours
CERTIFICATE_DAYS=14     # Caddy renews it about 30 days before its end
ADMIN_CERTIFICATE_DAYS=30
RESTART_HOURS=48        # an automatic restart comes at 04:30

# Each check says what is wrong, and nothing if all is well

check_disk() {
    df -P / "$TABBAS_BACKUPS" /var/lib/postgresql | awk -v full="$DISK_FULL" \
        'NR > 1 && $5 + 0 > full && !seen[$6]++ { printf "The disk is %s full (%s). ", $5, $6 }'
}

check_memory() {
    awk '/^MemTotal/ { all = $2 } /^MemAvailable/ { free = $2 }
         END { if (free * 100 < all * 8) print "Less than 8% of the memory is free." }' /proc/meminfo
}

check_backup() {
    local newest hours
    newest=$(find "$TABBAS_BACKUPS" -maxdepth 1 -name '*.dump.age' -printf '%T@\n' | sort -n | tail -n 1)
    if [[ -z $newest ]]; then
        say "There is no backup yet."
        return 0
    fi
    hours=$((($(date +%s) - ${newest%.*}) / 3600))
    if ((hours >= BACKUP_AGE)); then say "The newest backup is $hours hours old."; fi
}

check_upload() {
    [[ -n $BACKUP_REMOTE ]] || return 0
    local last
    last=$(cat "$TABBAS_STATE/last-upload" 2>/dev/null || echo 0)
    if ((($(date +%s) - last) / 3600 >= BACKUP_AGE)); then say "No backup was copied to the second place lately."; fi
}

check_services() {
    local unit
    for unit in caddy postgresql@16-main redis-server@web redis-server@admin tabbas-egress tabbas-web tabbas-admin \
        tabbas-backup.timer unattended-upgrades; do
        is_running "$unit" || printf '%s is not running. ' "$unit"
    done
    systemctl list-units --failed --plain --no-legend | awk '{ printf "%s has failed. ", $1 }'
}

check_public-site() {
    curl -fsS -m 20 -o /dev/null --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/" 2>/dev/null ||
        printf 'The public site does not open. '
    # The version itself says if it checks links with everything that was approved
    local python=$TABBAS_OPT/current/venv/bin/python
    runuser -u tabbas-web -- env -i PATH=/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 LOG_TO_FILE=off \
        "$python" "$TABBAS_OPT/current/app/scripts/check_health.py" --socket /run/tabbas-web/web.sock --host "$DOMAIN" \
        >/dev/null 2>&1 || printf 'The public site does not check links as it should. '
}

check_admin-site() {
    admin_answers /run/tabbas-admin/admin.sock || say "The admin site does not answer."
}

# end_of_certificate FILE DAYS WORDS
_ends_soon() {
    openssl x509 -noout -checkend "$(($2 * 86400))" <<<"$1" >/dev/null 2>&1 && return 0
    say "$3 ends on $(openssl x509 -noout -enddate <<<"$1" 2>/dev/null | cut -d= -f2)."
}

check_certificate() {
    local found days=$CERTIFICATE_DAYS
    # The certificates of a test machine only live for some hours
    if [[ $DOMAIN_TLS == internal ]]; then days=0; fi
    found=$(openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" </dev/null 2>/dev/null | openssl x509 2>/dev/null) || true
    if [[ -z $found ]]; then
        say "The public site has no certificate."
        return 0
    fi
    _ends_soon "$found" "$days" "The certificate of the public site"
}

check_admin-certificate() {
    _ends_soon "$(cat /etc/caddy/admin-site/certificate.pem)" "$ADMIN_CERTIFICATE_DAYS" "The certificate of the admin site" |
        sed 's|$| Run: sudo tabbas new-admin-certificate|'
}

check_firewall() {
    local command
    for command in iptables ip6tables; do
        "$command" -w 10 -S INPUT | grep -E '^-A INPUT -j (REJECT|DROP)|^-P INPUT DROP' >/dev/null ||
            printf 'The firewall (%s) lets everything in. Run: sudo tabbas setup ' "$command"
    done
}

check_restart() {
    [[ -e /run/reboot-required ]] || return 0
    if ((($(date +%s) - $(stat -c %Y /run/reboot-required)) / 3600 >= RESTART_HOURS)); then
        say "Updates have been waiting for a restart for 2 days. Run: sudo reboot"
    fi
}

CHECKS=(disk memory backup upload services public-site admin-site certificate admin-certificate firewall restart)

# Every check runs, also after one that failed.  A check that breaks is a problem too.
run_checks() {
    local name words
    for name in "${CHECKS[@]}"; do
        if ! words=$( (trap - ERR; "check_$name") 2>/dev/null); then words="${words:-}This check could not be done."; fi
        if [[ -n $words ]]; then
            printf 'PROBLEM %s: %s\n' "$name" "$words"
        else
            printf 'ok      %s\n' "$name"
        fi
    done
}

# The address is a secret: whoever has it could say that all is well.  So it goes to curl
# through its input and not in the command line.
tell() {
    local address='' ending=$1 words=$2
    if [[ -s $TABBAS_ETC/watch.env ]]; then address=$(sed -n 's/^PING_URL=//p' "$TABBAS_ETC/watch.env"); fi
    [[ -n $address ]] || return 0
    printf 'url = "%s%s"\n' "$address" "$ending" |
        curl -fsS -m 20 --retry 3 -o /dev/null -K - --data-raw "$words" 2>/dev/null ||
        warn "The message to the watch address did not get through."
}

report() {
    local failed
    run_checks >"$TABBAS_STATE/.status.new"
    mv "$TABBAS_STATE/.status.new" "$TABBAS_STATE/status"
    failed=$(sed -n 's/^PROBLEM \([a-z-]*\):.*/\1/p' "$TABBAS_STATE/status" | paste -sd ' ')
    if [[ -n $failed ]]; then
        grep '^PROBLEM' "$TABBAS_STATE/status"
        tell /fail "$failed"
    else
        tell '' ok
    fi
}

need_root
load_conf
case ${1:-} in
    report) report ;;
    show) run_checks ;;
    *) stop "say report or show." ;;
esac
