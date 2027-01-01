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
UPDATE_DAYS=4           # automatic updates run every day
LOOK_AGAIN=30           # seconds, before a problem is one

# Each check says what is wrong, and nothing if all is well

# A check that fails without a word has not been done: run_checks says so for the last command
# only, so each one before it needs "|| return 1".

check_disk() {
    df -P / "$TABBAS_BACKUPS" /var/lib/postgresql | awk -v full="$DISK_FULL" \
        'NR > 1 && $5 + 0 > full && !seen[$6]++ { printf "The disk is %s full (%s). ", $5, $6 }' || return 1
    df -Pi / "$TABBAS_BACKUPS" /var/lib/postgresql | awk -v full="$DISK_FULL" \
        'NR > 1 && $5 + 0 > full && !seen[$6]++ { printf "The disk has room for few more files (%s used, %s). ", $5, $6 }'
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
    if [[ -e $TABBAS_STATE/upload-failed ]]; then
        say "The last backup could not be copied to the second place. Try it with: sudo tabbas backup"
        return 0
    fi
    last=$(cat "$TABBAS_STATE/last-upload" 2>/dev/null || echo 0)
    if ((($(date +%s) - last) / 3600 >= BACKUP_AGE)); then say "No backup was copied to the second place lately."; fi
}

check_services() {
    local unit
    for unit in caddy postgresql@16-main redis-server@web redis-server@admin tabbas-egress tabbas-web tabbas-admin \
        tabbas-backup.timer unattended-upgrades; do
        is_running "$unit" || printf '%s is not running. ' "$unit"
    done
    # One download of the CERT list that failed is no problem, see check_cert-list
    systemctl list-units --failed --plain --no-legend | awk '$1 != "tabbas-cert.service" { printf "%s has failed. ", $1 }'
}

check_public-site() {
    curl -fsS -m 20 -o /dev/null --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/" 2>/dev/null ||
        printf 'The public site does not open. '
    web_answers "$(current_release)" /run/tabbas-web/web.sock ||
        printf 'The public site does not check links as it should. '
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
    local words
    words=$("$TABBAS_LIB/firewall.sh" check) || return 1
    if [[ -n $words ]]; then say "${words}Run: sudo tabbas setup"; fi
}

check_egress() {
    local words
    words=$("$TABBAS_LIB/egress.sh" check) || return 1
    if [[ -n $words ]]; then say "${words}Run: sudo systemctl reload tabbas-egress"; fi
}

check_cert-list() { "$TABBAS_LIB/cert-list.sh" check; }

check_crash-dumps() {
    [[ $(sysctl -n kernel.core_pattern) == '|/bin/false' ]] ||
        printf 'The memory of a program that crashes would be saved, with secrets in it. Run: sudo tabbas setup '
    if compgen -G '/var/crash/*.crash' >/dev/null || compgen -G '/var/lib/systemd/coredump/*' >/dev/null; then
        printf 'There are copies of the memory of crashed programs in /var/crash or /var/lib/systemd/coredump, perhaps with secrets in them. Remove them.'
    fi
}

check_updates() {
    local newest
    # The first day counts from the setup.  The stamp is written when a daily run went well.
    newest=$(stat -c %Y /var/lib/apt/periodic/upgrade-stamp /etc/apt/apt.conf.d/52tabbas 2>/dev/null | sort -n | tail -n 1)
    if ((($(date +%s) - ${newest:-0}) / 86400 >= UPDATE_DAYS)); then
        say "Automatic updates have not run for $UPDATE_DAYS days or more. See: sudo journalctl -u apt-daily-upgrade"
    fi
}

check_old-database() {
    local name age names
    names=$(old_databases) || return 1
    for name in $names; do
        age=$(age_in_days "$name")
        if ((age >= KEEP_DAYS)); then printf '%s is %s days old. Run: sudo tabbas forget-old-database %s ' "$name" "$age" "$name"; fi
    done
}

check_restart() {
    [[ -e /run/reboot-required ]] || return 0
    if ((($(date +%s) - $(stat -c %Y /run/reboot-required)) / 3600 >= RESTART_HOURS)); then
        say "Updates have been waiting for a restart for 2 days. Run: sudo reboot"
    fi
}

CHECKS=(disk memory backup upload services public-site admin-site certificate admin-certificate firewall egress
    cert-list crash-dumps updates restart old-database)

# Every check runs, also after one that failed.  A check that breaks is a problem too.
run_checks() {
    local name words
    for name in "$@"; do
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
    local failed again
    # What a change of the version left behind when it was cut off.  Nothing, if one runs now.
    "$TABBAS_LIB/restore.sh" recover </dev/null || true
    "$TABBAS_LIB/release.sh" recover </dev/null || true
    run_checks "${CHECKS[@]}" >"$TABBAS_STATE/.status.new"
    again=$(sed -n 's/^PROBLEM \([a-z-]*\):.*/\1/p' "$TABBAS_STATE/.status.new")
    if [[ -n $again ]]; then
        # A site that is just starting is no problem.  What is still wrong after a while is one.
        sleep "$LOOK_AGAIN"
        # shellcheck disable=SC2086  # several names
        { grep '^ok' "$TABBAS_STATE/.status.new" || true; run_checks $again; } >"$TABBAS_STATE/.status.again"
        mv "$TABBAS_STATE/.status.again" "$TABBAS_STATE/.status.new"
    fi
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
# With a mistake in the settings nothing else can be checked, and that has to be told too
if ! (load_conf); then
    if [[ ${1:-} == report ]]; then tell /fail settings; fi
    exit 1
fi
load_conf
case ${1:-} in
    report) report ;;
    show) run_checks "${CHECKS[@]}" ;;
    *) stop "say report or show." ;;
esac
