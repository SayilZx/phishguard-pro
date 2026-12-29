# shellcheck shell=bash
# Logs: only the journal, at most 14 days and 500 MB.  No copies of the memory of a program that
# crashed.  Sourced by setup.sh.

set_up_logs() {
    local before=${#CHANGES[@]}
    folder /etc/systemd/journald.conf.d 755 root:root
    put /etc/systemd/journald.conf.d/tabbas.conf 644 root:root <<'CONF'
[Journal]
Storage=persistent
# It removes whole files.  One file holds up to 1 day, so 13 and 1 make the 14 of the privacy page.
SystemMaxUse=500M
MaxRetentionSec=13day
MaxFileSec=1day
ForwardToSyslog=no
CONF
    if since "$before"; then systemctl restart systemd-journald; fi
    # It would keep a second copy of everything in /var/log, for longer
    if systemctl is-enabled --quiet rsyslog 2>/dev/null; then
        systemctl disable --quiet --now rsyslog.service syslog.socket
        changed "rsyslog is off, the journal keeps the logs"
    fi
}

# Ubuntu saves the memory of a program that crashed.  The secret keys, messages and links are in
# it.  A mask also holds when the package is updated, and the pattern when the server restarts.
no_crash_dumps() {
    local unit
    for unit in apport.service apport-autoreport.path apport-autoreport.timer apport-forward.socket systemd-coredump.socket; do
        [[ $(systemctl is-enabled "$unit" 2>/dev/null) =~ ^(masked|not-found|)$ ]] && continue
        systemctl disable --quiet --now "$unit" 2>/dev/null || true
        systemctl mask --quiet "$unit"
        changed "$unit is off"
    done
    put /etc/sysctl.d/99-tabbas-crash.conf 644 root:root <<'CONF'
kernel.core_pattern = |/bin/false
fs.suid_dumpable = 0
CONF
    [[ $(sysctl -n kernel.core_pattern) == '|/bin/false' ]] || sysctl -q -p /etc/sysctl.d/99-tabbas-crash.conf
}
