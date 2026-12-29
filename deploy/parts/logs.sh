# shellcheck shell=bash
# Logs: only the journal, 14 days, at most 500 MB.  Sourced by setup.sh.

set_up_logs() {
    local before=${#CHANGES[@]}
    folder /etc/systemd/journald.conf.d 755 root:root
    put /etc/systemd/journald.conf.d/tabbas.conf 644 root:root <<'CONF'
[Journal]
Storage=persistent
SystemMaxUse=500M
MaxRetentionSec=14day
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
