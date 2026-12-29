# shellcheck shell=bash
# What happens by itself: the backup every night and the checks.  Sourced by setup.sh.

set_up_timers() {
    systemctl enable --quiet --now tabbas-backup.timer tabbas-watch.timer
    if [[ -z $BACKUP_PUBLIC_KEY ]]; then
        warn "there are no backups yet, because BACKUP_PUBLIC_KEY is empty. See \"Backups\" in docs/hosting.md."
    fi
}
