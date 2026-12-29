#!/bin/bash
# A net under changes that can lock the owner out: SSH and the firewall.
#
#   way-back.sh start ssh|firewall   10 minutes to confirm a change, counted from now
#   way-back.sh cancel ssh|firewall  there was nothing to change after all
#   way-back.sh keep  ssh|firewall   the owner has confirmed it (sudo tabbas keep-ssh)
#   way-back.sh undo  ssh|firewall   nobody did: put back how it was.  Run by the timer.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

SSH_FILE=/etc/ssh/sshd_config.d/00-tabbas.conf
FIREWALL_RULES=$TABBAS_STATE/firewall-added

start() {
    rm -f "${NOTE:?}"
    : >"$NOTE"
    systemctl enable --quiet "$TIMER"
    systemctl restart "$TIMER"
}

cancel() {
    rm -f "${NOTE:?}"
    systemctl disable --quiet "$TIMER" 2>/dev/null || true
    systemctl stop "$TIMER" 2>/dev/null || true
}

# For how many seconds the SSH connection of this command has been open.  Counted by the kernel,
# because the clock of a new server can still jump.
connection_age() {
    local pid=$$ fields
    while ((pid > 1)); do
        # What follows the name of the program: field 2 is the parent, field 20 the start
        read -r -a fields <<<"$(sed 's/^.*) //' "/proc/$pid/stat")"
        if [[ $(<"/proc/$pid/comm") == sshd* ]]; then
            awk -v start="${fields[19]}" -v ticks="$(getconf CLK_TCK)" '{ print $1 - start / ticks }' /proc/uptime
            return 0
        fi
        pid=${fields[1]}
    done
}

# A window that was open before the change proves nothing: it would stay open in any case
need_new_connection() {
    local age
    age=$(connection_age)
    [[ -n $age ]] || stop "run this through SSH, from a second Terminal window."
    awk -v age="$age" -v now="$(date +%s.%N)" -v change="$(stat -c %.Y "$NOTE")" 'BEGIN { exit !(age < now - change) }' ||
        stop "this connection is older than the change. Leave this window open, open a second one, connect again and run it there."
}

keep() {
    if [[ ! -e $NOTE ]]; then
        say "There is nothing to confirm."
        return 0
    fi
    need_new_connection
    # Saved only now: until then a restart of the server brings the old rules back
    if [[ $WHAT == firewall ]]; then netfilter-persistent save >/dev/null 2>&1; fi
    cancel
    say "Kept. The new $WHAT settings stay."
}

undo_ssh() {
    rm -f "${SSH_FILE:?}"
    sshd -t
    systemctl try-reload-or-restart ssh.service
}

# Takes away exactly the rules that firewall.sh added, the last one first
undo_firewall() {
    local command chain rule
    [[ -f $FIREWALL_RULES ]] || return 0
    while read -r command chain rule; do
        # shellcheck disable=SC2086  # a rule is several words
        "$command" -w 10 -D "$chain" $rule 2>/dev/null || true
    done < <(tac "$FIREWALL_RULES")
}

undo() {
    [[ -e $NOTE ]] || return 0
    "undo_$WHAT"
    cancel
    logger -t tabbas "The new $WHAT settings were not confirmed. The old ones are back."
}

need_root
WHAT=${2:-}
[[ $WHAT == ssh || $WHAT == firewall ]] || stop "say ssh or firewall."
NOTE=$TABBAS_STATE/unconfirmed-$WHAT
TIMER=tabbas-way-back@$WHAT.timer
case ${1:-} in
    start | cancel | keep | undo) "$1" ;;
    *) stop "say start, cancel, keep or undo." ;;
esac
