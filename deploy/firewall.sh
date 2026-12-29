#!/bin/bash
# The firewall of the server: from outside only SSH (22), http (80) and https (443).
#
# A cloud image may have rules that the server needs.  On Oracle's the disk itself is reached
# over the network, and rules in the chains OUTPUT and InstanceServices protect that.  So this
# script never empties a table and never removes a rule:
#
#   there are rules already   80 and 443 are put in front of the one that refuses the rest
#   there are none            a small set of rules is added
#
# After 10 minutes the added rules go away again, unless "sudo tabbas keep-firewall" was run
# from a new connection.  Only that saves them for the next start of the server.
# Safe to repeat.  Never use ufw together with this.
#
#   firewall.sh          sets it up
#   firewall.sh check    says what is wrong, and nothing if all is well
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

ADDED=$TABBAS_STATE/firewall-added

rules_of() { "$1" -w 10 -S "$2"; }

# add COMMAND CHAIN POSITION RULE...: a position of 0 means at the end.
add() {
    local command=$1 chain=$2 position=$3
    shift 3
    if "$command" -w 10 -C "$chain" "$@" 2>/dev/null; then return 0; fi
    if ((position)); then
        "$command" -w 10 -I "$chain" "$position" "$@"
    else
        "$command" -w 10 -A "$chain" "$@"
    fi
    printf '%s %s %s\n' "$command" "$chain" "$*" >>"$ADDED"
    changed "$command: $chain $*"
}

# The number of the first rule that refuses everything that is left, 0 if there is none
place_of_refusal() {
    rules_of "$1" INPUT | awk '$1 == "-A" { place++ } /^-A INPUT -j (REJECT|DROP)/ { print place; found = 1; exit }
                               END { if (!found) print 0 }'
}

refuses_by_default() { rules_of "$1" INPUT | grep -q '^-P INPUT DROP'; }
has_rules() { rules_of "$1" INPUT | grep -q '^-A INPUT'; }

# A port counts as open if a rule before the refusal lets everybody in
is_open() {
    rules_of "$1" INPUT | awk '/^-A INPUT -j (REJECT|DROP)/ { exit } { print }' |
        grep -Eq -- "^-A INPUT -p tcp (-m state --state NEW |-m conntrack --ctstate NEW )?-m tcp --dport $2 (-m state --state NEW |-m conntrack --ctstate NEW )?-j ACCEPT"
}

open_port() {
    if is_open "$1" "$2"; then return 0; fi
    add "$1" INPUT "$(place_of_refusal "$1")" -p tcp -m conntrack --ctstate NEW -m tcp --dport "$2" -j ACCEPT
}

own_rules() {
    local command=$1 port
    add "$command" INPUT 0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    add "$command" INPUT 0 -i lo -j ACCEPT
    if [[ $command == ip6tables ]]; then
        # Without these IPv6 does not work at all: finding neighbours, and the own address
        add "$command" INPUT 0 -p ipv6-icmp -j ACCEPT
        add "$command" INPUT 0 -s fe80::/10 -p udp -m udp --dport 546 -j ACCEPT
    else
        add "$command" INPUT 0 -p icmp -j ACCEPT
    fi
    for port in 22 80 443; do open_port "$command" "$port"; done
    add "$command" INPUT 0 -j REJECT
    add "$command" FORWARD 0 -j REJECT
}

set_up_rules() {
    local command=$1 port
    # Rules that cannot be read are not the same as no rules
    rules_of "$command" INPUT >/dev/null || stop "the rules of $command cannot be read. Nothing about them was changed."
    if [[ $(place_of_refusal "$command") != 0 ]] || refuses_by_default "$command"; then
        for port in 22 80 443; do open_port "$command" "$port"; done
    elif has_rules "$command"; then
        stop "$command has rules that do not refuse the rest. That is unknown to this script, so nothing more was changed. See: sudo $command -S"
    else
        own_rules "$command"
    fi
}

# Everything else that somebody opened stays, and is named
name_other_ports() {
    rules_of "$1" INPUT | grep -E -- '-j ACCEPT' | grep -E -- '--dports? ' |
        grep -Ev -- '--dport (22|80|443|546) ' | while read -r rule; do warn "$1 also lets this in: $rule"; done || true
}

check() {
    local command port
    for command in iptables ip6tables; do
        if [[ $(place_of_refusal "$command") == 0 ]] && ! refuses_by_default "$command"; then
            printf '%s lets everything in. ' "$command"
        fi
        for port in 22 80 443; do
            is_open "$command" "$port" || printf 'Port %s is not open (%s). ' "$port" "$command"
        done
    done
}

need_root
if [[ ${1:-} == check ]]; then
    check
    exit 0
fi
one_at_a_time firewall
if [[ -e $TABBAS_STATE/unconfirmed-firewall && -z $("$TABBAS_LIB/way-back.sh" lost firewall) ]]; then
    say "The rules of before still wait for: sudo tabbas keep-firewall"
    exit 0
fi
: >"$ADDED"
# First the way back, then the change: so it also works if this script is interrupted
"$TABBAS_LIB/way-back.sh" start firewall
for command in iptables ip6tables; do
    set_up_rules "$command"
    name_other_ports "$command"
done
if ! ((${#CHANGES[@]})); then "$TABBAS_LIB/way-back.sh" cancel firewall; fi
