#!/bin/bash
# Where the two sites may connect to.  Run at every start, safe to repeat.
#
#   public site   DNS, WHOIS (port 43) and the mail server's port
#   admin site    DNS and the mail server's port: it tells people that their account was deleted
#
# So somebody who breaks into a site cannot fetch programs or send data to a web server, and
# cannot ask the address 169.254.169.254, where a cloud server gets its own credentials.
# Everybody else on the server is not touched.  Only the two chains of ours are ever emptied.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

# fill_chain COMMAND CHAIN PORT...
fill_chain() {
    local command=$1 chain=$2 port
    shift 2
    {
        printf '*filter\n:%s - [0:0]\n' "$chain"
        printf -- '-A %s -o lo -j ACCEPT\n' "$chain"
        printf -- '-A %s -p udp --dport 53 -j ACCEPT\n' "$chain"
        for port in 53 "$@"; do
            printf -- '-A %s -p tcp --dport %s -j ACCEPT\n' "$chain" "$port"
        done
        printf -- '-A %s -j REJECT\nCOMMIT\n' "$chain"
    } | "$command-restore" -w 10 --noflush
}

limit_user() {
    local command=$1 user=$2 chain=$3
    shift 3
    fill_chain "$command" "$chain" "$@"
    "$command" -w 10 -C OUTPUT -m owner --uid-owner "$user" -j "$chain" 2>/dev/null ||
        "$command" -w 10 -I OUTPUT 1 -m owner --uid-owner "$user" -j "$chain"
}

need_root
load_conf
for command in iptables ip6tables; do
    limit_user "$command" tabbas-web TABBAS-WEB 43 "$SMTP_PORT"
    limit_user "$command" tabbas-admin TABBAS-ADMIN "$SMTP_PORT"
done
