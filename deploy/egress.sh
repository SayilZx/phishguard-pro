#!/bin/bash
# Where the two sites may connect to.  Run at every start, safe to repeat.
#
#   public site   DNS, WHOIS (port 43) and the mail server's port
#   admin site    DNS and the mail server's port: it tells people that their account was deleted
#
# So somebody who breaks into a site cannot fetch programs or send data to a web server, and
# cannot ask the address 169.254.169.254, where a cloud server gets its own credentials.
# Everybody else on the server is not touched.  Only the two chains of ours are ever emptied.
#
#   egress.sh          writes the rules
#   egress.sh check    says what is wrong with them, and nothing if all is well
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

# rules PORT...: one in each line
rules() {
    local port
    printf -- '-o lo -j ACCEPT\n-p udp --dport 53 -j ACCEPT\n'
    for port in 53 "$@"; do printf -- '-p tcp --dport %s -j ACCEPT\n' "$port"; done
    printf -- '-j REJECT\n'
}

# fill_chain COMMAND CHAIN PORT...
fill_chain() {
    local command=$1 chain=$2
    shift 2
    {
        printf '*filter\n:%s - [0:0]\n' "$chain"
        rules "$@" | sed "s/^/-A $chain /"
        printf 'COMMIT\n'
    } | "$command-restore" -w 10 --noflush
}

limit_user() {
    local command=$1 user=$2 chain=$3
    shift 3
    fill_chain "$command" "$chain" "$@"
    "$command" -w 10 -C OUTPUT -m owner --uid-owner "$user" -j "$chain" 2>/dev/null ||
        "$command" -w 10 -I OUTPUT 1 -m owner --uid-owner "$user" -j "$chain"
}

# The rules themselves, and not whether this ran once: somebody can empty them later
check_user() {
    local command=$1 user=$2 chain=$3 wanted rule
    shift 3
    wanted=$(rules "$@")
    # Before anything else that lets something out
    if ! "$command" -w 10 -C OUTPUT -m owner --uid-owner "$user" -j "$chain" 2>/dev/null ||
        ! "$command" -w 10 -S OUTPUT | awk -v chain="$chain" '/^-A/ && $NF == chain { ours = NR }
            /-j ACCEPT/ && !other { other = NR } END { exit !(ours && (!other || ours < other)) }'; then
        printf '%s is not limited (%s). ' "$user" "$command"
        return 0
    fi
    while IFS= read -r rule; do
        # shellcheck disable=SC2086  # a rule is several words
        if ! "$command" -w 10 -C "$chain" $rule 2>/dev/null; then
            printf 'A rule for %s is missing (%s). ' "$user" "$command"
            return 0
        fi
    done <<<"$wanted"
    if [[ $("$command" -w 10 -S "$chain" | grep -c '^-A') != "$(wc -l <<<"$wanted")" ||
        $("$command" -w 10 -S "$chain" | tail -n 1) != "-A $chain -j REJECT"* ]]; then
        printf 'The rules for %s are not the right ones (%s). ' "$user" "$command"
    fi
}

case ${1:-} in
    '') what=limit_user ;;
    check) what=check_user ;;
    *) stop "say check, or nothing." ;;
esac
need_root
load_conf
for command in iptables ip6tables; do
    "$what" "$command" tabbas-web TABBAS-WEB 43 "$SMTP_PORT"
    "$what" "$command" tabbas-admin TABBAS-ADMIN "$SMTP_PORT"
done
