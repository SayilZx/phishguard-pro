#!/bin/bash
# Where the two sites may connect to.  Run at every start, safe to repeat.
#
#   public site   DNS, WHOIS (port 43) and the mail server's port
#   admin site    DNS and the mail server's port: it tells people that their account was deleted
#   tabbas-cert   the download of the CERT list, if it is set up: DNS of this server, and https to
#                 addresses outside.  Nothing on this server and in its own network.
#
# So somebody who breaks into a site cannot fetch programs or send data to a web server, and
# cannot ask the address 169.254.169.254, where a cloud server gets its own credentials.
# Everybody else on the server is not touched.  Only the two chains of ours are ever emptied.
#
#   egress.sh          writes the rules
#   egress.sh check    says what is wrong with them, and nothing if all is well
#   egress.sh forget tabbas-cert    takes away the rules of a user who is about to be removed
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

# Addresses that are not outside: this server, its network, and the keys of a cloud server
INSIDE_iptables="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24
    192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4"
INSIDE_ip6tables="::1/128 fc00::/7 fe80::/10 ff00::/8"

# For the download.  The name of a server is asked for at systemd-resolved, which is 127.0.0.53.
# The last rule that lets something out stands after all that refuse, see check_user.
rules_for_download() {
    local inside=INSIDE_$1 range
    if [[ $1 == iptables ]]; then
        printf -- '-d 127.0.0.53/32 -p udp --dport 53 -j ACCEPT\n-d 127.0.0.53/32 -p tcp --dport 53 -j ACCEPT\n'
    fi
    printf -- '-o lo -j REJECT\n'
    for range in ${!inside}; do printf -- '-d %s -j REJECT\n' "$range"; done
    printf -- '-p tcp --dport 443 -j ACCEPT\n-j REJECT\n'
}

# rules COMMAND PORT...: one in each line.  "download" stands for the rules above.
rules() {
    local command=$1 port
    shift
    if [[ $1 == download ]]; then
        rules_for_download "$command"
        return 0
    fi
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
        rules "$command" "$@" | sed "s/^/-A $chain /"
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
    wanted=$(rules "$command" "$@")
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
        $("$command" -w 10 -S "$chain" | tail -n 1) != "-A $chain -j REJECT"* ||
        ($1 == download && $("$command" -w 10 -S "$chain" | tail -n 2 | head -n 1) != *"--dport 443 -j ACCEPT") ]]; then
        printf 'The rules for %s are not the right ones (%s). ' "$user" "$command"
    fi
}

forget_user() {
    local command=$1 user=$2 chain=$3
    while "$command" -w 10 -D OUTPUT -m owner --uid-owner "$user" -j "$chain" 2>/dev/null; do :; done
    "$command" -w 10 -F "$chain" 2>/dev/null || return 0
    "$command" -w 10 -X "$chain"
}

is_user() { id -u "$1" >/dev/null 2>&1; }

case ${1:-} in
    '') what=limit_user ;;
    forget)
        [[ ${2:-} == tabbas-cert ]] || stop "only the rules of tabbas-cert can be taken away."
        need_root
        if is_user tabbas-cert; then
            for command in iptables ip6tables; do forget_user "$command" tabbas-cert TABBAS-CERT; done
        fi
        exit 0
        ;;
    check) what=check_user ;;
    *) stop "say check, or nothing." ;;
esac
need_root
load_conf
for command in iptables ip6tables; do
    "$what" "$command" tabbas-web TABBAS-WEB 43 "$SMTP_PORT"
    "$what" "$command" tabbas-admin TABBAS-ADMIN "$SMTP_PORT"
    if is_user tabbas-cert; then "$what" "$command" tabbas-cert TABBAS-CERT download; fi
done
