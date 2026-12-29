# shellcheck shell=bash
# SSH: only with a key, never as root.  Sourced by setup.sh.
#
# Nothing is changed if the owner could not get in afterwards, and after 10 minutes the old
# settings come back unless "sudo tabbas keep-ssh" was run from a new connection.

SSH_FILE=/etc/ssh/sshd_config.d/00-tabbas.conf

ssh_settings() {
    cat <<'CONF'
# Written by setup.sh of Tabbas.  The first file that names a setting wins, so this one is 00.
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
X11Forwarding no
AllowAgentForwarding no
# The way to the admin site: ssh -L.  Nobody else may use the tunnel's end on the server.
AllowTcpForwarding local
GatewayPorts no
MaxAuthTries 4
LoginGraceTime 30
# A connection that is really gone ends after 5 minutes, and with it what waits for its input
ClientAliveInterval 60
ClientAliveCountMax 5
CONF
}

# others_can_write PATH: SSH ignores keys that somebody else could have changed
others_can_write() { [[ -n $(find "$1" -maxdepth 0 -perm /022) ]]; }

# check_owner_key USER: stops unless this user can log in with a key.
check_owner_key() {
    local user=$1 home keys path
    [[ -n $user && $user != root ]] ||
        stop "you are logged in as root. Make a user of your own first, see \"Other hosts\" in docs/hosting.md."
    home=$(getent passwd "$user" | cut -d: -f6)
    keys=$home/.ssh/authorized_keys
    [[ -s $keys ]] || stop "$user has no SSH key in $keys. Without one nobody could log in any more."
    ssh-keygen -l -f "$keys" >/dev/null 2>&1 || stop "there is no usable SSH key in $keys."
    for path in "$home" "$home/.ssh" "$keys"; do
        [[ $(stat -c %U "$path") =~ ^("$user"|root)$ ]] || stop "$path does not belong to $user, so SSH would ignore the key."
        if others_can_write "$path"; then stop "others can change $path, so SSH would ignore the key. Run: chmod go-w $path"; fi
    done
    sudo -l -U "$user" 2>/dev/null | grep -q '(ALL' || stop "$user may not use sudo, so nobody could manage the server any more."
}

# As somebody from outside would see it
effective_ssh() { sshd -T -C "user=$1,host=outside.example,addr=203.0.113.9" 2>/dev/null; }

ssh_is_strict() {
    local now
    now=$(effective_ssh "$1")
    grep -qix 'permitrootlogin no' <<<"$now" && grep -qix 'passwordauthentication no' <<<"$now" &&
        grep -qix 'kbdinteractiveauthentication no' <<<"$now" && grep -qix 'pubkeyauthentication yes' <<<"$now"
}

# A "Match" block of somebody else can allow passwords again, for one user or one address
name_other_ways_in() {
    local name file
    mkdir -p /run/sshd
    while IFS=: read -r name _; do
        ssh_is_strict "$name" || warn "SSH still has weaker rules for the user $name. See: sudo sshd -T -C user=$name,host=x,addr=203.0.113.9"
    done < <(getent passwd | awk -F: '$1 == "root" || ($3 >= 1000 && $3 < 60000 && $7 !~ /(nologin|false)$/)')
    for file in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        [[ -f $file ]] || continue
        if grep -Eiq '^[[:space:]]*Match[[:space:]]' "$file"; then
            warn "$file has a Match block, with rules that only count for some connections. Look at it: is a password allowed there?"
        fi
    done
}

set_up_ssh() {
    local user=${SUDO_USER:-}
    if [[ -f $SSH_FILE ]] && cmp -s "$SSH_FILE" <(ssh_settings); then
        name_other_ways_in
        return 0
    fi
    check_owner_key "$user"
    # First the way back, then the change
    "$TABBAS_LIB/way-back.sh" start ssh
    ssh_settings | put "$SSH_FILE" 644 root:root
    mkdir -p /run/sshd
    if ! sshd -t || ! ssh_is_strict "$user"; then
        "$TABBAS_LIB/way-back.sh" undo ssh
        name_other_ways_in
        stop "the new SSH settings do not work together with the others on this server, see the notes above. The old ones are back."
    fi
    # Reload, not restart: connections that are open stay open.  If the service is not running,
    # ssh.socket starts it with the new settings at the next connection.
    if is_running ssh.service; then systemctl reload ssh.service; fi
    name_other_ways_in
}
