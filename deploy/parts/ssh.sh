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

effective_ssh() { sshd -T -C "user=$1,host=localhost,addr=127.0.0.1" 2>/dev/null; }

ssh_is_strict() {
    local now
    now=$(effective_ssh "$1")
    grep -qix 'permitrootlogin no' <<<"$now" && grep -qix 'passwordauthentication no' <<<"$now" &&
        grep -qix 'kbdinteractiveauthentication no' <<<"$now" && grep -qix 'pubkeyauthentication yes' <<<"$now"
}

set_up_ssh() {
    local user=${SUDO_USER:-} before=${#CHANGES[@]}
    if [[ -f $SSH_FILE ]] && cmp -s "$SSH_FILE" <(ssh_settings); then return 0; fi
    check_owner_key "$user"
    ssh_settings | put "$SSH_FILE" 644 root:root
    since "$before" || return 0
    mkdir -p /run/sshd
    if ! sshd -t || ! ssh_is_strict "$user"; then
        rm -f "${SSH_FILE:?}"
        stop "the new SSH settings do not work together with the others on this server. Nothing was changed."
    fi
    "$TABBAS_LIB/way-back.sh" start ssh
    # Reload, not restart: connections that are open stay open.  If the service is not running,
    # ssh.socket starts it with the new settings at the next connection.
    if is_running ssh.service; then systemctl reload ssh.service; fi
}
