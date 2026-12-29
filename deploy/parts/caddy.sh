# shellcheck shell=bash
# Caddy: https for the public site, and the admin site for this server only.  Sourced by setup.sh.

CADDY_ENV=/etc/caddy/tabbas.env
# Not the file that comes with the package: if that one is changed, updates of Caddy wait for an answer
CADDY_FILE=/etc/caddy/tabbas.Caddyfile

caddy_settings() {
    cat <<CONF
DOMAIN=$DOMAIN
CONTACT_EMAIL=$CONTACT_EMAIL
DOMAIN_TLS="${DOMAIN_TLS:+tls internal}"
CONF
}

caddy_service() {
    cat <<CONF
[Service]
EnvironmentFile=$CADDY_ENV
ExecStart=
ExecStart=/usr/bin/caddy run --config $CADDY_FILE --adapter caddyfile
ExecReload=
ExecReload=/usr/bin/caddy reload --config $CADDY_FILE --adapter caddyfile --address unix//run/caddy/admin.sock --force
RuntimeDirectory=caddy
RuntimeDirectoryMode=0700
Restart=always
RestartSec=2
LimitCORE=0
MemoryMax=600M
ProtectSystem=strict
ReadWritePaths=/var/lib/caddy
ProtectHome=true
PrivateDevices=true
NoNewPrivileges=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
SystemCallArchitectures=native
CONF
}

# With a mistake in the file Caddy would not start again
check_caddyfile() {
    runuser -u caddy -- env -i PATH=/usr/bin:/bin HOME=/var/lib/caddy DOMAIN="$DOMAIN" CONTACT_EMAIL="$CONTACT_EMAIL" \
        DOMAIN_TLS="${DOMAIN_TLS:+tls internal}" caddy validate --adapter caddyfile --config "$TABBAS_LIB/Caddyfile" >/dev/null 2>&1 ||
        stop "Caddy does not accept its settings. Nothing about it was changed."
}

# The admin site asks the public one how it is, under its real name.  Not every network lets a
# server reach itself from outside, so the name leads straight back here.
own_name() {
    local line="127.0.0.1 $DOMAIN # tabbas" others
    if ! grep -qxF "$line" /etc/hosts; then
        others=$(sed '/# tabbas$/d' /etc/hosts)
        printf '%s\n' "$others" "$line" | put /etc/hosts 644 root:root
    fi
    if [[ -d /etc/cloud/cloud.cfg.d ]]; then
        # Some images write /etc/hosts anew at every start
        put /etc/cloud/cloud.cfg.d/99-tabbas.cfg 644 root:root <<<'manage_etc_hosts: false'
    fi
}

# Only on a test machine: programs here trust the certificates that Caddy makes itself
trust_test_certificates() {
    local root=/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt _ before=${#CHANGES[@]}
    [[ $DOMAIN_TLS == internal ]] || return 0
    for _ in {1..20}; do [[ -s $root ]] && break; sleep 0.5; done
    put /usr/local/share/ca-certificates/tabbas-test.crt 644 root:root <"$root"
    if since "$before"; then update-ca-certificates >/dev/null 2>&1; fi
}

set_up_caddy() {
    local before=${#CHANGES[@]}
    "$TABBAS_LIB/admin-certificate.sh" make
    check_caddyfile
    own_name
    caddy_settings | put "$CADDY_ENV" 644 root:root
    folder /etc/systemd/system/caddy.service.d 755 root:root
    caddy_service | put /etc/systemd/system/caddy.service.d/tabbas.conf 644 root:root
    put "$CADDY_FILE" 644 root:root <"$TABBAS_LIB/Caddyfile"
    if since "$before"; then
        systemctl daemon-reload
        systemctl restart caddy
    fi
    systemctl enable --quiet --now caddy
    trust_test_certificates
}
