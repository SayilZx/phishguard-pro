#!/bin/bash
# The certificate of the admin site, for 1 year.
#
#   admin-certificate.sh make    only if there is none yet
#   admin-certificate.sh renew   a new one.  The Mac has to trust it again.
#   admin-certificate.sh show    the certificate, for the Mac.  It is no secret.
#
# It vouches for the name tabbas-admin.localhost and for nothing else, and it cannot sign other
# certificates (CA:FALSE).  So even somebody who steals the key cannot pretend to be another
# website to a Mac that trusts it.  The key never leaves the server.
# shellcheck source=deploy/common.sh
. "$(dirname "$(readlink -f "$0")")/common.sh"
catch_errors

FOLDER=/etc/caddy/admin-site
DAYS=365

openssl_settings() {
    cat <<CONF
[req]
distinguished_name = name
x509_extensions = extensions
prompt = no
[name]
CN = $ADMIN_NAME
[extensions]
subjectAltName = DNS:$ADMIN_NAME
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
CONF
}

renew() {
    local work
    folder "$FOLDER" 750 root:caddy
    work=$(mktemp -d "$FOLDER/.new.XXXXXX")
    openssl_settings >"$work/settings"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days "$DAYS" \
        -config "$work/settings" -keyout "$work/key.pem" -out "$work/certificate.pem" 2>/dev/null
    put "$FOLDER/key.pem" 640 root:caddy <"$work/key.pem"
    put "$FOLDER/certificate.pem" 640 root:caddy <"$work/certificate.pem"
    rm -rf "${work:?}"
}

need_root
umask 077
case ${1:-} in
    make) [[ -s $FOLDER/certificate.pem && -s $FOLDER/key.pem ]] || renew ;;
    renew)
        renew
        if is_running caddy; then systemctl reload caddy; fi
        say "There is a new certificate until $(openssl x509 -in "$FOLDER/certificate.pem" -noout -enddate | cut -d= -f2)."
        say "Copy it to your Mac and trust it, see \"The admin site\" in docs/hosting.md."
        ;;
    show) cat "$FOLDER/certificate.pem" ;;
    *) stop "say make, renew or show." ;;
esac
