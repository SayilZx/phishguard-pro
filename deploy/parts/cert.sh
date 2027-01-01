# shellcheck shell=bash
# The download job of the CERT Polska Warning List.  Sourced by setup.sh and cert-list.sh.
#
# It is there only after "sudo tabbas cert-list start", and setup only keeps it up to date.
#
#   tabbas-cert                 the user of the job, in no other group
#   /var/lib/tabbas-cert        its folder, the only place that it can write
#   /etc/tabbas/cert-list.env   there only while the site uses the list

CERT_USER=tabbas-cert
CERT_FOLDER=/var/lib/tabbas-cert
CERT_SWITCH=$TABBAS_ETC/cert-list.env
CERT_TIMER=/etc/systemd/system/tabbas-cert.timer

cert_is_here() { [[ -e $CERT_TIMER ]]; }

# The timer is the last part, so a run that was cut off counts as not there
put_cert_parts() {
    local before=${#CHANGES[@]} file
    system_user "$CERT_USER"
    folder "$CERT_FOLDER" 755 "$CERT_USER:$CERT_USER"
    systemctl reload-or-restart tabbas-egress
    for file in tabbas-cert.service tabbas-cert.timer; do
        put "/etc/systemd/system/$file" 644 root:root <"$TABBAS_LIB/cert/$file"
    done
    if since "$before"; then systemctl daemon-reload; fi
}

set_up_cert() {
    if cert_is_here; then put_cert_parts; fi
}
