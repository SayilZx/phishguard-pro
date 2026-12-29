# shellcheck shell=bash
# Programs, and who may update them.  Sourced by setup.sh.

DEADSNAKES_KEY=F23C5A6CF475977595C89F51BA6932366A755776
CADDY_KEY=65760C51EDEA2017CEA2CA15155B6D79CA56EA34
UBUNTU_PACKAGES=(ca-certificates curl gnupg openssl rsync postgresql-16 redis-server age rclone
                 unattended-upgrades iptables-persistent)
OTHER_PACKAGES=(python3.11 python3.11-venv caddy)

is_installed() { [[ $(dpkg-query -W -f '${db:Status-Status}' "$1" 2>/dev/null) == installed ]]; }

missing_packages() {
    local name
    for name in "$@"; do
        is_installed "$name" || printf '%s\n' "$name"
    done
}

install_packages() {
    local missing
    mapfile -t missing < <(missing_packages "$@")
    ((${#missing[@]})) || return 0
    say "   installing: ${missing[*]}"
    apt-get update -q >/dev/null
    NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
        -o Dpkg::Options::=--force-confold "${missing[@]}" >/dev/null
    changed "packages: ${missing[*]}"
}

# signing_key FILE URL FINGERPRINT: a key with any other fingerprint is refused.
signing_key() {
    local file=$1 url=$2 wanted=$3 work found
    [[ -s $file ]] && return 0
    work=$(mktemp -d)
    curl -fsS --proto '=https' --retry 3 --max-time 60 -o "$work/key" "$url" ||
        stop "the signing key could not be fetched from ${url%%\?*}. Run this again in a few minutes."
    found=$(GNUPGHOME=$work gpg --batch --quiet --show-keys --with-colons "$work/key" 2>/dev/null |
        awk -F: '$1 == "pub" { main = 1 } $1 == "fpr" && main { print $10; main = 0 }')
    if [[ $found != "$wanted" ]]; then
        rm -rf "${work:?}"
        stop "the signing key from ${url%%\?*} is not the one that is expected. Nothing was installed from there."
    fi
    GNUPGHOME=$work gpg --batch --quiet --dearmor -o "$work/ring" "$work/key"
    put "$file" 644 root:root <"$work/ring"
    rm -rf "${work:?}"
}

add_sources() {
    signing_key /etc/apt/keyrings/tabbas-deadsnakes.gpg \
        "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x$DEADSNAKES_KEY" "$DEADSNAKES_KEY"
    signing_key /etc/apt/keyrings/tabbas-caddy.gpg \
        https://dl.cloudsmith.io/public/caddy/stable/gpg.key "$CADDY_KEY"

    # The pins come first: at no time may these places replace anything else on the server
    put /etc/apt/preferences.d/tabbas 644 root:root <<'PINS'
# Only Python 3.11 may come from the PPA, and only Caddy from Caddy's own place.
Package: *
Pin: release o=LP-PPA-deadsnakes
Pin-Priority: -10

Package: python3.11 python3.11-* libpython3.11 libpython3.11-*
Pin: release o=LP-PPA-deadsnakes
Pin-Priority: 500

Package: *
Pin: origin dl.cloudsmith.io
Pin-Priority: -10

Package: caddy
Pin: origin dl.cloudsmith.io
Pin-Priority: 700
PINS
    put /etc/apt/sources.list.d/tabbas-deadsnakes.sources 644 root:root <<'SOURCE'
Types: deb
URIs: https://ppa.launchpadcontent.net/deadsnakes/ppa/ubuntu
Suites: noble
Components: main
Signed-By: /etc/apt/keyrings/tabbas-deadsnakes.gpg
SOURCE
    put /etc/apt/sources.list.d/tabbas-caddy.sources 644 root:root <<'SOURCE'
Types: deb
URIs: https://dl.cloudsmith.io/public/caddy/stable/deb/debian
Suites: any-version
Components: main
Signed-By: /etc/apt/keyrings/tabbas-caddy.gpg
SOURCE
}

# Security updates come by themselves.  The backup is made at 02:30 and a restart, if one is
# needed, comes at 04:30.
automatic_updates() {
    put /etc/apt/apt.conf.d/20auto-upgrades 644 root:root <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT
    put /etc/apt/apt.conf.d/52tabbas 644 root:root <<'APT'
// Besides the security updates of Ubuntu.  The pins in preferences.d/tabbas hold here too.
Unattended-Upgrade::Allowed-Origins {
    "LP-PPA-deadsnakes:noble";
    "cloudsmith/caddy/stable:any-version";
};
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
APT
}

set_up_packages() {
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || stop "this needs Ubuntu 24.04."
    install_packages "${UBUNTU_PACKAGES[@]}"
    add_sources
    install_packages "${OTHER_PACKAGES[@]}"
    automatic_updates
}
