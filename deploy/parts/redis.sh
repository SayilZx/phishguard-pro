# shellcheck shell=bash
# Two small Redis servers that count tries and checks, one for each site.  Sourced by setup.sh.
#
# Each has its own socket in a folder that only its own site can open, and no network port.

redis_config() {
    put "/etc/redis/redis-$1.conf" 640 "root:redis-$1" <<CONF
port 0
unixsocket /run/redis-$1/redis.sock
unixsocketperm 770
dir /var/lib/redis/$1
logfile ""
databases 1
maxmemory $2
# When it is full it refuses to count and the site answers 503.  It never forgets a count by
# itself, because then a limit would not hold and nobody would notice.
maxmemory-policy noeviction
# Counts outlive a restart.  A disk that is full must not stop the counting.
save 60 1
stop-writes-on-bgsave-error no
# Only what counting needs.  Above all nothing that connects to another address (MIGRATE,
# REPLICAOF) or changes the settings: a site could get out through that, past egress.sh.
user default on nopass ~* resetchannels -@all +ping +hello +select +client|setname +get +set +del +exists +expire +ttl +pttl +incrby +lindex +lpush +ltrim +rename +evalsha +eval +script|load +script|exists
CONF
    folder "/etc/systemd/system/redis-server@$1.service.d" 755 root:root
    put "/etc/systemd/system/redis-server@$1.service.d/tabbas.conf" 644 root:root <<CONF
[Unit]
StartLimitIntervalSec=0

[Service]
RestartSec=2
Group=redis-$1
RuntimeDirectoryMode=0750
MemoryMax=$3
LimitCORE=0
# It is only reached through its socket and has no network at all
PrivateNetwork=yes
RestrictAddressFamilies=
RestrictAddressFamilies=AF_UNIX
CONF
}

redis_instance() {
    local before=${#CHANGES[@]}
    folder "/var/lib/redis/$1" 700 redis:redis
    redis_config "$@"
    if since "$before"; then
        systemctl daemon-reload
        systemctl restart "redis-server@$1"
    fi
    systemctl enable --quiet --now "redis-server@$1"
}

set_up_redis() {
    # The one that Ubuntu starts listens on a port and is not needed
    if [[ $(systemctl is-enabled redis-server.service 2>/dev/null) != masked ]]; then
        systemctl disable --quiet --now redis-server.service
        systemctl mask --quiet redis-server.service
        changed "the standard Redis server is off"
    fi
    # Without this Redis cannot always save its counts
    put /etc/sysctl.d/60-tabbas.conf 644 root:root <<<'vm.overcommit_memory = 1'
    [[ $(sysctl -n vm.overcommit_memory) == 1 ]] || sysctl -q -p /etc/sysctl.d/60-tabbas.conf
    redis_instance web 128mb 300M
    redis_instance admin 16mb 100M
}
