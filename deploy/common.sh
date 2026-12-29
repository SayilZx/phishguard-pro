# shellcheck shell=bash
# Small helpers for the scripts on the server.  Sourced, never run.

TABBAS_ETC=/etc/tabbas                  # settings and secrets, only for root
TABBAS_CONF=$TABBAS_ETC/server.conf     # the owner's settings, no secrets
TABBAS_LIB=/usr/local/lib/tabbas        # these scripts
TABBAS_STATE=/var/lib/tabbas            # notes of these scripts, such as the result of the checks
TABBAS_OPT=/opt/tabbas                  # releases and models
TABBAS_BACKUPS=/var/backups/tabbas
TABBAS_DB=tabbas
TABBAS_RUN=/run/tabbas                  # locks and working files, only for root
KEEP_DAYS=14                            # backups, see also parts/logs.sh and the privacy page
ADMIN_NAME=tabbas-admin.localhost
ADMIN_PORT=8443
export TABBAS_ETC TABBAS_CONF TABBAS_LIB TABBAS_STATE TABBAS_OPT TABBAS_BACKUPS TABBAS_DB TABBAS_RUN ADMIN_NAME ADMIN_PORT

OLD_DATABASE='tabbas_(before|new)_[0-9]{8}_[0-9]{6}|tabbas_[0-9]{8}_[0-9]{6}_restore_test'

CURRENT_STEP="starting"
CHANGES=()                              # what this run has changed

# If the owner's connection breaks, nobody reads this any more.  That is no reason to end.
say() { printf '%s\n' "$*" 2>/dev/null || true; }
warn() { printf 'Please note: %s\n' "$*" >&2 || true; }

stop() {
    trap - ERR
    printf '\nStopped: %s\n' "$*" >&2 || true
    exit 1
}

step() {
    CURRENT_STEP=$1
    printf '\n== %s\n' "$1" 2>/dev/null || true
}

changed() {
    CHANGES+=("$1")
    # setup.sh also counts what the scripts that it calls have changed
    if [[ -n ${TABBAS_CHANGE_LIST:-} ]]; then printf '%s\n' "$1" >>"$TABBAS_CHANGE_LIST"; fi
    say "   changed: $1"
}

# A command that fails ends the script and says in which step it was.
_failed() {
    trap - ERR
    printf '\nStopped: this step failed: %s\n(%s, line %s)\n' "$CURRENT_STEP" "$1" "$2" >&2 || true
    exit 1
}

catch_errors() {
    set -Eeuo pipefail
    shopt -s lastpipe       # "... | put FILE" runs put in this shell, so that it can note the change
    trap '_failed "${BASH_SOURCE[0]##*/}" "$LINENO"' ERR
}

need_root() {
    [[ $EUID -eq 0 ]] || stop "this needs sudo in front: sudo ${0##*/}"
    umask 022
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    cd /
}

# In a folder that only root can open: in /run/lock any program could hold a lock and keep the
# backups from being made.
run_folder() { install -d -m 700 -o root -g root "$TABBAS_RUN"; }

# lock NAME: false if somebody else has it.  Programs that are started from here have it too.
lock() {
    [[ " ${TABBAS_HOLDS:-} " != *" $1 "* ]] || return 0
    run_folder
    exec {TABBAS_LOCK}>"$TABBAS_RUN/$1.lock"
    flock -n "$TABBAS_LOCK" || return 1
    export TABBAS_HOLDS="${TABBAS_HOLDS:-} $1"
}

# one_at_a_time NAME: a second run ends at once instead of getting in the way.
one_at_a_time() { lock "$1" || stop "the same thing is running already ($1). Wait until it has ended."; }

# finish_alone LOG: from here on a closed window or a broken connection ends nothing.  What is
# said goes to the window as long as there is one, and into the file in any case.
finish_alone() {
    trap '' HUP PIPE
    exec > >(trap '' INT; exec tee --output-error=warn-nopipe "$1" 2>/dev/null) 2>&1
    TABBAS_TEE=$!
    exec {TABBAS_OUT}>&1
}

# At the very end, so that the last lines still reach the window
last_words() {
    [[ -n ${TABBAS_TEE:-} ]] || return 0
    exec >&- 2>&- {TABBAS_OUT}>&-
    # Not for ever: after a signal bash may still hold the other end itself
    local try
    for try in {1..20}; do
        kill -0 "$TABBAS_TEE" 2>/dev/null || break
        sleep 0.1
    done
}

# After a signal the output can still be the one of the command that was interrupted
speak_again() { if [[ -n ${TABBAS_OUT:-} ]]; then exec >&"$TABBAS_OUT" 2>&1; fi; }

# put PATH MODE OWNER:GROUP < CONTENT
# Writes a file in one move, and only if something about it is different.
put() {
    local path=$1 mode=$2 owner=$3 new
    new=$(mktemp "${path%/*}/.new.XXXXXXXX")
    cat >"$new"
    if [[ -f $path && $(stat -c '%a %U:%G' "$path") == "$mode $owner" ]] && cmp -s "$new" "$path"; then
        rm -f "${new:?}"
        return 0
    fi
    chown "$owner" "$new"
    chmod "$mode" "$new"
    mv -f "$new" "$path"
    changed "$path"
}

# folder PATH MODE OWNER:GROUP
folder() {
    if [[ -d $1 && $(stat -c '%a %U:%G' "$1") == "$2 $3" ]]; then
        return 0
    fi
    install -d -m "$2" -o "${3%:*}" -g "${3#*:}" "$1"
    changed "$1"
}

# time_before DAYS: that moment as it stands in the names of backups, 20260131-023000 in UTC.
# The second way of asking is the one of macOS.
time_before() {
    local then=$(($(date +%s) - $1 * 86400))
    date -u -d "@$then" +%Y%m%d-%H%M%S 2>/dev/null || date -u -r "$then" +%Y%m%d-%H%M%S
}

# before=${#CHANGES[@]}; ...; if since "$before"; then restart it; fi
since() { ((${#CHANGES[@]} > $1)); }

# --- Settings --------------------------------------------------------------------------

CONF_NAMES="DOMAIN CONTACT_EMAIL MAIL_FROM SMTP_HOST SMTP_PORT SMTP_SECURITY SMTP_USER
            BACKUP_PUBLIC_KEY BACKUP_REMOTE SIGN_UP DOMAIN_TLS"

# Reads server.conf without running it: only lines NAME=value with a name from the list count.
load_conf() {
    local file=${1:-$TABBAS_CONF} line name value
    [[ -f $file ]] || stop "there is no $file yet. Run setup.sh first."
    # shellcheck disable=SC2034  # read through ${!name} and by the other scripts
    DOMAIN='' CONTACT_EMAIL='' MAIL_FROM='' SMTP_HOST='' SMTP_PORT=587 SMTP_SECURITY=starttls SMTP_USER='' \
        BACKUP_PUBLIC_KEY='' BACKUP_REMOTE='' SIGN_UP=invite DOMAIN_TLS=''
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || stop "$file has a line that is not NAME=value: $line"
        name=${BASH_REMATCH[1]} value=${BASH_REMATCH[2]}
        value=${value%"${value##*[![:space:]]}"}
        [[ $value =~ ^\"(.*)\"$ ]] && value=${BASH_REMATCH[1]}
        [[ " ${CONF_NAMES//$'\n'/ } " == *" $name "* ]] || stop "$file has an unknown setting: $name"
        [[ $value =~ [\"\\\$\`\'] ]] && stop "$name in $file has a sign in it that is not allowed there."
        printf -v "$name" '%s' "$value"
    done <"$file"
    _check_conf "$file"
}

_check_conf() {
    local email='^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' host='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
    [[ $DOMAIN =~ $host ]] || stop "DOMAIN in $1 must be the name of your site in small letters, such as tabbas.example.com"
    [[ $CONTACT_EMAIL =~ $email ]] || stop "CONTACT_EMAIL in $1 must be one email address."
    [[ $MAIL_FROM == *@* ]] || stop "MAIL_FROM in $1 must be an email address, such as Tabbas <hello@example.com>"
    [[ $SMTP_HOST =~ $host ]] || stop "SMTP_HOST in $1 must be the name of a mail server."
    [[ $SMTP_PORT =~ ^[0-9]{1,5}$ ]] || stop "SMTP_PORT in $1 must be a number, usually 587."
    [[ $SMTP_SECURITY =~ ^(starttls|tls)$ ]] || stop "SMTP_SECURITY in $1 must be starttls or tls."
    [[ $SIGN_UP =~ ^(invite|open)$ ]] || stop "SIGN_UP in $1 must be invite or open."
    [[ $DOMAIN_TLS =~ ^(internal)?$ ]] || stop "DOMAIN_TLS in $1 must be empty. Only a test machine uses internal."
    [[ -z $BACKUP_PUBLIC_KEY || $BACKUP_PUBLIC_KEY =~ ^age1[a-z0-9]{58}$ ]] ||
        stop "BACKUP_PUBLIC_KEY in $1 must be the public key that deploy/mac/make-backup-key.sh shows, age1 and 58 more signs. Never put the private key there."
    [[ $BACKUP_REMOTE =~ ^([A-Za-z0-9_-]+:[A-Za-z0-9._/-]*)?$ ]] || stop "BACKUP_REMOTE in $1 must look like b2:name-of-the-bucket"
}

# The values that server.conf.example comes with
_is_example() { [[ $1 =~ (^|[@.])example\.(com|org|net)\>?$ ]]; }

need_own_settings() {
    local name
    for name in DOMAIN CONTACT_EMAIL MAIL_FROM SMTP_HOST SMTP_USER; do
        if _is_example "${!name}"; then
            stop "$name in $TABBAS_CONF still has the value of the example. Fill it in: sudo nano $TABBAS_CONF"
        fi
    done
}

# --- Database ----------------------------------------------------------------------------

# as USER COMMAND...: with nothing from the environment of root.
as() {
    local user=$1
    shift
    runuser -u "$user" -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME=/nonexistent "$@"
}

psql_as() {
    local user=$1
    shift
    as "$user" psql -X -q -v ON_ERROR_STOP=1 "$@"
}

wait_for_database() {
    local _
    for _ in {1..30}; do
        as postgres pg_isready -q && return 0
        sleep 1
    done
    stop "the database does not start. See: sudo journalctl -u postgresql@16-main -n 50"
}

# database_says DATABASE QUESTION: yes or no.  There is a third answer, "I do not know", when
# PostgreSQL is just being restarted or the disk is full.  That one ends the script, because
# "not there" or "empty" often means that something is removed or replaced next.
# Never call it inside $(...): there the end of the script would only be the end of that.
database_says() {
    local answer
    wait_for_database
    answer=$(psql_as postgres -d "$1" -Atc "$2" </dev/null) || answer="no answer"
    case $answer in
        t) return 0 ;;
        f) return 1 ;;
    esac
    stop "the database $1 did not answer a question, so nothing more was done. Try it again in a minute."
}

database_exists() { database_says postgres "SELECT EXISTS (SELECT FROM pg_database WHERE datname = '$1')"; }
has_tables() { database_says "$1" "SELECT EXISTS (SELECT FROM pg_tables WHERE schemaname = 'public')"; }

# in_app RELEASE USER ENV-FILES COMMAND...
# Runs a program of a release as this user, with the settings of a site.  systemd reads the
# files with the secrets, so they are in no command line.
in_app() {
    local release=$1 user=$2 files=$3 how=--pipe file options=()
    shift 3
    if [[ -t 0 && -t 1 ]]; then how=--pty; fi
    for file in $files; do
        if [[ -e $TABBAS_ETC/$file ]]; then options+=(-p "EnvironmentFile=$TABBAS_ETC/$file"); fi
    done
    systemd-run --quiet --collect --wait "$how" --service-type=exec \
        -p "User=$user" -p "WorkingDirectory=$TABBAS_OPT/releases/$release/app" "${options[@]}" \
        -p ProtectSystem=strict -p ProtectHome=true -p PrivateTmp=true -p NoNewPrivileges=true \
        -p LimitCORE=0 -p MemoryMax=2G \
        -E PYTHONDONTWRITEBYTECODE=1 -E LOG_TO_FILE=off -E LANG=C.UTF-8 "$@"
}

# admin_answers SOCKET: the sign-in page opens, asked for as Caddy would
admin_answers() {
    [[ $(curl -s -o /dev/null -m 10 -w '%{http_code}' --unix-socket "$1" -H 'X-Forwarded-Proto: https' \
        -H 'X-Forwarded-For: 127.0.0.1' "http://$ADMIN_NAME:$ADMIN_PORT/sign-in") == 200 ]]
}

# web_answers ID SOCKET: the version itself says if it checks links with everything that was approved
web_answers() {
    local folder=$TABBAS_OPT/releases/$1
    runuser -u tabbas-web -- env -i PATH=/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 LOG_TO_FILE=off \
        "$folder/venv/bin/python" "$folder/app/scripts/check_health.py" --socket "$2" --host "$DOMAIN" >/dev/null 2>&1
}

# wait_until_well ID [WEB-SOCKET ADMIN-SOCKET]: up to 2 minutes
wait_until_well() {
    local id=$1 web=${2:-/run/tabbas-web/web.sock} admin=${3:-/run/tabbas-admin/admin.sock} until=$((SECONDS + 120))
    while ((SECONDS < until)); do
        if [[ -S $web && -S $admin ]] && web_answers "$id" "$web" && admin_answers "$admin"; then return 0; fi
        sleep 2
    done
    return 1
}

is_running() { systemctl is-active --quiet "$1"; }

# Databases that a restore or a restore test left behind.  People's data is in them.
old_databases() {
    local names
    names=$(psql_as postgres -d postgres -Atc \
        "SELECT datname FROM pg_database WHERE datname LIKE 'tabbas\_%' ORDER BY datname" </dev/null) || return 1
    grep -Ex "$OLD_DATABASE" <<<"$names" || true
}

# age_in_days NAME-OF-AN-OLD-DATABASE
age_in_days() {
    [[ $1 =~ _([0-9]{8})_([0-9]{2})([0-9]{2})([0-9]{2}) ]] || return 0
    local made
    made=$(date -u -d "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}:${BASH_REMATCH[3]}:${BASH_REMATCH[4]}" +%s)
    printf '%s' "$((($(date +%s) - made) / 86400))"
}

# Says which server a file came from: 8 random signs, made once and no secret.  The name in the
# SSH settings of the Mac stays the same after a move, and this does not.  So it is in no backup
# and not among the keys: a new server that gets the data of the old one is still another server.
server_id() {
    local file=$TABBAS_ETC/server-id id
    if [[ ! -s $file ]]; then
        id=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
        put "$file" 600 root:root <<<"$id" >/dev/null
    fi
    id=$(<"$file")
    [[ $id =~ ^[0-9a-f]{8}$ ]] || stop "$file is damaged. Remove it and run: sudo tabbas setup"
    printf '%s' "$id"
}

current_release() {
    local path
    path=$(readlink "$TABBAS_OPT/current" 2>/dev/null) || return 0
    printf '%s' "${path##*/}"
}
