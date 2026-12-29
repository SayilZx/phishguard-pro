# shellcheck shell=bash
# PostgreSQL: no network, no passwords.  Sourced by setup.sh.
#
# The database knows who is there from the user of the system (peer).  So there is no
# password that could leak, and nobody from outside can even try one.

PG_ETC=/etc/postgresql/16/main

pg_settings() {
    put "$PG_ETC/conf.d/tabbas.conf" 644 postgres:postgres <<'CONF'
# No network at all: only the socket in /var/run/postgresql
listen_addresses = ''
max_connections = 60
shared_buffers = 256MB
# To the journal, where everything goes after 14 days.  Without the values of a row and
# without the text of a command that failed, because both can hold an address or a link.
log_destination = 'syslog'
log_error_verbosity = terse
log_min_error_statement = panic
log_statement = none
CONF
    put "$PG_ETC/pg_hba.conf" 640 postgres:postgres <<'CONF'
# Only through the socket, and only as the user that the system says it is.
# TYPE  DATABASE  USER            METHOD
local   all       postgres        peer
local   all       "tabbas-owner"  peer
local   tabbas    "tabbas-web"    peer
local   tabbas    "tabbas-admin"  peer
CONF
}

pg_answer() { psql_as postgres -d "${2:-postgres}" -Atc "$1"; }

pg_role() {
    [[ $(pg_answer "SELECT 1 FROM pg_roles WHERE rolname = '$1'") == 1 ]] && return 0
    pg_answer "CREATE ROLE \"$1\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 20"
    changed "database user $1"
}

wait_for_database() {
    local _
    for _ in {1..30}; do
        as postgres pg_isready -q && return 0
        sleep 1
    done
    stop "the database does not start. See: sudo journalctl -u postgresql@16-main -n 50"
}

# Every user of a database may store large objects, unless told otherwise.  Nothing here uses
# them, and one that belongs to a site would make every backup fail.
no_large_objects() {
    psql_as postgres -d "$1" >/dev/null <<'SQL'
DO $$
DECLARE name regprocedure;
BEGIN
    FOR name IN SELECT oid FROM pg_proc WHERE pronamespace = 'pg_catalog'::regnamespace
        AND (proname LIKE 'lo\_%' OR proname IN ('loread', 'lowrite')) LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', name);
    END LOOP;
END $$;
SQL
}

set_up_database() {
    local before=${#CHANGES[@]}
    pg_settings
    if since "$before"; then systemctl restart postgresql@16-main; fi
    systemctl enable --quiet --now postgresql
    wait_for_database
    # Or an empty database would take the place of the real one, if a restore was cut off
    "$TABBAS_LIB/restore.sh" recover </dev/null || exit 1

    pg_role tabbas-owner
    pg_role tabbas-web
    pg_role tabbas-admin
    if [[ $(pg_answer "SELECT 1 FROM pg_database WHERE datname = '$TABBAS_DB'") != 1 ]]; then
        pg_answer "CREATE DATABASE \"$TABBAS_DB\" OWNER \"tabbas-owner\" TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C.UTF-8'"
        changed "database $TABBAS_DB"
    fi
    # Before there are tables.  grants.sql says the rest after every update.
    psql_as tabbas-owner -d "$TABBAS_DB" <<SQL
REVOKE ALL ON DATABASE "$TABBAS_DB" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE "$TABBAS_DB" TO "tabbas-web", "tabbas-admin";
GRANT USAGE ON SCHEMA public TO "tabbas-web", "tabbas-admin";
SQL
    no_large_objects "$TABBAS_DB"
}
