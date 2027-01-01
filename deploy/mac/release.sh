#!/bin/bash
# Puts the version that is committed here into use on the server.
#
#   deploy/mac/release.sh ubuntu@203.0.113.5
#
# The version on the server stays in use until the new one has shown there that it works.
. "$(dirname "$0")/common.sh"

# Only what the server needs: no tests, no training, no data sets, no models
PARTS=(admin backend config data frontend requirements-server.txt CREDITS.md
    deploy/gunicorn_web.py deploy/gunicorn_admin.py deploy/sql
    scripts/admin_accounts.py scripts/migrate_database.py scripts/create_token.py
    scripts/check_models.py scripts/check_health.py
    scripts/cert_download.py scripts/cert_list.py
    ':(exclude)data/raw' ':(exclude)*.csv')

need_server release.sh "${1:-}"
cd "$PROJECT"
CHANGED=$(git status --porcelain)
[[ -z $CHANGED ]] || stop "there are changes that are not committed. Only a committed state can go to the server. See: git status"
ID=$(date -u +%Y%m%d-%H%M%S)-$(git rev-parse --short=10 HEAD)
say "Sending $(git log -1 --format='%h %s')"
say "as version $ID"
git archive --format=tar HEAD -- "${PARTS[@]}" | gzip | on_server sudo tabbas install-release "$ID"
