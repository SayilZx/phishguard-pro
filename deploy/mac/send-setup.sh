#!/bin/bash
# Copies the scripts for the server into the folder tabbas-setup there.
#
#   deploy/mac/send-setup.sh ubuntu@203.0.113.5
. "$(dirname "$0")/common.sh"

need_server send-setup.sh "${1:-}"
cd "$PROJECT"
CHANGED=$(git status --porcelain -- deploy)
[[ -z $CHANGED ]] || stop "there are changes in deploy/ that are not committed."
git archive HEAD deploy | on_server 'mkdir -p tabbas-setup && tar -x -C tabbas-setup'
say "Copied. Now connect to the server with:   ssh $SERVER"
say "and run there:                            sudo bash tabbas-setup/deploy/setup.sh"
