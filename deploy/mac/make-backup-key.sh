#!/bin/bash
# Makes the pair of keys for the backups, once, on this Mac.
#
#   deploy/mac/make-backup-key.sh
#
# The public key goes to the server and can only lock.  The private one opens the backups.  It
# stays here and in your password manager, and never goes to the server.
. "$(dirname "$0")/common.sh"

need_age
KEY=${TABBAS_KEY:-$HOME/.config/tabbas/backup-key.txt}
[[ ! -e $KEY ]] || stop "there is a key already in $KEY. It is never replaced, because it opens your older backups."
mkdir -p "$(dirname "$KEY")"
umask 077
# New versions of age make a longer kind of key, which the age of Ubuntu 24.04 cannot read.
# Older versions only know the short kind, and not the word for it.
age-keygen -pq=false -o "$KEY" 2>/dev/null || age-keygen -o "$KEY" 2>/dev/null
PUBLIC=$(age-keygen -y "$KEY")
[[ $PUBLIC =~ ^age1[a-z0-9]{58}$ ]] || stop "this version of age makes keys that the server cannot read."
say "Your private key is in $KEY"
say "Put a copy of that file into your password manager now. Without it no backup can be opened."
say ""
say "Your public key, for BACKUP_PUBLIC_KEY on the server:"
say "$PUBLIC"
