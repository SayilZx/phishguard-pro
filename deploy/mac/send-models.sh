#!/bin/bash
# Copies the five approved model files to the server.  The files on this Mac are only read.
#
#   deploy/mac/send-models.sh ubuntu@203.0.113.5
#
# They are checked here before the copy and on the server after it.  If the connection breaks,
# run it again: what has arrived already is not sent again.
. "$(dirname "$0")/common.sh"

find_python() {
    local python
    for python in "${TABBAS_PYTHON:-}" "$PROJECT/.venv311/bin/python" "$PROJECT/.venv/bin/python"; do
        if [[ -n $python && -x $python ]]; then PYTHON=$python; return 0; fi
    done
    stop "Python of the project was not found. Say where it is: TABBAS_PYTHON=/path/to/python deploy/mac/send-models.sh ..."
}

need_server send-models.sh "${1:-}"
MODELS=${TABBAS_MODELS:-$PROJECT/models}
find_python
cd "$PROJECT"
say "Checking the model files on this Mac ..."
"$PYTHON" scripts/check_models.py --folder "$MODELS" || stop "the model files on this Mac are not the approved ones. Nothing was sent."

FILES=() SUMS=
while IFS= read -r name; do
    [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || stop "the list of model files cannot be read."
    FILES+=("$MODELS/$name")
    SUMS+="$(checksum "$MODELS/$name")  $name"$'\n'
done < <("$PYTHON" scripts/check_models.py --list)
[[ ${#FILES[@]} -eq 5 ]] || stop "there should be 5 model files and not ${#FILES[@]}."

say "Copying 5 files ..."
rsync -c --partial --progress -e "${SSH[*]}" "${FILES[@]}" "$SERVER:tabbas-models/"
printf '%s' "$SUMS" | on_server sudo tabbas install-models
