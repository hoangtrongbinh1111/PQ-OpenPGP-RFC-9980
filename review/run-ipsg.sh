#!/bin/sh
# Usage: run-ipsg.sh <spec-dir> <file.cafe> [more files...]
# Loads <spec-dir>/pq.cafe and <spec-dir>/invariants.cafe into IPSG, then each file.
# IPSG needs absolute output paths; inputs were generated under the authors'
# directory, so that prefix is rewritten to this checkout on the fly.
ROOT=$(cd "$(dirname "$0")/.." && pwd)
ORIG=/home/fitmta/binhht/PQOpenPGP
SPEC=$(cd "$1" && pwd); shift
CMDS="load $SPEC/pq.cafe .
load $SPEC/invariants.cafe ."
for f in "$@"; do
  g="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"
  if [ "$ROOT" != "$ORIG" ] && grep -q "$ORIG" "$g"; then
    t=$(mktemp --suffix=.cafe); sed "s|$ORIG|$ROOT|g" "$g" > "$t"; g=$t
  fi
  CMDS="$CMDS
load $g ."
done
cd "$ROOT/tools/${IPSG_DIR:-IPSG-tool}" && printf '%s\nq\n' "$CMDS" | "$ROOT/tools/maude/maude" -no-banner -allow-files ipsg.maude
