#!/bin/sh
# Usage: cafe.sh <input.cafe>   -- run one input file in IPSG/CafeInMaude 3.
# ROOT is the checkout root that holds tools/ and cimpa-check/ (computed from this
# script's location). The .cafe inputs load the model by absolute path, because
# CafeInMaude runs in tools/IPSG-tool; they were generated under the authors'
# directory ORIG. If this checkout is elsewhere, that prefix is rewritten on the fly
# in a temporary copy of the input, as review/run-ipsg.sh does.
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
ORIG=/home/fitmta/binhht/PQOpenPGP
IN=$(realpath "$1")
if [ "$ROOT" != "$ORIG" ] && grep -q "$ORIG" "$IN"; then
  T=$(mktemp --suffix=.cafe); trap 'rm -f "$T"' EXIT
  sed "s|$ORIG|$ROOT|g" "$IN" > "$T"; IN=$T
fi
ulimit -s unlimited
cd "$ROOT/tools/IPSG-tool" && printf 'load %s .\nq\n' "$IN" | "$ROOT/tools/maude/maude" -no-banner -allow-files ipsg.maude
