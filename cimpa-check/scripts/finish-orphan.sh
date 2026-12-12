#!/bin/sh
# Usage: finish-orphan.sh NAME "START-DATE"
# Waits for a detached `cafe.sh direct/NAME.cafe` run, then appends its result line.
W=$(cd "$(dirname "$0")/.." && pwd); cd "$W"
N=$1; S=$(date -d "$2" +%s)
while pgrep -f "scripts/cafe.sh direct/$N.cafe" >/dev/null; do sleep 30; done
E=$(stat -c %Y logs/direct-cimpa-$N.log)
SZ=$(python3 scripts/analyze.py model/proofs/$N.cafe | cut -f2,3)
printf '%s\t%s\t-\t%s\t%s\n' "$N" "$SZ" "$((E - S))" "$(python3 scripts/check-log.py logs/direct-cimpa-$N.log)" >> results-direct.tsv
