#!/bin/sh
# Usage: run-hand.sh NAME   -- CiMPA check of handwritten/NAME.cafe, appends to results-hand.tsv
W=$(cd "$(dirname "$0")/.." && pwd); cd "$W"
N=$1
s=$(date +%s)
timeout 3600 scripts/cafe.sh handwritten/$N.cafe 2>&1 | grep -v "^    " > logs/hand-cimpa-$N.log
A=$(( $(date +%s) - s ))
printf '%s\t%s\t%s\n' "$N" "$A" "$(python3 scripts/check-log.py logs/hand-cimpa-$N.log)" >> results-hand.tsv
