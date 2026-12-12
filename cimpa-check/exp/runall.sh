#!/bin/sh
cd "$(dirname "$0")/.."
V=${V:-v6}
for n in "$@"; do
 ( s=$(date +%s); timeout 7200 scripts/cafe.sh exp/$V/$n.cafe 2>&1 | grep -v "^    " > exp/$V/$n.log; echo "$n $(( $(date +%s) - s )) $(python3 scripts/check-log.py exp/$V/$n.log)" >> exp/$V/results.txt ) &
done
wait
