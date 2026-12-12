#!/bin/sh
# Usage: batch.sh MODE JOBS TIMEOUT [NAMES...]
# Runs run-one.sh MODE on every IPSG-generated proof (or NAMES) in increasing
# order of the largest induction case (proof-sizes.tsv), JOBS at a time.
W=$(cd "$(dirname "$0")/.." && pwd); cd "$W"
MODE=$1; J=$2; TO=$3; shift 3
NAMES=${*:-$(cut -f1 proof-sizes.tsv)}
echo $NAMES | tr ' ' '\n' | xargs -P $J -I{} scripts/run-one.sh $MODE {} $TO
