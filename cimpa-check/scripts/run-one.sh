#!/bin/sh
# Usage: run-one.sh MODE NAME [TIMEOUT_SECONDS]
#   MODE = cimpg  : annotate proof score, CiMPG infers a CiMPA proof, CiMPA checks it
#   MODE = direct : ipsg2cimpa.py translates the proof score, CiMPA checks it
# Appends one line to results-MODE.tsv:
#   name fragments largest-case cimpg_s cimpa_s status discharged not_discharged failed
W=$(cd "$(dirname "$0")/.." && pwd); cd "$W"
MODE=$1; N=$2; TO=${3:-5400}
# one run per (mode, proof) even with several concurrent batches
mkdir -p locks; mkdir locks/$MODE-$N 2>/dev/null || exit 0
SZ=$(python3 scripts/analyze.py model/proofs/$N.cafe | cut -f2,3)
G=-
if [ "$MODE" = cimpg ]; then
  python3 scripts/annotate.py model/proofs/$N.cafe annotated/$N.cafe $N >/dev/null
  python3 scripts/mkinputs.py $N >/dev/null
  rm -f generated/$N.cafe
  s=$(date +%s)
  timeout $TO scripts/cafe.sh cimpg-inputs/$N.cafe 2>&1 | grep -v "^    " > logs/cimpg-$N.log
  G=$(( $(date +%s) - s ))
  if [ ! -s generated/$N.cafe ]; then
    printf '%s\t%s\t%s\t-\tCIMPG-FAIL(timeout %ss?)\t-\t-\t-\n' "$N" "$SZ" "$G" "$TO" >> results-$MODE.tsv; exit 1
  fi
  IN=cimpa-inputs/$N.cafe
else
  python3 scripts/ipsg2cimpa.py $N direct/$N.cafe >/dev/null || { printf '%s\t%s\t-\t-\tTRANSLATE-FAIL\t-\t-\t-\n' "$N" "$SZ" >> results-$MODE.tsv; exit 1; }
  IN=direct/$N.cafe
fi
s=$(date +%s)
# continuation lines (pretty-printed goals, up to GBs) are dropped from the log
timeout $TO scripts/cafe.sh $IN 2>&1 | grep -v "^    " > logs/$MODE-cimpa-$N.log
A=$(( $(date +%s) - s ))
printf '%s\t%s\t%s\t%s\t%s\n' "$N" "$SZ" "$G" "$A" "$(python3 scripts/check-log.py logs/$MODE-cimpa-$N.log)" >> results-$MODE.tsv
