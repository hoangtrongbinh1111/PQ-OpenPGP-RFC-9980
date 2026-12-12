#!/bin/sh
# Run IPSG on every (or the given) input in parallel; print a summary of false cases.
# Invariants listed in MULTI need two lemmas in one case: they are generated with
# IPSG's multi-lemma search switched on (depthTryUseLm = 1, tools/IPSG-tool-d1).
# Every generated proof is re-checked independently by check-proofs.sh.
cd "$(dirname "$0")"
MULTI=" authC authCE bindCE bindCM "
NAMES=${*:-$(ls inputs | sed 's/input-//;s/\.cafe//')}
for n in $NAMES; do
  case "$MULTI" in *" $n "*) IPSG=IPSG-tool-d1 ;; *) IPSG=IPSG-tool ;; esac
  ( ulimit -s unlimited; IPSG_DIR=$IPSG timeout 3600 ../../review/run-ipsg.sh . inputs/input-$n.cafe > logs/$n.log 2>&1 ) &
done
wait
for n in $NAMES; do
  f=$(grep -c "a false case" logs/$n.log); s=$(grep -c "Proof saved" logs/$n.log)
  echo "$n: false_cases=$f saved=$s"
done
