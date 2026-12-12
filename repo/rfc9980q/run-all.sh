#!/bin/sh
# Run IPSG on every (or the given) input in parallel; print a summary of false cases.
# Invariants listed in MULTI would be generated with IPSG's multi-lemma search
# (depthTryUseLm = 1, tools/IPSG-tool-d1). The list is now EMPTY: authC, authCE,
# bindCE and bindCM used to need it; they now use the same-state combined lemmas
# authKL, authKEL, bindKEL, bindKML (proofs/*.cafe) and run in default mode.
# Every generated proof is re-checked independently by check-proofs.sh.
cd "$(dirname "$0")"
MULTI=" "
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
