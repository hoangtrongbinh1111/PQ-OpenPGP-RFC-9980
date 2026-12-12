#!/bin/sh
# Independently re-runs every proof score in proofs/ with the DEFAULT IPSG and
# reports any `red` whose result is not `true`, and any case IPSG left without
# a verdict (an empty "-->" comment).
cd "$(dirname "$0")"
FILES=${*:-$(ls proofs/*.cafe)}
for f in $FILES; do
  ( ulimit -s unlimited; IPSG_DIR=IPSG-tool ../../review/run-ipsg.sh . $f > logs/check-$(basename $f .cafe).log 2>&1 ) &
done
wait
for f in $FILES; do
  n=$(basename $f .cafe); L=logs/check-$n.log
  tot=$(grep -c "^reduce" $L); ok=$(grep -c "^Result: true : Bool" $L)
  nv=$(grep -c "^--> *$" $f)
  st=OK; [ "$tot" = "$ok" ] && [ "$tot" -gt 0 ] && [ "$nv" = 0 ] || st=FAIL
  echo "$st $n: $ok/$tot reductions true, $nv case(s) without verdict"
done
