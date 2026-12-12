#!/bin/bash
# One-shot reproduction of every result (needs tools/maude, tools/IPSG-tool and
# tools/IPSG-tool-d1 = IPSG with multi-lemma search on, depthTryUseLm = 1).
#   1. counterexamples against the ORIGINAL model (pq.cafe / invariants.cafe)
#   2. IPSG on the original inv8 input, with only the unsound kcombine axiom fixed
#   3. re-check every proof score of the corrected model (v2) and the IRF variant
#   4. scenario checks (non-vacuity, no forward secrecy, forwarding attack)
#   5-8. v3: RFC 9980 combiner + extended (NIST-derived) threat model
#   9-10. rfc9980: certificate-based sending
#   11-14. rfc9980q (paper model): quantum time, legacy/mixed recipients, mutants
ROOT=$(cd "$(dirname "$0")/.." && pwd); R=$ROOT/review; cd "$ROOT/repo"
echo "== 1. counterexamples on the original model (all 'expect false' must be false)"
grep -v "^in " $R/ce-soundness.cafe > $R/.ce.cafe
$R/run-ipsg.sh . $R/.ce.cafe 2>&1 | awk '/^reduce/{r=$2} /^Result/{print "  " r " => " $2}' | grep -E "inv8|inv3|fwdSe|keySe|auth"
echo "== 2. original inv8 input on the model with the kcombine axiom fixed"
mkdir -p $R/orig-on-fixed
sed "s#/Users/boninjp/thesis/pq/inv/#$R/orig-on-fixed/#" inputs/input-8.cafe > $R/orig-on-fixed/input-8.cafe
( ulimit -s unlimited; $R/run-ipsg.sh v2 $R/orig-on-fixed/input-8.cafe 2>&1 ) | grep -E "a false case|Finish inv"
echo "== 3a. corrected model v2 (authC is EXPECTED to fail: forwarding attack)"
v2/check-proofs.sh
echo "== 3b. IRF variant (everything must be OK)"
v2-irf/check-proofs.sh
echo "== 4. scenarios"
for d in v2 v2-irf; do echo "-- $d"; $R/run-ipsg.sh $d $R/scenarios-$d.cafe 2>&1 | grep -E "^Result"; done
echo "== 5. v3 (RFC 9980 combiner, IRF, extended threat model T1-T6)"
echo "   (bind4 is EXPECTED to fail: key substitution on v4 subkeys)"
v3/check-proofs.sh
echo "== 6. v3 scenarios S1-S7 (compare with the expected values in the file)"
paste <(grep -E "^  red" $R/scenarios-v3.cafe | sed 's/.*-- /   expect /') \
      <($R/run-ipsg.sh v3 $R/scenarios-v3.cafe 2>&1 | grep -E "^Result")
echo "== 7. forwarding (S8): auth2 false on v3-noirf, true on v3"
for d in v3-noirf v3; do echo "-- $d"; $R/run-ipsg.sh $d $R/scenarios-v3-fwd.cafe 2>&1 | grep -E "^Result"; done
echo "== 8. v3-noirf: IPSG finds the forwarding attack in authC (send case)"
( cd v3-noirf && ./run-all.sh authC )
echo "== 9. certificate model repo/rfc9980 (expected FAIL = counterexamples: authSingle, bind4, G4q)"
rfc9980/check-proofs.sh
echo "== 10. scenarios on repo/rfc9980"
$R/run-ipsg.sh rfc9980 $R/scenarios-rfc9980.cafe > $R/.sc.log 2>&1; python3 $R/check-scenarios.py $R/scenarios-rfc9980.cafe $R/.sc.log
echo "== 11. PAPER MODEL repo/rfc9980q (quantum time, legacy and mixed recipients)"
echo "   (expected FAIL = counterexamples: authSingle, bind4, G4q, keyCQ, keyMixQ)"
rfc9980q/check-proofs.sh
echo "== 12. paper scenarios (non-vacuity, T3 coverage, attacks A1-A6, HNDL, downgrade, policy)"
$R/run-ipsg.sh rfc9980q $R/scenarios-q.cafe > $R/.sq.log 2>&1; python3 $R/check-scenarios.py $R/scenarios-q.cafe $R/.sq.log
echo "== 13. forwarding: auth2 true with IRF (rfc9980q), false without (mutant M6)"
python3 $R/make-mutants.py M6-noIRF > /dev/null
for d in rfc9980q mutants/M6-noIRF; do echo "-- $d"; $R/run-ipsg.sh $d $R/scenarios-fwd.cafe 2>&1 | grep -E "^Result" | tail -1; done
echo "== 14. mutation tests on rfc9980q (all invariants except keyMixQ, which is a known counterexample"
echo "   and slow to generate); set SKIP_MUTANTS=1 to skip"
if [ -z "$SKIP_MUTANTS" ]; then
  python3 $R/make-mutants.py > /dev/null
  for m in M1-noMLKss M2-noECDHss M3-noECDHctpk M4-noLongTermGuard M5-noFreshML M6-noIRF M7-noQdayGuard M8-noPolicy M9-noQdayGuardX; do
    echo "-- $m (beyond baseline authSingle/bind4/G4q/keyCQ):"
    ( cd mutants/$m && ./run-all.sh $(ls inputs | sed 's/input-//;s/\.cafe//' | grep -v '^keyMixQ$') ) |
      grep -v "false_cases=0" | grep -v "^authSingle:\|^bind4:\|^G4q:\|^keyCQ:"
  done
fi
