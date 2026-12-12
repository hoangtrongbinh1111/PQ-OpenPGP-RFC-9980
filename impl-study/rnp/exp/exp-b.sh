#!/usr/bin/env bash
# Phase b (RNP image): RNP consumes sq's output. See sq-interop.sh.
set -uo pipefail
export PATH=/w/prefix/bin:$PATH LD_LIBRARY_PATH=/w/prefix/lib
W=$(mktemp -d); cd $W
echo; echo "=================== R8b interop: RNP reads sq 1.5.0 output ==================="
rnpkeys --homedir $W --import /out/sq-alice.pub 2>&1 | grep -E "^(pub|sub)|Import" | sed 's/^/   [rnpkeys] /'
rnpkeys --homedir $W --import /out/rnp-bob25.sec 2>&1 | grep -E "Import" | sed 's/^/   [rnpkeys] /'
python3 /w/exp/pkts.py /out/sq-to-rnp.pgp
rnp --homedir $W --password "" -d /out/sq-to-rnp.pgp --output - 2>&1 | sed 's/^/   [rnp -d] /'
echo "   exit=${PIPESTATUS[0]}"
