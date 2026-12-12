#!/usr/bin/env bash
# Runs INSIDE pqopenpgp-rnp-build with ../../rnp mounted at /w (RNP main 27e3d7c, Botan 3.12, PQC on). /x = exchange.
# usage: rnp.sh keys | verify
set -uo pipefail
export PATH=/w/prefix/bin:$PATH LD_LIBRARY_PATH=/w/prefix/lib
X=/x; mkdir -p $X/fwd $X/sec; cd $X/sec; echo "hello from A" > m.txt
K() { local h=$X/sec/rnp_$1; shift; mkdir -p $h; rnpkeys --homedir $h --password "" "$@"; }   # K <identity> args
R() { local h=$X/sec/rnp_$1; shift; rnp --homedir $h --password "" "$@"; }
case "$1" in
keys)
  echo "== R-I1 RNP keys (rnpkeys --expert option 25: v6 ML-DSA-65+Ed25519 / ML-KEM-768+X25519)"
  rnp --version 2>&1 | head -1 | sed 's/^/   /'
  for n in rnpA rnpB rnpC; do echo 25 | K $n --generate-key --expert --userid "<$n@example.org>" >/dev/null 2>&1; K $n --export-key $n > $X/$n.pub; done
  K rnpB --export-key --secret rnpB > $X/sec/rnpB.sec; cp $X/rnpC.pub $X/C-rnp.pub; K rnpA --import $X/rnpB.pub >/dev/null 2>&1
  echo "== R-I1 (a) rnp -s -e -r B -u A (sign+encrypt, default options)"
  R rnpA -s -e -u rnpA -r rnpB m.txt --output rnp-AtoB.pgp 2>&1 | sed 's/^/   [rnp] /'; echo "   exit=${PIPESTATUS[0]}"
  echo "== R-I1 (c) rnp -s (sign only):"
  R rnpA -s -u rnpA m.txt --output $X/noirf_rnpA.inner 2>&1 | sed 's/^/   [rnp] /'
  ;;
verify)
  echo "== R-V RNP as receiver C (rnpC): rnp -d with C's secret key and the signer's certificate imported"
  for f in $X/fwd/*__C-rnp.pgp; do
    n=$(basename $f .pgp); a=${n%%__*}; a=${a#*_}
    T=$(mktemp -d); cp -r $X/sec/rnp_rnpC/. $T/; rnpkeys --homedir $T --import $X/$a.pub >/dev/null 2>&1
    echo "-- $n (signer $a):"; rnp --homedir $T --password "" -d $f --output - 2>&1 | grep -v -E "^\s+[0-9a-f]{40,}$" | sed 's/^/   [rnp -d] /'
    echo "   exit=${PIPESTATUS[0]}"
  done
  ;;
esac
chmod -R a+rwX $X 2>/dev/null || true
