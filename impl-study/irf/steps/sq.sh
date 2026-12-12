#!/usr/bin/env bash
# Runs INSIDE pqopenpgp-seq-runtime (sq 1.5.0 / sequoia-openpgp 2.4.1 / OpenSSL). /x = shared exchange dir.
# usage: sq.sh keys | unwrap-rnp | verify
set -uo pipefail
SQ=/sqbin/sq; X=/x; export SEQUOIA_HOME=$X/sec/sqhome; mkdir -p $X/sec $X/fwd
cd $X/sec; echo "hello from A" > m.txt
irf() { $SQ packet dump "$1" 2>&1 | grep -E "^(One-Pass|Literal|Signature|Compressed|Padding)|Version:|Pk algo|Intended Recipient|Issuer Fingerprint" | sed 's/^ */      /'; }
gen() { $SQ key generate --profile rfc9580 --cipher-suite $2 --userid "<$1@example.org>" --without-password \
        --own-key --output $1.sec --rev-cert $1.rev >/dev/null 2>&1; $SQ key delete --cert-file $1.sec --output $X/$1.pub >/dev/null 2>&1; }
case "$1" in
keys)
  echo "== S-I1 sq: keys (rfc9580 profile)"; $SQ version 2>&1 | head -3 | sed 's/^/   /'
  gen sqA-pq mldsa65-ed25519; gen sqA-ed cv25519; gen sqB mldsa65-ed25519; gen sqC mldsa65-ed25519; cp $X/sqC.pub $X/C-sq.pub
  for k in sqA-pq sqA-ed sqB sqC; do echo "   $k: $($SQ inspect $X/$k.pub 2>&1 | grep -m1 'Public-key algo' | sed 's/^ *//')"; done
  echo "== S-I1 (a) sq encrypt --for B --signer A (default options), B unwraps with 'sq packet decrypt':"
  for a in sqA-pq sqA-ed; do
    $SQ encrypt --for-file $X/sqB.pub --signer-file $a.sec --output m-$a.pgp m.txt 2>/dev/null
    $SQ packet decrypt --recipient-file sqB.sec --binary --output $X/irf_$a.inner m-$a.pgp >/dev/null 2>&1
    echo "   signer $a -> inner packets:"; irf $X/irf_$a.inner
    echo "   B fingerprint: $($SQ inspect $X/sqB.pub 2>&1 | grep -m1 Fingerprint | sed 's/^ *//')"
  done
  echo "== S-I1 (c) sq sign --message (sign only, no encryption):"
  for a in sqA-pq sqA-ed; do
    $SQ sign --message --signer-file $a.sec --binary --output $X/noirf_$a.inner m.txt 2>/dev/null
    echo "   signer $a:"; irf $X/noirf_$a.inner | grep -E "Signature|Intended|Issuer"
  done
  echo "== S-I2 control: sqA-pq encrypts+signs directly to C (sqC):"
  $SQ encrypt --for-file $X/sqC.pub --signer-file sqA-pq.sec --output $X/fwd/direct_sqA-pq__C-sq.pgp m.txt 2>/dev/null; echo "   exit=$?"
  ;;
unwrap-rnp)
  echo "== S-R sq unwraps RNP's sign+encrypt message with B's RNP secret key (forwarder tooling):"
  $SQ packet decrypt --recipient-file $X/sec/rnpB.sec --binary --output $X/eng_rnpA.inner $X/sec/rnp-AtoB.pgp 2>&1 | grep -v "^\s*$" | sed 's/^/   [sq] /'
  echo "   inner packets (RNP signature subpackets):"; irf $X/eng_rnpA.inner
  echo "   RNP sign-only message (rnp -s):"; irf $X/noirf_rnpA.inner
  ;;
verify)
  echo "== S-V sq as receiver C (sqC): sq decrypt --recipient-file C --signer-file A"
  for f in $X/fwd/*__C-sq.pgp; do
    n=$(basename $f .pgp); a=${n%%__*}; a=${a#*_}
    echo "-- $n (signer cert $a.pub):"
    $SQ decrypt --recipient-file sqC.sec --signer-file $X/$a.pub $f 2>&1 | grep -v "^\s*$" | sed 's/^/   [sq] /'; echo "   exit=${PIPESTATUS[0]}"
  done
  ;;
esac
chmod -R a+rwX $X 2>/dev/null || true
