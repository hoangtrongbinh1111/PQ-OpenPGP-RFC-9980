#!/usr/bin/env bash
# Runs INSIDE pqopenpgp-seq-runtime (sq 1.5.0, sequoia-openpgp 2.4.1, OpenSSL back-end) with RNP's outputs in /out.
# Phase "a": sq consumes RNP's packets and produces packets for RNP; phase "b" (exp-b.sh, RNP image) consumes those.
set -uo pipefail
SQ=/sqbin/sq; W=$(mktemp -d); cd $W; export SEQUOIA_HOME=$W/h; NOW=20260401T000000Z
hdr() { echo; echo "=================== $* ==================="; }
hdr "R8a interop: sq 1.5.0 reads RNP output"
$SQ version 2>&1 | head -3 | sed 's/^/   /'
echo "-- sq inspect RNP option-25 cert (v6 ML-DSA-65+Ed25519 / ML-KEM-768+X25519):"
$SQ inspect /out/rnp-bob25.pub 2>&1 | grep -E "Fingerprint|Public-key algo|Key flags|Invalid|Subkey" | sed 's/^ */   /'
echo "-- sq decrypt + verify RNP's sign+encrypt message (v6 PKESK + SEIPD v2):"
$SQ --time $NOW decrypt --recipient-file /out/rnp-bob25.sec --signer-file /out/rnp-bob25.pub /out/rnp-signenc.pgp 2>&1 | grep -v "^\s*$" | sed 's/^/   [sq] /'
echo "   exit=${PIPESTATUS[0]}"
echo "-- sq verify RNP's detached composite signature:"
$SQ --time $NOW verify --signer-file /out/rnp-bob25.pub --signature-file /out/rnp-detached.sig /out/m.txt 2>&1 | grep -v "^\s*$" | sed 's/^/   [sq] /'
echo "   exit=${PIPESTATUS[0]}"
echo "-- sq decrypt RNP's E2 message (v3 PKESK to the forged ID-35 subkey) with the attacker's RNP secret key:"
$SQ --time $NOW decrypt --recipient-file /out/rnp-attacker-v4.sec /out/rnp-e2v4.pgp 2>&1 | grep -v "^\s*$" | sed 's/^/   [sq] /'
echo "   exit=${PIPESTATUS[0]}"
for c in rnp-v6-with-v4-subkeys rnp-e3e rnp-forgedv6; do
  echo "-- sq inspect $c.pub (v6 primary; RNP's add-subkey made v4 subkey packets):"
  $SQ --time $NOW inspect /out/$c.pub 2>&1 | grep -E "Subkey|Public-key algo|Invalid|Key flags|rror|v4|version" | sed 's/^ */   /'
  echo "   sq encrypt --for-file $c.pub:"
  $SQ --time $NOW encrypt --without-signature --for-file /out/$c.pub --output $c.sq.pgp /out/m.txt 2>&1 | grep -vE "^\s*$|^ *Hint|Consider|sq " | sed 's/^/      [sq] /'
  echo "      exit=${PIPESTATUS[0]}"; [ -s $c.sq.pgp ] && $SQ packet dump $c.sq.pgp 2>&1 | grep -E "Recipient|Pk algo" | sed 's/^ */      /'
done
hdr "R8a' sq produces packets for RNP"
$SQ key generate --profile rfc9580 --cipher-suite mldsa65-ed25519 --userid "<sqalice@example.org>" \
   --without-password --own-key --output /out/sq-alice.sec --rev-cert $W/rev >/dev/null 2>&1; echo "   sq key generate exit=$?"
$SQ key delete --cert-file /out/sq-alice.sec --output /out/sq-alice.pub >/dev/null 2>&1
$SQ encrypt --for-file /out/rnp-bob25.pub --signer-file /out/sq-alice.sec --output /out/sq-to-rnp.pgp /out/m.txt >/dev/null 2>&1
echo "   sq encrypt+sign to RNP cert exit=$?"; $SQ packet dump /out/sq-to-rnp.pgp 2>&1 | grep -E "Packet|Version|Pk algo" | head -6 | sed 's/^ */   /'
chmod -R a+rX /out
