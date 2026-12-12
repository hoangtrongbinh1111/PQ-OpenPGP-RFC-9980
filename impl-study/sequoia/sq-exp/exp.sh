#!/usr/bin/env bash
# Runs INSIDE the container (see ../run.sh). sq = sequoia-sq 1.5.0 built with the OpenSSL back-end.
set -uo pipefail
SQ=/sqbin/sq
E=/e2export                    # certificates exported by ../gocrypto-e23/export.sh
W=$(mktemp -d); cd "$W"
export SEQUOIA_HOME=$W/home-default
pk() { # PKESKs of an encrypted message: recipient key id + algorithm
  $SQ packet dump "$1" 2>&1 | awk '/Public-Key Encrypted Session Key Packet/{p=1;next}
     p&&/Recipient:/{r=$2} p&&/Pk algo:/{sub(/^ *Pk algo: */,""); print "   PKESK to " r "  algo " $0; p=0}'
}
subs() { $SQ inspect "$1" 2>&1 | grep -E "Fingerprint:|Subkey:|Public-key algo|Key flags|Creation time|Expiration|Invalid|Expired|Revoked|Secret key" | sed 's/^ */   /'; }
pubof() { $SQ key delete --cert-file "$1" --output "$2" >/dev/null 2>&1; }   # strip all secrets
hdr() { echo; echo "=================== $* ==================="; }
enc() { # enc OUT "GLOBAL OPTS" RECIPIENT-ARGS...  -> sq's messages (hints removed), exit code, PKESKs
  local out=$1 g=$2; shift 2; rm -f "$out"
  $SQ $g --time $NOW encrypt --without-signature --output "$out" "$@" m.txt 2>&1 \
    | grep -vE "^\s*$|^Hint|Consider|for-self|^ *signed|authentic\.|config\.toml" | sed 's/^/   [sq] /'
  echo "   exit=${PIPESTATUS[0]}"; [ -s "$out" ] && pk "$out"
}
T0=20260101T000000Z; T1=20260201T000000Z; T2=20260301T000000Z; NOW=20260401T000000Z
echo "hello" > m.txt

hdr "S0 versions"
$SQ version 2>&1

hdr "S1 (a) sq key generate, v4 profile, --encryption-algorithm mlkem768-x25519"
$SQ --time $T0 key generate --profile rfc4880 --cipher-suite cv25519 --encryption-algorithm mlkem768-x25519 \
   --own-key --userid "<pq4@example.org>" --without-password --output pq4.key --rev-cert pq4.rev >/dev/null 2>&1
echo "   exit=$?"; subs pq4.key | grep -vE "Creation|Secret"
$SQ inspect pq4.key 2>&1 | grep -m1 -iE "^ *Version|v4|v6" | sed 's/^ */   /'

hdr "S2 (a) migration via sq: v4 cv25519 key + 'sq key subkey add --cipher-suite mldsa65-ed25519 --can-encrypt'"
$SQ --time $T0 key generate --profile rfc4880 --cipher-suite cv25519 --own-key --userid "<bob@example.org>" \
   --without-password --output bob.key --rev-cert bob.rev >/dev/null 2>&1
$SQ --time $T1 key subkey add --cert-file bob.key --cipher-suite mldsa65-ed25519 --can-encrypt universal \
   --without-password --output bob-mig.key 2>&1 | grep -v '^\s*$' | sed 's/^/   [sq] /'
echo "   exit=${PIPESTATUS[0]}"

hdr "S2' (a) migration via sq: 'sq key subkey bind' an existing ID-35 key to a v4 cv25519 cert"
$SQ key import bob.key 2>&1 | tail -1 | sed 's/^/   [sq] /'
$SQ --time $T0 key generate --profile rfc4880 --cipher-suite cv25519 --encryption-algorithm mlkem768-x25519 \
   --own-key --userid "<donor@example.org>" --without-password --output donor.key --rev-cert donor.rev >/dev/null 2>&1
$SQ key import donor.key 2>&1 | tail -1 | sed 's/^/   [sq] /'
BOBFPR=$($SQ inspect bob.key | awk '/Fingerprint:/{print $2; exit}')
DONORKEM=$($SQ inspect donor.key | awk '/Subkey:/{k=$2} /Public-key algo: ML-KEM/{print k}')
$SQ --time $T1 key subkey bind --cert $BOBFPR --key $DONORKEM --can-encrypt universal --output bob-mig.pub 2>&1 \
   | grep -v '^\s*$' | sed 's/^/   [sq] /'
echo "   exit=${PIPESTATUS[0]}"
[ -s bob-mig.pub ] && subs bob-mig.pub

hdr "S3 (b) SINGLE recipient, v4 migration certificate (classical + ID-35 encryption subkeys), default policy"
echo "-- M-sq: sq-made (v4 cv25519 key t0; ID-35 key, created t0, bound by "sq key subkey bind" at t1):"
[ -s bob-mig.pub ] && enc b1.pgp "" --for-file bob-mig.pub
echo "-- M-go: go-crypto-made v4 Ed25519 + X25519 (t0) + ID-35 (t1):"; subs $E/mig-v4.pub.asc | grep -E "Subkey|algo"
$SQ --time $NOW encrypt --without-signature --for-file $E/mig-v4.pub.asc --output b2.pgp m.txt >/dev/null 2>&1; echo "   exit=$?"; pk b2.pgp
echo "-- M-go-renewed: same, X25519 subkey's expiry renewed at t2 (go-crypto then picks X25519):"
$SQ --time $NOW encrypt --without-signature --for-file $E/mig-v4-renewed.pub.asc --output b3.pgp m.txt >/dev/null 2>&1; echo "   exit=$?"; pk b3.pgp
echo "-- M-sq2: sq-made the other way round (ID-35 at generation t0, cv25519 subkey added t1 via 'sq key subkey add'):"
$SQ --time $T1 key subkey add --cert-file pq4.key --cipher-suite cv25519 --can-encrypt universal --without-password --output pq4-mig.key 2>&1 | grep -iE "error" | sed 's/^/   [sq] /'
pubof pq4-mig.key pq4-mig.pub; subs pq4-mig.pub | grep -E "Subkey|algo|flags"
$SQ --time $NOW encrypt --without-signature --for-file pq4-mig.pub --output b4.pgp m.txt >/dev/null 2>&1; echo "   exit=$?"; pk b4.pgp
echo "-- --encrypt-for transport / storage (M-go):"
for p in transport storage; do $SQ --time $NOW encrypt --encrypt-for $p --without-signature --for-file $E/mig-v4.pub.asc --output b-$p.pgp m.txt >/dev/null 2>&1; echo "   $p:"; pk b-$p.pgp; done
echo "-- who can decrypt b2 (M-go message)? holder of ONLY the classical X25519 subkey secret:"
MLKEM=$($SQ inspect $E/mig-v4.sec.asc | awk '/Subkey:/{k=$2} /Public-key algo: ML-KEM/{print k}')
$SQ key subkey delete --cert-file $E/mig-v4.sec.asc --key $MLKEM --output mig-classical-only.key 2>&1 | grep -i error | sed 's/^/   [sq] /'
$SQ inspect mig-classical-only.key 2>&1 | grep -E "Subkey:|Public-key algo|Secret key" | sed 's/^ */   /'
echo -n "   => "; $SQ --time $NOW decrypt --recipient-file mig-classical-only.key b2.pgp 2>&1 | grep -vE "^\s*$" | tr '\n' ' '; echo

hdr "S4 (c) mixed recipients: v6 PQ cert (ML-DSA-65+Ed25519 / ML-KEM-768+X25519) + v4 cv25519 cert"
$SQ --time $T0 key generate --profile rfc9580 --cipher-suite mldsa65-ed25519 --own-key --userid "<carol@example.org>" --without-password --output carol.key --rev-cert carol.rev >/dev/null 2>&1
pubof carol.key carol.pub
$SQ --time $T0 key generate --profile rfc4880 --cipher-suite cv25519 --own-key --userid "<dave@example.org>" --without-password --output dave.key --rev-cert dave.rev >/dev/null 2>&1
pubof dave.key dave.pub
subs carol.pub | grep -E "Public-key algo"
echo "-- full sq stderr for the mixed encryption:"
$SQ --time $NOW encrypt --without-signature --for-file carol.pub --for-file dave.pub --output c.pgp m.txt 2>&1 | grep -v '^\s*$' | sed 's/^/   [sq] /'
echo "   exit=${PIPESTATUS[0]}"; pk c.pgp
$SQ packet dump c.pgp | grep -E "Sym. Encrypted|Version|Symmetric algo|AEAD" | head -4 | sed 's/^ */   /'

hdr "S5 (d) PQ-only policy: classical public-key algorithms = never in sq's config [policy]"
mkdir -p $W/home-pq/config/sq
cat > $W/home-pq/config/sq/config.toml <<'TOML'
[policy.asymmetric_algorithms]
rsa1024 = "never"
rsa2048 = "never"
rsa3072 = "never"
rsa4096 = "never"
elgamal1024 = "never"
elgamal2048 = "never"
elgamal3072 = "never"
elgamal4096 = "never"
nistp256 = "never"
nistp384 = "never"
nistp521 = "never"
brainpoolp256 = "never"
brainpoolp384 = "never"
brainpoolp512 = "never"
cv25519 = "never"
x25519 = "never"
x448 = "never"
TOML
PQ="--home $W/home-pq"
echo "-- (b) single recipient, migration cert M-go:";   enc bd2.pgp "$PQ" --for-file $E/mig-v4.pub.asc
echo "-- (b) single recipient, renewed migration cert M-go-renewed:"; enc bd3.pgp "$PQ" --for-file $E/mig-v4-renewed.pub.asc
[ -s bob-mig.pub ] && { echo "-- (b) single recipient, M-sq:"; enc bd1.pgp "$PQ" --for-file bob-mig.pub; }
echo "-- (c) PQ + classical recipients:";               enc cd.pgp "$PQ" --for-file carol.pub --for-file dave.pub
echo "-- E3b analogue: migration cert with ID-35 subkey stripped (= the original v4 cv25519 cert):"
pubof bob.key bob-classical.pub
echo "   default policy:"; enc s.pgp "" --for-file bob-classical.pub
echo "   PQ-only policy:"; enc sd.pgp "$PQ" --for-file bob-classical.pub

hdr "S6 (e) E2' with a REAL merge: 'sq cert import' genuine cert, then the forged update (both from go-crypto)"
export SEQUOIA_HOME=$W/home-e2
FPR=$($SQ inspect $E/bob-genuine.pub.asc | awk '/Fingerprint:/{print $2; exit}')
echo "-- genuine cert:"; subs $E/bob-genuine.pub.asc | grep -E "Fingerprint|Subkey|algo|Creation"
echo "-- forged update (same primary; attacker's ID-35 subkey, Ed25519 binding made with the primary secret):"
subs $E/forged-update.pub.asc | grep -E "Fingerprint|Subkey|algo|Creation"
echo "-- sq cert import genuine:"; $SQ cert import $E/bob-genuine.pub.asc 2>&1 | grep -E "Imported|imported|updated" | sed 's/^ */   /'
echo "-- sq cert import forged update:"; $SQ cert import $E/forged-update.pub.asc 2>&1 | grep -E "Imported|imported|updated" | sed 's/^ */   /'
$SQ cert export --cert $FPR > merged.pub 2>/dev/null
echo "-- certificate in sq's cert store after the merge:"; subs merged.pub | grep -E "Fingerprint|Subkey|algo|Creation"
echo "-- sq encrypt --for $FPR (cert taken from the store):"
enc e.pgp "" --for $FPR
echo -n "   attacker (Bob's primary secret + its own ID-35 subkey) decrypts: "; $SQ --time $NOW decrypt --recipient-file $E/attacker.sec.asc e.pgp 2>&1 | grep -E "hello|Error|rror" | tr '\n' ' '; echo
echo -n "   Bob (genuine secret keys) decrypts:                             "; $SQ --time $NOW decrypt --recipient-file $E/bob.sec.asc e.pgp 2>&1 | grep -E "hello|Error|rror" | tr '\n' ' '; echo
echo "-- same, PQ-only policy (does not help: both subkeys are ID 35):"
cp -r $W/home-pq/config $W/home-e2/ 2>/dev/null; enc ep.pgp "" --for $FPR
echo "-- E2 (no stored cert): sq encrypt --for-file forged-update alone:"
SEQUOIA_HOME=$W/home-fresh enc e2.pgp "" --for-file $E/forged-update.pub.asc
echo -n "   attacker decrypts: "; $SQ --time $NOW decrypt --recipient-file $E/attacker.sec.asc e2.pgp 2>&1 | grep -E "hello|rror" | tr '\n' ' '; echo
echo -n "   Bob decrypts:      "; $SQ --time $NOW decrypt --recipient-file $E/bob.sec.asc e2.pgp 2>&1 | grep -E "hello|rror" | tr '\n' ' '; echo
