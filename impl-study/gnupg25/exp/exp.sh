#!/usr/bin/env bash
# Runs INSIDE pqopenpgp-gnupg-runtime with ./prefix mounted at /work/prefix (see ../run.sh).
set -uo pipefail
export PATH=/work/prefix/bin:$PATH LD_LIBRARY_PATH=/work/prefix/lib
W=$(mktemp -d); cd $W; echo hello > m.txt
E=/e2export
hdr() { echo; echo "=================== $* ==================="; }
home() { mkdir -m700 -p $W/$1; echo $W/$1; }
G() { local h=$1; shift; gpg --homedir $h --batch --pinentry-mode loopback --passphrase "" --trust-model always "$@"; }
pk() { mkdir -m700 -p $W/empty; gpg --homedir $W/empty --batch --allow-9980 --list-packets "$1" 2>/dev/null | grep -E "^:pubkey enc packet|^:encrypted data packet|^:aead encrypted packet|^:symkey|^\s+version [0-9], cipher" | sed 's/^/   /'; }
keys() { G $1 --list-keys --with-subkey-fingerprint --with-colons "$2" 2>/dev/null | awk -F: '/^(pub|sub)/{printf "   %s algo=%s %s created=%s expires=%s caps=%s keyid=%s", $1,$4,$17,$6,$7,$12,$5} /^fpr/{print " fpr=" $10}'; }
pkts() { G $1 --export "$2" | gpg --homedir $W/empty --list-packets 2>/dev/null | grep -A1 -E "^:public (sub )?key packet" | grep -E "version" | sed 's/^\s*/   /'; }
fpr() { G $1 --list-keys --with-colons "$2" 2>/dev/null | awk -F: '/^fpr/{print $10; exit}'; }
subfpr() { G $1 --list-keys --with-colons "$2" 2>/dev/null | awk -F: -v a=$3 '/^sub/{s=($4==a)} /^fpr/&&s{print $10; s=0}' | tail -1; }
enc() { local h=$1 out=$2; shift 2; rm -f $out
  G $h "$@" -o $out -e m.txt 2>&1 | sed 's/^/   [gpg] /'; echo "   exit=${PIPESTATUS[0]}"; [ -s $out ] && pk $out; }

hdr "G0 version and PQC-related options"
gpg --version | sed -n '1,2p;/Pubkey/p'
gpg --dump-options | grep -E "pqc|compliance" | tr '\n' ' '; echo

hdr "G1 (a) default 'pqc' key and a v4 migration key"
A=$(home alice); G $A --quick-gen-key "<alice@example.org>" pqc >/dev/null 2>&1
echo "-- gpg --quick-gen-key ... pqc :"; keys $A alice; pkts $A alice
B=$(home bob); G $B --quick-gen-key "<bob@example.org>" ed25519 cert >/dev/null 2>&1
BF=$(fpr $B bob)
G $B --quick-add-key $BF ed25519 sign >/dev/null 2>&1
G $B --quick-add-key $BF cv25519 encr >/dev/null 2>&1
G $B --export -a $BF > bob-classical.pub          # Bob's v4 cert BEFORE migration (= stripped view)
sleep 2
echo "-- quick-add-key ky768_cv25519 encr on the existing v4 ed25519 key:"
G $B --quick-add-key $BF ky768_cv25519 encr 2>&1 | sed 's/^/   [gpg] /'; echo "   exit=${PIPESTATUS[0]}"
keys $B bob; pkts $B bob
G $B --export -a $BF > bob-mig.pub

hdr "G2 (b) single recipient, migration cert (cv25519 t0, Kyber t0+2s)"
S=$(home sender); G $S --import bob-mig.pub 2>&1 | grep -E "imported|processed" | sed 's/^/   [gpg] /'
echo "-- default:"; enc $S b1.gpg -r $BF
echo "-- --require-pqc-encryption:"; enc $S b2.gpg --require-pqc-encryption -r $BF
echo "-- after Bob renews ONLY the cv25519 subkey's expiry (new binding sig):"
CVF=$(subfpr $B bob 18); sleep 2
G $B --quick-set-expire $BF 5y $CVF 2>&1 | sed 's/^/   [gpg] /'
G $B --export -a $BF > bob-renewed.pub
S2=$(home sender2); G $S2 --import bob-renewed.pub >/dev/null 2>&1; keys $S2 bob
echo "   default:"; enc $S2 b3.gpg -r $BF
echo "   --require-pqc-encryption:"; enc $S2 b4.gpg --require-pqc-encryption -r $BF
echo "-- other order: Kyber subkey first, cv25519 subkey added later:"
O=$(home other); G $O --quick-gen-key "<olga@example.org>" ed25519 cert >/dev/null 2>&1; OF=$(fpr $O olga)
G $O --quick-add-key $OF ky768_cv25519 encr >/dev/null 2>&1; sleep 2; G $O --quick-add-key $OF cv25519 encr >/dev/null 2>&1
keys $O olga
echo "   default:"; enc $O o1.gpg -r $OF
echo "   --require-pqc-encryption:"; enc $O o2.gpg --require-pqc-encryption -r $OF

hdr "G3 stripped: sender only has Bob's cert without the Kyber subkey"
S3=$(home sender3); G $S3 --import bob-classical.pub >/dev/null 2>&1
echo "   default:"; enc $S3 s1.gpg -r $BF
echo "   --require-pqc-encryption:"; enc $S3 s2.gpg --require-pqc-encryption -r $BF

hdr "G4 (c) mixed recipients: default 'pqc' key (alice) + classical v4 cv25519 key (dave)"
D=$(home dave); G $D --quick-gen-key "<dave@example.org>" future-default >/dev/null 2>&1; DF=$(fpr $D dave); AF=$(fpr $A alice)
G $D --export -a $DF | G $A --import >/dev/null 2>&1
echo "   default:"; enc $A c1.gpg -r $AF -r $DF
echo "   --require-pqc-encryption:"; enc $A c2.gpg --require-pqc-encryption -r $AF -r $DF

hdr "G5 (e) forged-subkey update merged by gpg --import"
echo "-- attacker: Bob's public cert + ONLY Bob's primary secret (subkey secrets deleted), adds its own Kyber subkey"
X=$(home attacker)
G $B --export-secret-keys $BF | G $X --import >/dev/null 2>&1
for sf in $(G $X --list-keys --with-colons $BF | awk -F: '/^sub/{s=1} /^fpr/&&s{print $10}'); do
  G $X --yes --delete-secret-keys "$sf!" >/dev/null 2>&1; done
G $X --list-secret-keys $BF 2>&1 | grep -E "^(sec|ssb)" | sed 's/^/   /'
sleep 2
G $X --quick-add-key $BF ky768_cv25519 encr 2>&1 | sed 's/^/   [gpg] /'
G $X --export -a $BF > forged-update.pub
echo "-- sender imports the genuine cert, then the forged update:"
F=$(home sender5)
G $F --import bob-mig.pub 2>&1 | grep -E "imported|new subkeys|processed|unchanged" | sed 's/^/   [gpg] /'
G $F --import forged-update.pub 2>&1 | grep -E "imported|new subkeys|processed|unchanged|key" | sed 's/^/   [gpg] /'
keys $F bob
echo "-- default:"; enc $F e1.gpg -r $BF
echo -n "   attacker decrypts: "; G $X -d e1.gpg 2>/dev/null || echo FAILED
echo -n "   Bob decrypts:      "; G $B -d e1.gpg 2>/dev/null || echo FAILED
echo "-- --require-pqc-encryption:"; enc $F e2.gpg --require-pqc-encryption -r $BF

hdr "G6 RFC 9980 ID-35 certificates from go-crypto imported into gpg WITHOUT --allow-9980 (default)"
R=$(home rfc)
G $R --import $E/bob-genuine.pub.asc 2>&1 | sed 's/^/   [gpg] /'
keys $R bob
G $R --import $E/mig-v4.pub.asc 2>&1 | sed 's/^/   [gpg] /'
keys $R mia
MF=$(fpr $R mia); [ -n "$MF" ] && { echo "   encrypt to go-crypto migration cert (X25519 + ID 35):"; enc $R r1.gpg -r $MF; }

hdr "G7 --allow-9980 (new in 2.5.23): RFC 9980 code points"
G9() { local h=$1; shift; G $h --allow-9980 "$@"; }
echo "-- (a) default 'pqc9980' key:"
P=$(home p9980); G9 $P --quick-gen-key "<p9980@example.org>" pqc9980 2>&1 | grep -iE "error|fail" | sed 's/^/   [gpg] /'
G9 $P --list-keys --with-colons p9980 2>/dev/null | awk -F: '/^(pub|sub)/{print "   " $1 " algo=" $4 " " $17 " caps=" $12}'
G9 $P --export p9980 | gpg --homedir $W/empty --list-packets 2>/dev/null | grep -A1 -E "^:public (sub )?key packet" | grep version | sed 's/^\s*/   /'
echo "-- (a) add an ML-KEM-768+X25519 (mlk768) subkey to the existing v4 ed25519 key of bob:"
G9 $B --quick-add-key $BF mlk768 encr 2>&1 | sed 's/^/   [gpg] /'; echo "   exit=${PIPESTATUS[0]}"
G9 $B --list-keys --with-colons $BF 2>/dev/null | awk -F: '/^(pub|sub)/{print "   " $1 " algo=" $4 " " $17 " caps=" $12}'
G9 $B --export $BF | gpg --homedir $W/empty --list-packets 2>/dev/null | grep -A1 -E "^:public (sub )?key packet" | grep version | sed 's/^\s*/   /'
echo "-- (b) go-crypto v4 migration cert (Ed25519 27 / X25519 25 t0 / ID-35 t1), and the same after renewing X25519's expiry:"
R9=$(home rfc9980)
G9 $R9 --import $E/mig-v4.pub.asc 2>&1 | grep -E "imported|processed|error|unsupported" | sed 's/^/   [gpg] /'
MF=$(fpr $R9 mia); keys $R9 mia
echo "   default:";                 enc $R9 r1.gpg --allow-9980 -r $MF
echo "   --require-pqc-encryption:"; enc $R9 r2.gpg --allow-9980 --require-pqc-encryption -r $MF
R9b=$(home rfc9980b); G9 $R9b --import $E/mig-v4-renewed.pub.asc >/dev/null 2>&1
echo "   renewed, default:";         enc $R9b r3.gpg --allow-9980 -r $MF
echo "-- (e) E2' with go-crypto's exact packets: gpg --import genuine ID-35 cert, then the forged update"
V=$(home e2v)
G9 $V --import $E/bob-genuine.pub.asc 2>&1 | grep -E "imported|processed|error|unsupported|valid" | sed 's/^/   [gpg] /'
G9 $V --import $E/forged-update.pub.asc 2>&1 | grep -E "imported|new subkey|processed|unchanged|error|valid" | sed 's/^/   [gpg] /'
VF=$(fpr $V bob); keys $V bob
echo "   default:";                  enc $V v1.gpg --allow-9980 -r $VF
echo "   --require-pqc-encryption:"; enc $V v2.gpg --allow-9980 --require-pqc-encryption -r $VF
VA=$(home e2v-att); G9 $VA --import $E/attacker.sec.asc >/dev/null 2>&1
VB=$(home e2v-bob); G9 $VB --import $E/bob.sec.asc >/dev/null 2>&1
echo "   attacker (gpg, attacker.sec.asc imported) decrypts v1:"; G9 $VA -d v1.gpg 2>&1 | sed 's/^/      /'
echo "   Bob (gpg, bob.sec.asc imported) decrypts v1:"; G9 $VB -d v1.gpg 2>&1 | sed 's/^/      /'
cp v1.gpg /out/gpg-e2v.gpg 2>/dev/null
echo "-- control: gpg-native mlk768 subkey on a v4 ed25519 key, encrypt+decrypt round trip:"
N=$(home native); G $N --quick-gen-key "<n@example.org>" ed25519 cert >/dev/null 2>&1; NF=$(fpr $N n@example.org)
G9 $N --quick-add-key $NF mlk768 encr >/dev/null 2>&1
enc $N n1.gpg --allow-9980 -r $NF
echo "   decrypt:"; G9 $N -d n1.gpg 2>&1 | sed 's/^/      /'
echo "-- (c) mixed: go-crypto ID-35 cert (genuine Bob, imported in a fresh home) + classical cv25519 (dave):"
M=$(home mixed9980); G9 $M --import $E/bob-genuine.pub.asc >/dev/null 2>&1; G $D --export -a $DF | G $M --import >/dev/null 2>&1
echo "   default:";                  enc $M x1.gpg --allow-9980 -r $VF -r $DF
echo "   --require-pqc-encryption:"; enc $M x2.gpg --allow-9980 --require-pqc-encryption -r $VF -r $DF
exit 0
