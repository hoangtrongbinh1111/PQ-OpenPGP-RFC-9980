#!/usr/bin/env bash
# Runs INSIDE pqopenpgp-rnp-build with ./ (impl-study/rnp) mounted at /w, ../sequoia/e2-export at /e2export,
# and ./out at /out (see ../run.sh). All times are fixed with --current-time so that subkey ordering is explicit.
set -uo pipefail
export PATH=/w/prefix/bin:$PATH LD_LIBRARY_PATH=/w/prefix/lib
W=$(mktemp -d); cd $W; echo hello > m.txt
hdr() { echo; echo "=================== $* ==================="; }
home() { mkdir -p $W/$1; echo $W/$1; }
K() { local h=$1; shift; rnpkeys --homedir $h --password "" "$@"; }
R() { local h=$1; shift; rnp --homedir $h --password "" "$@"; }
# gen HOME TIME OPTION UID : rnpkeys --generate-key --expert with a menu choice
gen() { echo $3 | K $1 --current-time $2 --generate-key --expert --userid "$4" 2>&1 | grep -E "^(sec|ssb|uid)" | sed 's/^/   [rnpkeys] /'; }
# addsub HOME TIME "menu answers" KEY
addsub() { printf "$3" | K $1 --current-time $2 --edit-key --add-subkey --expert $4 2>&1 | grep -E "^(ssb|sub)|rror|ail" | sed 's/^/   [rnpkeys] /'; }
dump() { rnp --list-packets --json "$1" 2>/dev/null | python3 /w/exp/pktsum.py; }
fpr() { K $1 --list-keys "$2" 2>/dev/null | awk '/^pub/{getline; print $1; exit}'; }
subfprs() { K $1 --list-keys "$2" 2>/dev/null | awk '/^sub/{getline; print $1}'; }
# enc HOME OUT TIME args... : CLI encryption, prints stderr, exit code and the PKESKs
enc() { local h=$1 o=$2 t=$3; shift 3; rm -f $o
  R $h --current-time $t -e "$@" m.txt --output $o 2>&1 | sed 's/^/   [rnp] /'; echo "   exit=${PIPESTATUS[0]}"
  [ -s $o ] && python3 /w/exp/pkts.py $o ; }
dec() { local h=$1 f=$2; shift 2; R $h -d "$f" --output - "$@" 2>&1 | sed 's/^/   [rnp -d] /'; echo "   exit=${PIPESTATUS[0]}"; }
T0=2026-01-01; T1=2026-01-02; T2=2026-01-03; TE=2026-04-01

hdr "R0 version, build flags, PQ-related CLI options"
rnp --version 2>&1 | sed -n '1,4p'
echo "build flags: CRYPTO_BACKEND=botan3 ENABLE_CRYPTO_REFRESH=On ENABLE_PQC=On (see build.sh / build-log.txt)"
grep -E "^#define RNP_EXPERIMENTAL" /w/prefix/include/rnp/rnp_export.h | sed 's/^/   /'
echo "-- options of rnp/rnpkeys mentioning pqc|quantum|ml-kem|kyber|require:"
(rnp --help; rnpkeys --help) 2>&1 | grep -i -E "pqc|quantum|ml-kem|kyber|require" | sed 's/^/   /'; echo "   (end of list)"

hdr "R1 key generation: what certificates RNP creates"
echo "-- default 'rnpkeys --generate-key' (no --expert):"
D=$(home def); K $D --current-time $T0 --generate-key --userid "<d@example.org>" 2>&1 | grep -E "^(sec|ssb)" | sed 's/^/   [rnpkeys] /'
for opt in 25 24 34 26; do
  echo "-- --expert option $opt:"; H=$(home g$opt); gen $H $T0 $opt "<g$opt@example.org>"
  K $H --export-key g$opt > g$opt.pub; dump g$opt.pub | grep -E "Public|Subkey Binding|Direct"
done
echo "-- add-subkey on the v6 option-25 key: ECDH (menu 18, NIST P-256) and ML-KEM-768+X25519 (menu 25):"
H=$(home add6); gen $H $T0 25 "<add6@example.org>" >/dev/null
addsub $H $T1 "18\n1\n" add6; addsub $H $T2 "25\n" add6
K $H --export-key add6 > add6.pub; dump add6.pub | grep -E "Public|Subkey Binding"
echo "   RFC 9580 sec. 10.1.1: 'Every subkey for a version 6 primary key MUST be a version 6 subkey.'"
echo "-- add-subkey ML-KEM-768+X25519 (menu 25) on a v4 EdDSA key (option 22):"
H=$(home add4); gen $H $T0 22 "<add4@example.org>" >/dev/null; addsub $H $T1 "25\n" add4
K $H --export-key add4 > add4.pub; dump add4.pub | grep -E "Public|Subkey Binding"
echo "-- autocrypt export of the option-34 key (both subkeys, rnp.cpp:4221):"
K $W/g34 --export-autocrypt-key g34 > g34.ac 2>&1; dump g34.ac | grep -E "Public"

hdr "R2 E3a subkey selection (CLI has no PQ-preference option; librnp has rnp_op_encrypt_prefer_pqc_enc_subkey)"
sel() { # sel LABEL CERTFILE ; CLI + harness prefer=0/1
  local S=$(home s_$1); K $S --import $2 >/dev/null 2>&1; local F=$(fpr $S "")
  echo "   subkeys:"; dump $2 | grep -E "Subkey\)" | sed 's/^/   /'
  echo "   CLI rnp -e:"; enc $S $1.cli.pgp $TE -r $F | sed 's/^/   /'
  for p in 0 1; do /w/exp/prefer $p $1.p$p.pgp $2 $F | grep -v add_recipient; python3 /w/exp/pkts.py $1.p$p.pgp | grep PKESK | sed 's/^/   /'; done; }
echo "-- (a) option 34: v4 EdDSA primary + ECDH cv25519 + ML-KEM-768+X25519, same creation time:"; sel a g34.pub
echo "-- (b) option 24: v6 Ed25519 primary + X25519 + ML-KEM-768+X25519, same creation time:"; sel b g24.pub
H=$(home e3c); gen $H $T0 22 "<e3c@example.org>" >/dev/null; addsub $H $T1 "25\n" e3c; K $H --export-key e3c > e3c.pub
echo "-- (c) v4: ECDH cv25519 at T0, ML-KEM-768+X25519 added at T1:"; sel c e3c.pub
echo "-- (d) v6 option 25 (ML-KEM-768+X25519 at T0) + classical ECDH P-256 subkey added at T1:"; sel d add6.pub
H=$(home e3e); gen $H $T0 25 "<e3e@example.org>" >/dev/null; addsub $H $T1 "18\n1\n" e3e; K $H --export-key e3e > e3e.pub
echo "-- (e) same as (d) without the later 2nd ML-KEM subkey: ML-KEM at T0, ECDH P-256 at T1:"; sel e e3e.pub

hdr "R3 E3b stripping: the ML-KEM (35) subkey packets removed from the certificate (no forgery)"
for c in g34 e3c e3e g24; do
  rnp --dearmor $c.pub --output $c.bin >/dev/null 2>&1; python3 /w/exp/strip.py $c.bin $c.strip 35
  echo "-- $c stripped:"; dump $c.strip | grep -E "Public" | sed 's/^/   /'
  S=$(home st_$c); K $S --import $c.strip 2>&1 | grep -i -E "warn|error|strip" | sed 's/^/   [import] /'; F=$(fpr $S "")
  echo "   CLI:"; enc $S $c.st.pgp $TE -r $F | sed 's/^/   /'
  /w/exp/prefer 1 $c.st1.pgp $c.strip $F | grep -v add_recipient; python3 /w/exp/pkts.py $c.st1.pgp | grep PKESK | sed 's/^/   /'
done

hdr "R4 E4 mixed recipients (PQ v6 option 25 + classical v4 option 22)"
S=$(home mix); K $S --import g25.pub >/dev/null 2>&1; H=$(home cl); gen $H $T0 22 "<carol@example.org>" >/dev/null
K $H --export-key carol > carol.pub; K $S --import carol.pub >/dev/null 2>&1
enc $S mix.pgp $TE -r g25 -r carol
echo "-- with prefer_pqc (harness):"; /w/exp/prefer 1 mix1.pgp g25.pub $(fpr $S g25) carol.pub $(fpr $S carol) | grep -v "default"
python3 /w/exp/pkts.py mix1.pgp

hdr "R5 E5 composite signature ML-DSA-65+Ed25519: corrupt one component"
R $W/g25 --current-time $TE -s --detach m.txt --output m.sig 2>&1 | sed 's/^/   [rnp] /'
dump m.sig | sed 's/^/   /'
L=$(stat -c %s m.sig); echo "   signature file length $L bytes; last 3309 = ML-DSA-65 sig, the 64 before = Ed25519 sig (RFC 9980 5.2)"
python3 - "$L" <<'EOF'
import sys; L=int(sys.argv[1]); d=bytearray(open("m.sig","rb").read())
for name, off in (("ed", L-3309-32), ("mldsa", L-100)):
    x=bytearray(d); x[off]^=0x01; open(f"m.{name}.sig","wb").write(x)
EOF
for v in m.sig m.ed.sig m.mldsa.sig; do echo "-- verify $v:"; R $W/g25 --current-time $TE --verify $v --source m.txt 2>&1 | grep -i -E "signature|valid|fail|error" | sed 's/^/   /'; echo "   exit=${PIPESTATUS[0]}"; done

hdr "R6 E2 forged subkey binding made with ONLY the victim's classical primary secret"
e2() { # e2 LABEL OPTION ; Bob created at T0, attacker adds ML-KEM-768+X25519 subkey at T1
  local B=$(home b_$1) A=$(home a_$1) X=$(home x_$1) S=$(home snd_$1)
  gen $B $T0 $2 "<bob$1@example.org>"; local BF=$(fpr $B bob$1)
  K $B --export-key bob$1 > bob$1.pub; K $B --export-key --secret bob$1 > bob$1.sec
  # derive a file holding only Bob's primary secret: import into scratch home, delete subkeys, re-export
  K $X --import bob$1.sec >/dev/null 2>&1
  for s in $(subfprs $X bob$1); do K $X --remove-key $s --force >/dev/null 2>&1; done
  K $X --export-key --secret bob$1 > bob$1.primary-only.sec
  echo "   primary-only secret file:"; dump bob$1.primary-only.sec | grep -E "Secret|Public" | sed 's/^/   /'
  # attacker = Bob's public cert + primary secret only
  K $A --import bob$1.pub >/dev/null 2>&1; K $A --import bob$1.primary-only.sec >/dev/null 2>&1
  echo "   attacker's secret keyring before forging:"; K $A --list-keys --secret 2>&1 | grep -E "^(sec|ssb)" | sed 's/^/      /'
  addsub $A $T1 "25\n" bob$1
  K $A --export-key bob$1 > forged$1.pub
  echo "   attacker's secret keyring after forging:"; K $A --list-keys --secret 2>&1 | grep -E "^(sec|ssb)" | sed 's/^/      /'
  echo "   forged update packets:"; dump forged$1.pub | grep -E "Public|Subkey Binding" | sed 's/^/   /'
  echo "   sender imports genuine cert, then the forged update:"
  K $S --import bob$1.pub 2>&1 | grep -v "^\s*$" | grep -v -E "^(pub|sub|uid| +[0-9a-f]{20,})" | sed 's/^/      [import] /'
  K $S --import forged$1.pub 2>&1 | grep -v "^\s*$" | grep -v -E "^( +[0-9a-f]{20,})" | sed 's/^/      [import] /'
  echo "   sender's view:"; K $S --list-keys bob$1 2>&1 | grep -E "^(pub|sub)" | sed 's/^/      /'
  echo "   CLI encrypt to Bob:"; enc $S e2$1.pgp $TE -r $BF | sed 's/^/   /'
  /w/exp/prefer 1 e2$1.p1.pgp forged$1.pub $BF | grep -v add_recipient
  echo "   attacker decrypts:"; dec $A e2$1.pgp | sed 's/^/   /'
  echo "   Bob decrypts:"; dec $B e2$1.pgp | sed 's/^/   /'; }
echo "-- (i) v4 migration cert (option 34: EdDSA primary, ECDH + ML-KEM subkeys):"; e2 v4 34
echo "-- (ii) v6 classically bound (option 24: Ed25519 primary, X25519 + ML-KEM subkeys):"; e2 v6 24
echo "-- (iii) go-crypto's E2 packets (../sequoia/e2-export, v4 Ed25519 primary + ID-35 subkeys):"
S=$(home snd_go); K $S --import /e2export/bob-genuine.pub.asc 2>&1 | grep -E "^(pub|sub)" | sed 's/^/   [import genuine] /'
K $S --import /e2export/forged-update.pub.asc 2>&1 | grep -v -E "^( +[0-9a-f]{20,})|^\s*$" | sed 's/^/   [import update] /'
GF=$(fpr $S ""); echo "   CLI encrypt:"; enc $S e2go.pgp $TE -r $GF | sed 's/^/   /'
echo "   decrypt with attacker.sec.asc:"; rnp --keyfile /e2export/attacker.sec.asc --password "" -d e2go.pgp --output - 2>&1 | sed 's/^/      /'
echo "   decrypt with bob.sec.asc:"; rnp --keyfile /e2export/bob.sec.asc --password "" -d e2go.pgp --output - 2>&1 | sed 's/^/      /'; echo "      exit=${PIPESTATUS[0]}"

hdr "R7 files for the sq interop step (written to /out)"
cp g25.pub /out/rnp-bob25.pub; K $W/g25 --export-key --secret g25 > /out/rnp-bob25.sec
R $W/g25 --current-time $TE -s -e -r g25 m.txt --output /out/rnp-signenc.pgp >/dev/null 2>&1
cp m.sig /out/rnp-detached.sig; cp m.txt /out/m.txt; cp e2v4.pgp /out/rnp-e2v4.pgp; cp bobv4.sec /out/rnp-bobv4.sec
K $W/a_v4 --export-key --secret bobv4 > /out/rnp-attacker-v4.sec
cp add6.pub /out/rnp-v6-with-v4-subkeys.pub; cp e3e.pub /out/rnp-e3e.pub; cp forgedv6.pub /out/rnp-forgedv6.pub; cp g24.pub /out/rnp-g24.pub
chmod -R a+rX /out; ls /out | sed 's/^/   /'
