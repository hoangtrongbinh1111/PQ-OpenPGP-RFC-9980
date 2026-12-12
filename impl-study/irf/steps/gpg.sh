#!/usr/bin/env bash
# Runs INSIDE pqopenpgp-gnupg-runtime with ../../gnupg25 mounted at /work (GnuPG 2.5.24, libgcrypt 1.12.4). /x = exchange.
# All gpg calls use --allow-9980 (RFC 9980 / RFC 9580 algorithms). usage: gpg.sh keys | verify
set -uo pipefail
export PATH=/work/prefix/bin:$PATH LD_LIBRARY_PATH=/work/prefix/lib
X=/x; mkdir -p $X/fwd $X/sec; cd $X/sec; echo "hello from A" > m.txt
home() { mkdir -m700 -p $X/sec/g$1; echo $X/sec/g$1; }
G() { local h=$1; shift; gpg --homedir $h --batch --allow-9980 --pinentry-mode loopback --passphrase "" --trust-model always "$@"; }
fpr() { G $1 --list-keys --with-colons 2>/dev/null | awk -F: '/^fpr/{print $10; exit}'; }
lp() { gpg --homedir $X/sec/gempty --batch --allow-9980 --list-packets "$1" 2>&1 | grep -E "^:|intended|subpkt|version|algo" | grep -v -E "^\s+(data|pkey|skey)" | sed 's/^/      /'; }
mkdir -m700 -p $X/sec/gempty
case "$1" in
keys)
  echo "== G-I1 GnuPG keys (--allow-9980): ed25519 sign,cert primary + mlk768 (ID 35) encryption subkey"
  gpg --version | head -2 | sed 's/^/   /'
  for n in A B C; do h=$(home $n); G $h --quick-gen-key "<gpg$n@example.org>" ed25519 sign,cert >/dev/null 2>&1
    G $h --quick-add-key $(fpr $h) mlk768 encr >/dev/null 2>&1; G $h --export > $X/gpg$n.pub; done
  cp $X/gpgC.pub $X/C-gpg.pub
  echo "   gpgB packets:"; lp $X/gpgB.pub | grep -E "public (sub)?key|version" | head -6
  A=$(home A); G $A --import $X/gpgB.pub >/dev/null 2>&1
  echo "== G-I1 (a) gpg -s -e -u A -r B (default options); B: gpg --decrypt --unwrap"
  G $A -s -e -u gpgA@example.org -r gpgB@example.org -o AtoB.gpg m.txt 2>&1 | sed 's/^/   [gpg] /'
  B=$(home B); G $B --import $X/gpgA.pub >/dev/null 2>&1
  G $B --decrypt --unwrap -o $X/eng_gpgA.inner AtoB.gpg 2>&1 | sed 's/^/   [gpg B unwrap] /'
  echo "   inner packets:"; lp $X/eng_gpgA.inner
  echo "== G-I1 (c) gpg -s (sign only)"; G $A -s -u gpgA@example.org -o $X/noirf_gpgA.inner m.txt 2>&1 | sed 's/^/   [gpg] /'
  ;;
rewrap)
  echo "== G-F gpg as forwarder tool for C-gpg: gpg -e --no-literal -r C <inner>  (C's subkeys are v5 key packets)"
  F=$(home F); G $F --import $X/gpgC.pub >/dev/null 2>&1
  for i in $X/*.inner; do n=$(basename $i .inner)
    G $F -e --no-literal -z 0 -r gpgC@example.org -o $X/fwd/${n}__C-gpg.pgp $i 2>&1 | grep -v "not for normal use" | sed "s/^/   [gpg $n] /"; done
  ls $X/fwd | grep C-gpg | sed 's/^/   /'
  ;;
verify)
  echo "== G-V GnuPG as receiver C: gpg -d with the signer's certificate imported (status lines shown)"
  for f in $X/fwd/*__C-gpg.pgp; do
    n=$(basename $f .pgp); a=${n%%__*}; a=${a#*_}
    T=$(mktemp -d); chmod 700 $T; cp -r $X/sec/gC/. $T/; G $T --import $X/$a.pub >/dev/null 2>&1
    echo "-- $n (signer $a):"
    G $T --status-fd 1 -d $f 2>&1 | grep -E "GOODSIG|BADSIG|ERRSIG|VALIDSIG|NO_PUBKEY|DECRYPTION_OKAY|DECRYPTION_FAILED|FAILURE|^gpg:|^hello|intended|WARN" | grep -v -E "^gpg: +(using|issuer)" | sed 's/^/   /'
  done
  ;;
esac
chmod -R a+rwX $X 2>/dev/null || true
