#!/usr/bin/env bash
# Sequoia (sequoia-openpgp) PQC determination. One command. Requires docker + network.
# Released 2.4.2 implements RFC9980 PQC only in crypto-rust / crypto-openssl backends
# (default crypto-nettle does NOT). This script fetches the crate and reports the facts.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
docker run --rm -v "$D":/work -w /work rust:1-slim bash -c '
  cd /work; mkdir -p probe && cd probe
  cargo init --name seqprobe >/dev/null 2>&1 || true
  export CARGO_HOME=/work/.cargo
  cargo add sequoia-openpgp 2>&1 | grep -i adding
  cargo fetch >/dev/null 2>&1
  C=$(ls -d /work/.cargo/registry/src/*/sequoia-openpgp-2.4.2 | tail -1)
  echo "== RFC9980 algo IDs in PublicKeyAlgorithm =="
  grep -nE "MLKEM768_X25519|MLDSA65_Ed25519|MLKEM1024_X448|MLDSA87_Ed448" "$C"/src/crypto/types/public_key_algorithm.rs | head
  echo "== composite verify requires BOTH (ok==2) =="
  sed -n "1941,1958p" "$C"/src/packet/key.rs
  echo "== backends implementing ML-DSA (default=crypto-nettle does NOT) =="
  for b in nettle rust openssl; do f="$C/src/crypto/backend/$b/asymmetric.rs"; [ -f "$f" ] && { grep -q "fn mldsa65_verify" "$f" && echo "$b: implements PQC" || echo "$b: NO PQC (interface stub)"; }; done'
