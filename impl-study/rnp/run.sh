#!/usr/bin/env bash
# RNP (librnp + rnp/rnpkeys; the OpenPGP engine of Thunderbird) PQC experiments. One command; needs docker + network.
#  1. build.sh   : clones rnpgp/rnp main into ./src (if missing) and builds it with Botan 3, ENABLE_CRYPTO_REFRESH=On,
#                  ENABLE_PQC=On into ./prefix (make -j6). Release v0.18.1 is NOT used: it implements the draft
#                  code points 105/107 only (include/repgp/repgp_def.h), main implements RFC 9980 IDs 30/31/35/36.
#  2. exp/exp.sh : R0-R7 (keygen, E3a, E3b, E4, E5, E2) inside the build image; exp/prefer.c = librnp harness.
#  3. exp/sq-interop.sh + exp/exp-b.sh : R8 interop with sq 1.5.0 (../sequoia, pqopenpgp-seq-runtime image).
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
if [ ! -d "$D/src" ]; then
  git clone https://github.com/rnpgp/rnp.git "$D/src"; git -C "$D/src" checkout 27e3d7c4fd02c77fbb59a3b7d73ab0230fc8527d
  git -C "$D/src" submodule update --init
fi
[ -x "$D/prefix/bin/rnp" ] || "$D/build.sh" > "$D/build-log.txt" 2>&1
[ -f "$D/../sequoia/e2-export/forged-update.pub.asc" ] || "$D/../gocrypto-e23/export.sh" >/dev/null 2>&1
docker run --rm -u $(id -u):$(id -g) -v "$D":/w -w /w pqopenpgp-rnp-build \
  gcc -O1 -I/w/prefix/include -o /w/exp/prefer /w/exp/prefer.c -L/w/prefix/lib -lrnp
rm -rf "$D/out"; mkdir -p "$D/out"; chmod 777 "$D/out"
docker run --rm -v "$D":/w:ro -v "$D/out":/out -v "$D/../sequoia/e2-export":/e2export:ro pqopenpgp-rnp-build bash /w/exp/exp.sh
if [ -x "$D/../sequoia/sq/bin/sq" ]; then
  docker run --rm -v "$D/../sequoia/sq/bin":/sqbin:ro -v "$D/exp":/exp:ro -v "$D/out":/out pqopenpgp-seq-runtime bash /exp/sq-interop.sh
  docker run --rm -v "$D":/w:ro -v "$D/out":/out:ro pqopenpgp-rnp-build bash /w/exp/exp-b.sh
fi
