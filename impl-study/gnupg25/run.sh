#!/usr/bin/env bash
# GnuPG 2.5.24 (LibrePGP Kyber) experiments. One command; needs docker + network.
#  1. build.sh: builds libgpg-error 1.61, libgcrypt 1.12.4, libassuan 3.0.2, libksba 1.8.1, npth 1.8, gnupg 2.5.24
#     from the gnupg.org release tarballs into ./prefix (debian:trixie).
#  2. exp/exp.sh: experiments, in a debian:trixie runtime image.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
[ -x "$D/prefix/bin/gpg" ] || "$D/build.sh" > "$D/build-log.txt" 2>&1
[ -f "$D/../sequoia/e2-export/bob-genuine.pub.asc" ] || "$D/../gocrypto-e23/export.sh" >/dev/null 2>&1
docker build -q -t pqopenpgp-gnupg-runtime -f "$D/Dockerfile.runtime" "$D" >/dev/null
mkdir -p "$D/out"; chmod 777 "$D/out"
docker run --rm -v "$D":/work:ro -v "$D/out":/out -v "$D/../sequoia/e2-export":/e2export:ro pqopenpgp-gnupg-runtime bash /work/exp/exp.sh
# Cross-check of gpg's E2' ciphertext (G7e) with Sequoia sq (if built by ../sequoia/run.sh)
if [ -x "$D/../sequoia/sq/bin/sq" ] && [ -f "$D/out/gpg-e2v.gpg" ]; then
  echo; echo "=================== X cross-check of G7(e) ciphertext with sq 1.5.0 ==================="
  docker run --rm -v "$D/../sequoia/sq/bin":/sqbin:ro -v "$D/out":/out:ro -v "$D/../sequoia/e2-export":/e:ro pqopenpgp-seq-runtime bash -c '
    /sqbin/sq packet dump /out/gpg-e2v.gpg 2>&1 | head -8 | sed "s/^/   /"
    echo "   sq decrypt with attacker.sec.asc:"; /sqbin/sq --home none decrypt --recipient-file /e/attacker.sec.asc /out/gpg-e2v.gpg 2>&1 | grep -v "^\s*$" | sed "s/^/      /"'
fi
