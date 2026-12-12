#!/usr/bin/env bash
# OpenPGP.js PQC empirical harness. One command. Requires docker + network.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
if [ ! -d "$D/pqc-src" ]; then
  git clone --depth 1 --branch pqc https://github.com/openpgpjs/openpgpjs.git "$D/pqc-src"
fi
# Build inside isolated container (pqc-src is untrusted external code; runs only in container)
docker run --rm -v "$D/pqc-src":/src -w /src node:22 bash -c 'npm ci --no-audit --no-fund && npm run build'
# Run harness against built dist
docker run --rm -v "$D/pqc-src":/src:ro -v "$D/harness.mjs":/work/harness.mjs:ro -w /work node:22 node /work/harness.mjs
