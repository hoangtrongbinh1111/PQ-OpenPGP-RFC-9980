#!/usr/bin/env bash
# Sequoia experiments with a PQC back-end. One command; needs docker + network.
#  1. build-sq.sh       : builds sq (sequoia-sq 1.5.0, --locked => sequoia-openpgp 2.4.1) with crypto-openssl
#  2. ../gocrypto-e23/export.sh : exports the E2 certificates produced by go-crypto into e2-export/
#  3. sq-exp/exp.sh     : the experiments, run in a debian:trixie runtime image (OpenSSL 3.5)
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
[ -x "$D/sq/bin/sq" ] || "$D/build-sq.sh" > "$D/sq/build-log.txt" 2>&1
[ -f "$D/e2-export/forged-update.pub.asc" ] || "$D/../gocrypto-e23/export.sh" > "$D/e2-export/go-export-run-output.txt" 2>&1
docker build -q -t pqopenpgp-seq-runtime -f "$D/Dockerfile.runtime" "$D" >/dev/null
docker run --rm -v "$D/sq/bin":/sqbin:ro -v "$D/sq-exp":/exp:ro -v "$D/e2-export":/e2export:ro pqopenpgp-seq-runtime bash /exp/exp.sh
