#!/usr/bin/env bash
# Sender-policy package (pin R4, PQ-only/prefer-PQ R2, downgrade A5, mixed R3) on
# ProtonMail go-crypto v1.5.2. One command; needs docker and the module cache in
# ../gopenpgp/gocache (offline: GOPROXY=off, no network).
# Usage: ./run.sh            -> go vet, go test, experiments + overhead (run-output.txt)
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
docker run --rm --network none -v "$D":/work -v "$D/../sequoia/e2-export":/material:ro \
  -v "$D/../gopenpgp/gocache":/gocache -w /work -e E2_EXPORT_DIR=/material golang:1.23 bash -c '
  export GOMODCACHE=/gocache GOPROXY=off GOFLAGS=-mod=mod GOCACHE=/tmp/gocache
  go version
  go vet ./...
  go test -count=1 -v ./... 2>&1 | grep -E "^(=== RUN|--- |PASS|FAIL|ok|\s+pinning_test)" 
  go run ./cmd/experiments -material /material -n 1000' | tee "$D/run-output.txt"
