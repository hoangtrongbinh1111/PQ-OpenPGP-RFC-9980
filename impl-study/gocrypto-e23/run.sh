#!/usr/bin/env bash
# E2/E3 on ProtonMail go-crypto v1.5.2 (engine of GopenPGP v3.5.2). One command; needs docker.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
docker run --rm -v "$D":/work -v "$D/../gopenpgp/gocache":/gocache -w /work golang:1.23 bash -c '
  export GOMODCACHE=/gocache GOFLAGS=-mod=mod
  [ -f go.mod ] || go mod init e23 >/dev/null 2>&1
  go get github.com/ProtonMail/go-crypto@v1.5.2 >/dev/null 2>&1
  go run main.go'
