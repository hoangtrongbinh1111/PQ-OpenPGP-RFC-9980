#!/usr/bin/env bash
# GopenPGP v3 PQC empirical harness. One command. Requires docker + network.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
docker run --rm -v "$D":/work -w /work golang:1.23 bash -c '
  cd /work; export GOMODCACHE=/work/gocache
  [ -f go.mod ] || go mod init probe
  go get github.com/ProtonMail/gopenpgp/v3@v3.5.2
  go run harness.go'
