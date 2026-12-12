#!/usr/bin/env bash
# go-crypto v1.5.2 IRF harness (golang:1.23). Mounts ../x (foreign inner messages) at /x if present.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
X=(); [ -d "$D/../x" ] && X=(-v "$D/../x":/x)
docker run --rm -v "$D":/work "${X[@]}" -v "$D/../../gopenpgp/gocache":/gocache -w /work golang:1.23 bash -c '
  export GOMODCACHE=/gocache GOFLAGS=-mod=mod GOCACHE=/tmp/gobuild
  [ -f go.mod ] || go mod init irf >/dev/null 2>&1
  go get github.com/ProtonMail/go-crypto@v1.5.2 >/dev/null 2>&1
  go run main.go "$@"; chmod -R a+rwX /x 2>/dev/null || true' -- "$@"
