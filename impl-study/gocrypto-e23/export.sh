#!/usr/bin/env bash
# Same as run.sh, but also exports E2 certificates (armored) to ../sequoia/e2-export/
# for the real-client merge test (E2'-real). The stdout of main.go is unchanged.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$D/../sequoia/e2-export"
docker run --rm -v "$D":/work -v "$D/../sequoia/e2-export":/export -e E2_EXPORT_DIR=/export -v "$D/../gopenpgp/gocache":/gocache -w /work golang:1.23 bash -c '
  export GOMODCACHE=/gocache GOFLAGS=-mod=mod
  go run main.go'
