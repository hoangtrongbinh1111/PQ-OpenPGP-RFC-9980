#!/usr/bin/env bash
# End-to-end: local WKD host (nginx, private CA) -> fetch over HTTPS -> refresh -> encrypt
# with the policy off/on. STRICT LOCAL: containers run on an internal docker network.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"; K="$D/../keydist"; NET=keydist-e2e
docker network create --internal $NET >/dev/null 2>&1 || true
docker run --rm -v "$D":/d alpine rm -rf /d/wkd-e2e; mkdir -p "$D/wkd-e2e"
docker rm -f wkd-e2e >/dev/null 2>&1 || true
docker run -d --name wkd-e2e --network $NET \
  --network-alias openpgpkey.example.org --network-alias example.org \
  -v "$D/wkd-e2e":/www:ro -v "$K/tls":/tls:ro -v "$K/tls/nginx.conf":/etc/nginx/nginx.conf:ro nginx:alpine >/dev/null
sleep 2
docker run --rm --network $NET -v "$D":/work -v "$D/wkd-e2e":/www -v "$K/tls":/tls:ro \
  -v "$D/../sequoia/e2-export":/material:ro -v "$D/../gopenpgp/gocache":/gocache -w /work \
  -e GOMODCACHE=/gocache -e GOPROXY=off -e GOFLAGS=-mod=mod -e GOCACHE=/tmp/gocache golang:1.23 \
  go run ./cmd/e2e -n "${N:-300}" | tee "$D/run-e2e-output.txt"
docker rm -f wkd-e2e >/dev/null; docker network rm $NET >/dev/null; docker run --rm -v "$D":/d alpine rm -rf /d/wkd-e2e
