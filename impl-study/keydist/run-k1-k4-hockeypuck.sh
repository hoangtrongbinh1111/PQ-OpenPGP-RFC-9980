#!/usr/bin/env bash
# E8 K1-K4: local Hockeypuck keyserver round-trip. STRICT LOCAL: localhost only, no public upload.
# Needs: docker, the pqopenpgp-seq-runtime image and sq binary from ../sequoia, certs in ../sequoia/e2-export.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
E="$D/../sequoia/e2-export"
SQIMG=pqopenpgp-seq-runtime
SQBIN="$D/../sequoia/sq/bin"
NET=keydist-net
BOB=A7445DF5B00CF4D42E02A94F645FDC053BE800AF

docker network create $NET 2>/dev/null || true

# --- Postgres + Hockeypuck ---
docker rm -f hkp-db hkp-server 2>/dev/null
docker run -d --name hkp-db --network $NET -e POSTGRES_USER=hkp -e POSTGRES_PASSWORD=hkp -e POSTGRES_DB=hkp postgres:16 >/dev/null
for i in $(seq 1 30); do docker exec hkp-db pg_isready -U hkp >/dev/null 2>&1 && break; sleep 1; done
mkdir -p "$D/hockeypuck/data"
docker run -d --name hkp-server --network $NET -p 127.0.0.1:11371:11371 \
  -v "$D/hockeypuck/etc":/hockeypuck/etc:ro -v "$D/hockeypuck/data":/hockeypuck/data \
  --entrypoint /hockeypuck/bin/hockeypuck ghcr.io/hockeypuck/hockeypuck:2.2.3 \
  -config /hockeypuck/etc/hockeypuck.conf >/dev/null
sleep 8

post() { curl -s -o /dev/null -w "HTTP %{http_code} " --data-urlencode "keytext@$1" http://127.0.0.1:11371/pks/add; }
get()  { curl -s "http://127.0.0.1:11371/pks/lookup?op=get&options=mr&search=0x$1"; }
inspect() { docker run --rm -v "$SQBIN":/sqbin:ro -v "$2":/f:ro $SQIMG /sqbin/sq inspect "/f/$3" 2>&1 | grep -E "Fingerprint|Subkey|Public-key algo|UserID"; }

echo "### K1a upload bob-genuine (v4 Ed25519 + ML-KEM-768+X25519 ID35)"; post "$E/bob-genuine.pub.asc"; echo
echo "### K1b upload mig-v4 (X25519 + ID35)";                            post "$E/mig-v4.pub.asc"; echo
echo "### K2 upload forged-update (attacker ID35 bound by Bob Ed25519)"; post "$E/forged-update.pub.asc"; echo
echo "### Served bob cert (K1: ID35 survive?)"; get $BOB > "$D/fetched/bob-from-hkp-1.asc"; inspect x "$D/fetched" bob-from-hkp-1.asc
echo "### Hockeypuck parser warnings:"; docker logs hkp-server 2>&1 | grep -iE "unreadable|unsupported|out of context" | tail -4

echo "### K3 sq network fetch (fresh store)"
docker run --rm --network $NET -v "$SQBIN":/sqbin:ro $SQIMG bash -c '
  export SEQUOIA_HOME=$(mktemp -d)
  /sqbin/sq network keyserver --server hkp://hkp-server:11371 search bob@example.org 2>&1 | grep -iE "Imported|found via"
  /sqbin/sq cert export --cert '"$BOB"' 2>/dev/null | /sqbin/sq inspect 2>&1 | grep -E "Subkey|Public-key algo"'

echo "### K4 merge-only: store FULL cert, refresh from stripping server"
docker run --rm --network $NET -v "$SQBIN":/sqbin:ro -v "$E":/e:ro $SQIMG bash -c '
  export SEQUOIA_HOME=$(mktemp -d)
  /sqbin/sq cert import /e/bob-genuine.pub.asc >/dev/null 2>&1
  echo "  before:"; /sqbin/sq cert export --cert '"$BOB"' 2>/dev/null | /sqbin/sq inspect 2>&1 | grep -E "Subkey"
  /sqbin/sq network keyserver --server hkp://hkp-server:11371 search bob@example.org 2>&1 | grep -iE "unchanged|updated"
  echo "  after:";  /sqbin/sq cert export --cert '"$BOB"' 2>/dev/null | /sqbin/sq inspect 2>&1 | grep -E "Subkey"'
