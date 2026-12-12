#!/usr/bin/env bash
# E8 K1/K2 live Hagrid round-trip: import genuine then forged cert via hagridctl, inspect stored certs.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
E="$D/../sequoia/e2-export"
HB="$D/hagrid-src/target/release"
DB="$D/hagrid-db"
mkdir -p "$DB"

docker run --rm -v "$HB":/hb:ro -v "$DB":/db -v "$E":/e:ro rust:1-slim bash -c '
  apt-get update -qq >/dev/null 2>&1
  apt-get install -y -qq libsqlite3-0 sqlite3 >/dev/null 2>&1
  touch /db/keys.sqlite
  echo "### import genuine (bob-genuine, ID-35 47F5..B9FD)"
  /hb/hagridctl --db-file-path /db/keys.sqlite import /e/bob-genuine.pub.asc 2>&1 | tail -4
  echo "### import forged update (attacker ID-35 019D..F370)"
  /hb/hagridctl --db-file-path /db/keys.sqlite import /e/forged-update.pub.asc 2>&1 | tail -4
  sqlite3 /db/keys.sqlite "select full from certs" > /db/full.asc
  sqlite3 /db/keys.sqlite "select coalesce(published,char(45)) from certs" > /db/published.asc
  echo "### cert_identifiers (stored subkey keyids):"
  sqlite3 /db/keys.sqlite "select keyid from cert_identifiers"
'

echo "### FULL cert stored by Hagrid:"
docker run --rm -v "$D/../sequoia/sq/bin":/sqbin:ro -v "$DB":/d:ro pqopenpgp-seq-runtime \
  /sqbin/sq inspect /d/full.asc 2>&1 | grep -E "Fingerprint|Subkey|Public-key algo|UserID"
echo "### PUBLISHED cert (served to clients):"
docker run --rm -v "$D/../sequoia/sq/bin":/sqbin:ro -v "$DB":/d:ro pqopenpgp-seq-runtime \
  /sqbin/sq inspect /d/published.asc 2>&1 | grep -E "Fingerprint|Subkey|Public-key algo|UserID|not an OpenPGP|Error|No key" | head
