#!/usr/bin/env bash
# E8 K5: local WKD over HTTPS. STRICT LOCAL. Serves genuine then forged cert; sq fetches & merges.
# TLS uses a private CA (tls/ca.crt) installed into the client's trust store -> demonstrates WebPKI dependence.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
E="$D/../sequoia/e2-export"; SQBIN="$D/../sequoia/sq/bin"; SQIMG=pqopenpgp-seq-runtime
NET=keydist-net; BOB=A7445DF5B00CF4D42E02A94F645FDC053BE800AF
docker network create $NET 2>/dev/null || true

# (TLS certs in tls/ are generated once; see RESULTS-E8.md for the openssl commands.)
# Build forged WKD (bob-genuine + forged-update merged into one hu file)
rm -rf "$D/wkd-forged"; mkdir -p "$D/wkd-forged"
docker run --rm -v "$SQBIN":/sqbin:ro -v "$E":/e:ro -v "$D/wkd-forged":/wkd $SQIMG bash -c '
  export SEQUOIA_HOME=$(mktemp -d)
  /sqbin/sq network wkd publish --domain example.org --create --cert-file /e/bob-genuine.pub.asc /wkd >/dev/null 2>&1
  /sqbin/sq network wkd publish --domain example.org --cert-file /e/forged-update.pub.asc /wkd >/dev/null 2>&1'

docker rm -f wkd-server 2>/dev/null
docker run -d --name wkd-server --network $NET \
  --network-alias openpgpkey.example.org --network-alias example.org \
  -v "$D/wkd-forged":/www:ro -v "$D/tls":/tls:ro -v "$D/tls/nginx.conf":/etc/nginx/nginx.conf:ro \
  nginx:alpine >/dev/null
sleep 2

echo "### K5 sq WKD fetch of forged cert (fresh store) + encrypt + attacker decrypt"
docker run --rm --network $NET -v "$SQBIN":/sqbin:ro -v "$D/tls":/tls:ro -v "$E":/e:ro $SQIMG bash -c '
  cp /tls/ca.crt /usr/local/share/ca-certificates/keydist-ca.crt; update-ca-certificates >/dev/null 2>&1
  export SEQUOIA_HOME=$(mktemp -d); export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
  /sqbin/sq network wkd search bob@example.org 2>&1 | grep -iE "Imported|found via"
  /sqbin/sq cert export --cert '"$BOB"' 2>/dev/null | /sqbin/sq inspect 2>&1 | grep -E "Subkey"
  echo secret-msg > m.txt
  /sqbin/sq --time 20260401T000000Z encrypt --without-signature --for '"$BOB"' --output c.pgp m.txt >/dev/null 2>&1
  echo "  PKESKs:"; /sqbin/sq packet dump c.pgp 2>&1 | grep Recipient
  echo "  attacker decrypt:"; /sqbin/sq --home none decrypt --recipient-file /e/attacker.sec.asc c.pgp 2>&1 | grep -ivE "^$|Encrypted|signature"'
