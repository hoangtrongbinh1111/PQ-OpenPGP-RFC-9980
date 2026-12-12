#!/usr/bin/env bash
# Build sq (sequoia-sq 1.5.0) with the OpenSSL back-end (RFC 9980 PQC) inside rust:1-slim.
# Binary goes to sq/bin/sq. Build cache in .cargo/ and sq/target/.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
docker run --rm -v "$D":/work -e CARGO_HOME=/work/.cargo -e CARGO_TARGET_DIR=/work/sq/target -w /work rust:1-slim bash -c '
  apt-get update >/dev/null && apt-get install -y --no-install-recommends pkg-config libssl-dev libsqlite3-dev clang llvm-dev libclang-dev capnproto libbz2-dev make nettle-dev >/dev/null
  openssl version
  cargo install --locked sequoia-sq@1.5.0 --no-default-features --features crypto-openssl --root /work/sq 2>&1 | tail -30
  /work/sq/bin/sq version'
