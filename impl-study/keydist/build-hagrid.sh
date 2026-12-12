#!/bin/bash
set -e
cd /src
export CARGO_HOME=/src/.cargo CARGO_NET_RETRY=5
apt-get update -qq && apt-get install -y -qq clang llvm pkg-config nettle-dev libssl-dev libsqlite3-dev build-essential capnproto >/dev/null 2>&1
cargo build --release -p hagridctl 2>&1 | tail -15
echo "BUILD_DONE exit=${PIPESTATUS[0]}"
ls -la /src/target/release/hagridctl 2>/dev/null && echo "BINARY OK" || echo "no binary"
