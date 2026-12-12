#!/usr/bin/env bash
# Builds RNP (librnp + rnp/rnpkeys CLI) from ./src (git main, commit recorded in build-log.txt)
# with the Botan 3 back-end (the back-end Thunderbird ships), ENABLE_CRYPTO_REFRESH=On, ENABLE_PQC=On.
# Installs into ./prefix. At most 6 parallel jobs.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
docker build -q -t pqopenpgp-rnp-build -f "$D/Dockerfile.build" "$D" >/dev/null
echo "rnp commit: $(git -C "$D/src" rev-parse HEAD) ($(git -C "$D/src" log -1 --format=%cd))"
echo "sexpp commit: $(git -C "$D/src/src/libsexpp" rev-parse HEAD)"
docker run --rm -u $(id -u):$(id -g) -v "$D":/w -w /w pqopenpgp-rnp-build bash -c '
  set -e; dpkg -s libbotan-3-dev | grep ^Version
  rm -rf build prefix; mkdir build; cd build
  cmake ../src -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/w/prefix \
     -DCRYPTO_BACKEND=botan3 -DENABLE_CRYPTO_REFRESH=On -DENABLE_PQC=On \
     -DBUILD_TESTING=Off -DENABLE_DOC=Off -DBUILD_SHARED_LIBS=On
  make -j6 && make install
  LD_LIBRARY_PATH=/w/prefix/lib /w/prefix/bin/rnp --version'
