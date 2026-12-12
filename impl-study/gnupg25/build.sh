#!/usr/bin/env bash
# Build GnuPG 2.5.24 + its libraries from the official release tarballs inside debian:trixie.
# Installs into ./prefix (bind-mounted). Tarball SHA-256s are printed to the log (versions.gnupg.org/swdb.lst was unreachable).
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
docker run --rm -v "$D":/work -w /work debian:trixie bash -c '
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update >/dev/null && apt-get install -y --no-install-recommends build-essential curl ca-certificates bzip2 zlib1g-dev libbz2-dev libsqlite3-dev libreadline-dev >/dev/null
mkdir -p /work/src && cd /work/src
P=/work/prefix; export PATH=$P/bin:$PATH LD_LIBRARY_PATH=$P/lib PKG_CONFIG_PATH=$P/lib/pkgconfig
for pv in libgpg-error:1.61 libgcrypt:1.12.4 libassuan:3.0.2 libksba:1.8.1 npth:1.8 gnupg:2.5.24; do
  p=${pv%%:*}; v=${pv##*:}; t=$p-$v.tar.bz2
  [ -f $t ] || curl -fsSO https://gnupg.org/ftp/gcrypt/$p/$t
  echo "$t sha256=$(sha256sum $t | cut -d" " -f1)"
  rm -rf $p-$v && tar xjf $t && cd $p-$v
  extra=""; [ $p = gnupg ] && extra="--with-libgpg-error-prefix=$P --with-libgcrypt-prefix=$P --with-libassuan-prefix=$P --with-ksba-prefix=$P --with-npth-prefix=$P --disable-ldap --disable-doc"
  [ $p = libgcrypt ] || [ $p = libassuan ] || [ $p = libksba ] && extra="--with-libgpg-error-prefix=$P"
  ./configure --prefix=$P $extra >/dev/null && make -j16 >/dev/null 2>&1 && make install >/dev/null
  cd ..
done
$P/bin/gpg --version'
