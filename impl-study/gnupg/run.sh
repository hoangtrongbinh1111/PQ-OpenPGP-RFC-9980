#!/usr/bin/env bash
# GnuPG PQC availability check across distro images. One command. Requires docker + network.
set -euo pipefail
echo "== system gpg =="; gpg --version 2>/dev/null | head -2 || echo "no system gpg"
echo "== fedora rawhide =="
docker run --rm fedora:rawhide bash -c 'dnf -y install gnupg2 >/dev/null 2>&1 && gpg --version | head -2 && gpg --version | grep -i pubkey'
echo "== debian experimental candidate =="
docker run --rm debian:trixie bash -c "echo 'deb http://deb.debian.org/debian experimental main' >/etc/apt/sources.list.d/e.list; apt-get update >/dev/null 2>&1; apt-cache policy gpg | grep Candidate"
echo "NOTE: GnuPG 2.5.x (LibrePGP Kyber ky768_cv25519) is a dev branch, not packaged in these images; building the full stack from source exceeds the per-impl time-box."
