#!/bin/bash
# seal: CVE-2026-45447 (GHSA-537c-gmf6-5ccf). Rebuilds the OpenSSL in a pinned pyca manylinux
# image (3.5.5, at /opt/pyca/cryptography/openssl) as OpenSSL 3.5.7, the way the image's own
# install_openssl.sh (pyca/infra fc4690f2) built it: same build flags, prefix and openssldir.
# Only the static libraries and headers the wheel links against are built and installed.
#
# Usage: install_openssl.sh <checkout of pyca/infra fc4690f2>
set -xe

SEAL_DIR="$(cd "$(dirname "$0")" && pwd)"
PYCA_INFRA="$(cd "$1" && pwd)"
PREFIX=/opt/pyca/cryptography/openssl

OPENSSL_URL="https://github.com/openssl/openssl/releases/download"
source "${PYCA_INFRA}/cryptography-linux/openssl-version.sh"
source "${SEAL_DIR}/openssl-version.sh"

WORKDIR="$(mktemp -d)"
cd "$WORKDIR"
curl -fsSL --retry 5 -O "${OPENSSL_URL}/${OPENSSL_VERSION}/${OPENSSL_VERSION}.tar.gz"
echo "${OPENSSL_SHA256}  ${OPENSSL_VERSION}.tar.gz" | sha256sum -c -
tar zxf ${OPENSSL_VERSION}.tar.gz
pushd ${OPENSSL_VERSION}
BUILD_FLAGS="$OPENSSL_BUILD_FLAGS"
# Can't use `$(uname -m) = "armv7l"` because that returns what kernel we're
# using, and we build for armv7l with an ARM64 host.
if [ "$(readelf -h /proc/self/exe | grep -o 'Machine:.* ARM')" ]; then
    BUILD_FLAGS="$OPENSSL_BUILD_FLAGS_ARMV7L"
fi
./config $BUILD_FLAGS --prefix=${PREFIX} --openssldir=${PREFIX}
make depend
make -j"$(nproc)" build_libs
# Replace the image's 3.5.5 libraries and headers.
rm -rf "${PREFIX}/include" "${PREFIX}/lib" "${PREFIX}/lib64"
make install_dev
popd
cd /
rm -rf "$WORKDIR"
