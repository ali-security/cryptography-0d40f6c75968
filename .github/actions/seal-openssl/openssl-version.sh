# seal: CVE-2026-45447 (GHSA-537c-gmf6-5ccf). OpenSSL 3.5.5 - what the pinned pyca/infra
# openssl-version.sh names and the pinned pyca manylinux images ship - frees the caller's BIO in
# PKCS7_verify() when a SignedData's digestAlgorithms is an empty SET (use-after-free). It is
# fixed in OpenSSL 3.5.7, a patch release on the same 3.5 LTS branch (ABI-compatible).
# Sourced right after the pinned pyca/infra openssl-version.sh: only the version and its
# checksum change, the pinned OPENSSL_BUILD_FLAGS* stay as they are.
export OPENSSL_VERSION="openssl-3.5.7"
export OPENSSL_SHA256="a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8"
