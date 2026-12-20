#!/usr/bin/env bash
# Listing "A JDK PKCS#12 file, a Bouncy Castle one, and a JDK one with PBMAC1, opened with OpenSSL".
# Needs keytool (Java 25) and OpenSSL 3.4 or later to show PBMAC1.
# Usage: openssl-pkcs12.sh [directory]
# Set BCPROV_JAR to the bcprov jar if it is not found, and OPENSSL to the openssl to use.
set -euo pipefail

# prefer a recent OpenSSL (Homebrew openssl@4 or openssl@3) over the first one on the PATH
if [ -z "${OPENSSL:-}" ]; then
    for c in /opt/homebrew/opt/openssl@4/bin/openssl /opt/homebrew/opt/openssl@3/bin/openssl; do
        [ -x "$c" ] && OPENSSL=$c && break
    done
fi
OPENSSL=${OPENSSL:-openssl}
openssl() { "$OPENSSL" "$@"; }

here=$(cd "$(dirname "$0")" && pwd)
dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
bcprov=${BCPROV_JAR:-$(ls "$here"/../../../../build/install/chapter10-keystore/lib/bcprov-*.jar 2>/dev/null | head -1)}
[ -f "$bcprov" ] || { echo "bcprov jar not found: run ./gradlew :chapter10-keystore:installDist or set BCPROV_JAR" >&2; exit 1; }
cd "$dir"
echo "working in $dir, $(openssl version)"

# the JDK file of the listing: one key pair with the alias localhost
keytool -genkeypair -keystore jdk.p12 -storepass changeit -alias localhost \
    -keyalg EC -groupname secp256r1 -dname "CN=localhost" > /dev/null 2>&1

set -x
openssl pkcs12 -info -noout -in jdk.p12 -passin pass:changeit
keytool -importkeystore -srckeystore jdk.p12 -srcstorepass changeit \
    -destkeystore bc.p12 -deststorepass changeit -deststoretype PKCS12 \
    -destprovidername BC -providerpath "$bcprov" \
    -providerclass org.bouncycastle.jce.provider.BouncyCastleProvider
# OpenSSL 3 and later refuse RC2-40 without -legacy: this first call is expected to fail
openssl pkcs12 -info -noout -in bc.p12 -passin pass:changeit || true
openssl pkcs12 -info -noout -legacy -in bc.p12 -passin pass:changeit
keytool -J-Dkeystore.pkcs12.macAlgorithm=PBEWithHmacSHA256 -genkeypair \
    -keystore pbmac1.p12 -storepass changeit -alias server -keyalg EC \
    -groupname secp256r1 -dname CN=server
openssl pkcs12 -info -noout -in pbmac1.p12 -passin pass:changeit
