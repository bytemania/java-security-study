#!/usr/bin/env bash
# Listing "A keytool session: key passwords, a secret key, a JKS migration and a BCFKS copy".
# Usage: keytool-session.sh [directory]; set BCPROV_JAR to the bcprov jar if it is not found.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
bcprov=${BCPROV_JAR:-$(ls "$here"/../../../../build/install/chapter10-keystore/lib/bcprov-*.jar 2>/dev/null | head -1)}
[ -f "$bcprov" ] || { echo "bcprov jar not found: run ./gradlew :chapter10-keystore:installDist or set BCPROV_JAR" >&2; exit 1; }
cd "$dir"
echo "working in $dir"

set -x
# PKCS12 ignores a key password that differs from the store password (a warning)
keytool -genkeypair -keystore app.p12 -storepass changeit -keypass otherpass \
    -alias server -keyalg EC -groupname secp256r1 -dname CN=server -validity 365
# ... and cannot change one: this command is expected to fail
keytool -keypasswd -keystore app.p12 -storepass changeit -alias server \
    -keypass changeit -new otherpass || true
keytool -genseckey -keystore app.p12 -storepass changeit -alias data-key \
    -keyalg AES -keysize 256
keytool -list -keystore app.p12 -storepass changeit
# an old JKS store, migrated into the PKCS12 one
keytool -genkeypair -keystore old.jks -storetype JKS -storepass changeit \
    -keypass changeit -alias legacy -keyalg EC -groupname secp256r1 \
    -dname CN=legacy -validity 365
keytool -importkeystore -srckeystore old.jks -srcstorepass changeit \
    -destkeystore app.p12 -deststorepass changeit
# a BCFKS copy: keytool loads Bouncy Castle from its jar
keytool -importkeystore -srckeystore app.p12 -srcstorepass changeit \
    -destkeystore app.bcfks -deststoretype BCFKS -deststorepass changeit \
    -providerpath "$bcprov" \
    -providerclass org.bouncycastle.jce.provider.BouncyCastleProvider
keytool -list -keystore app.bcfks -storetype BCFKS -storepass changeit \
    -providerpath "$bcprov" \
    -providerclass org.bouncycastle.jce.provider.BouncyCastleProvider
