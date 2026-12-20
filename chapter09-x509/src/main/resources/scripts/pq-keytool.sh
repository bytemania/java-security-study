#!/usr/bin/env bash
# Listing "An ML-DSA-65 CA and an ML-KEM-768 certificate made with keytool" (Java 24 or later).
# Pass a directory as $1 to keep the files.
set -euo pipefail

dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
cd "$dir"
echo "working in $dir"

set -x
keytool -genkeypair -keyalg ML-DSA-65 -alias ca -dname "CN=PQ Test CA" \
    -ext bc:c=ca:true,pathlen:0 -ext ku:c=keyCertSign,cRLSign \
    -validity 365 -keystore pq.p12 -storepass changeit
# an ML-KEM key cannot sign: -signer names the entry that signs it instead
keytool -genkeypair -keyalg ML-KEM-768 -alias kem -dname "CN=KEM Server" \
    -signer ca -ext ku:c=keyEncipherment -keystore pq.p12 -storepass changeit
keytool -exportcert -alias kem -file kem.der -keystore pq.p12 -storepass changeit
keytool -printcert -file kem.der | grep -E "Owner|Issuer|lgorithm|Key_"
wc -c kem.der
