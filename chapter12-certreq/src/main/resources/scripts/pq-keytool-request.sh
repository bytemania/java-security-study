#!/usr/bin/env bash
# Listing "An ML-DSA request with keytool, read by CsrByHand, and an ML-KEM key that keytool
# cannot request a certificate for". Build first: ./gradlew :chapter12-certreq:installDist
# Pass a directory as $1 to keep the files.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
lib=$(cd "$here/../../../../build/install/chapter12-certreq/lib" 2>/dev/null && pwd) || {
    echo "run ./gradlew :chapter12-certreq:installDist first" >&2; exit 1; }
dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
cd "$dir"
echo "working in $dir"

set -x
keytool -genkeypair -keystore ca.p12 -storepass changeit -alias ca \
    -keyalg ML-DSA-65 -dname "CN=Demo PQ CA" -ext bc:c -validity 3650
keytool -genkeypair -keystore alice.p12 -storepass changeit -alias sig \
    -keyalg ML-DSA-44 -dname "CN=Alice, O=Example"
keytool -certreq -keystore alice.p12 -storepass changeit -alias sig \
    -ext san=dns:alice.example -file sig.csr
java -cp "$lib/*" com.crypto.ch12.CsrByHand sig.csr
keytool -gencert -keystore ca.p12 -storepass changeit -alias ca \
    -infile sig.csr -outfile sig.pem -rfc -ext honored=all
keytool -exportcert -keystore ca.p12 -storepass changeit -alias ca \
    -file ca.pem -rfc
keytool -importcert -keystore alice.p12 -storepass changeit -alias ca \
    -file ca.pem -noprompt
keytool -importcert -keystore alice.p12 -storepass changeit -alias sig \
    -file sig.pem
# the ML-KEM key gets a certificate signed by the ML-DSA key in the same store ...
keytool -genkeypair -keystore alice.p12 -storepass changeit -alias kem \
    -keyalg ML-KEM-768 -dname "CN=Alice, O=Example" -signer sig
# ... but keytool cannot make a request for it: the key cannot sign (expected to fail)
keytool -certreq -keystore alice.p12 -storepass changeit -alias kem \
    -file kem.csr || echo "keytool failed, as the book shows (exit $?)"
