#!/usr/bin/env bash
# Listing "One certificate as DER and as PEM, written by keytool and converted by OpenSSL".
# Works in a temporary directory; pass a directory as $1 to keep the files.
set -euo pipefail

dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
cd "$dir"
echo "working in $dir"

set -x
keytool -genkeypair -keystore notes.p12 -storepass changeit -alias alice \
    -keyalg Ed25519 -dname "CN=Alice,O=Crypto Notes" -validity 30
keytool -exportcert -keystore notes.p12 -storepass changeit -alias alice \
    -file alice.der
keytool -exportcert -keystore notes.p12 -storepass changeit -alias alice \
    -rfc -file alice.pem
wc -c alice.der alice.pem
xxd -l 32 alice.der
cat alice.pem
openssl x509 -inform DER -in alice.der -out alice.cer
openssl x509 -in alice.cer -outform DER -out alice2.der
cmp alice.der alice2.der && echo "same DER"
keytool -printcert -file alice.cer | head -2
keytool -printcert -file alice.der | head -2
