#!/usr/bin/env bash
# Listing "A PKCS #10 request from keytool, signed by a keytool CA and installed as a reply":
# a CA key, a key for Alice, her request with a SAN, the certificate, and the reply installed
# next to her key. Pass a directory as $1 to keep the files (alice.csr is what CsrByHand reads).
set -euo pipefail

dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
cd "$dir"
echo "working in $dir"

set -x
keytool -genkeypair -keystore ca.p12 -storepass changeit -alias ca \
    -keyalg EC -groupname secp384r1 -dname "CN=Demo CA" -ext bc:c -validity 3650
keytool -genkeypair -keystore alice.p12 -storepass changeit -alias alice \
    -keyalg EC -groupname secp256r1 -dname "CN=Alice, O=Example"
keytool -certreq -keystore alice.p12 -storepass changeit -alias alice \
    -ext san=dns:alice.example -file alice.csr
keytool -printcertreq -file alice.csr
keytool -gencert -keystore ca.p12 -storepass changeit -alias ca \
    -infile alice.csr -outfile alice.pem -rfc -validity 90 -ext honored=all
keytool -exportcert -keystore ca.p12 -storepass changeit -alias ca \
    -file ca.pem -rfc
keytool -importcert -keystore alice.p12 -storepass changeit -alias ca \
    -file ca.pem -noprompt
keytool -importcert -keystore alice.p12 -storepass changeit -alias alice \
    -file alice.pem
keytool -list -v -keystore alice.p12 -storepass changeit -alias alice \
    | grep -E "^(Certificate chain length|Owner|Issuer|Signature algorithm)|DNSName"
