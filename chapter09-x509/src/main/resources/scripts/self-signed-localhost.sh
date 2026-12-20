#!/usr/bin/env bash
# Listing "A self-signed certificate for localhost, made with keytool and with OpenSSL,
# and a trust store that holds it". Pass a directory as $1 to keep the files.
set -euo pipefail

dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
cd "$dir"
echo "working in $dir"

set -x
# keytool: no basic constraints, so the certificate is not a CA
keytool -genkeypair -keystore server.p12 -storepass changeit -alias localhost \
    -keyalg EC -groupname secp256r1 -dname "CN=localhost" -validity 30 \
    -ext san=dns:localhost,ip:127.0.0.1
keytool -exportcert -keystore server.p12 -storepass changeit -alias localhost \
    -rfc -file localhost.pem
# a trust store that holds exactly this certificate (pinning); use it with
#   -Djavax.net.ssl.trustStore=trust.p12 -Djavax.net.ssl.trustStorePassword=changeit
keytool -importcert -keystore trust.p12 -storepass changeit -alias localhost \
    -file localhost.pem -noprompt

# OpenSSL: without the last -addext, req -x509 would mark the certificate CA:TRUE
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -keyout key.pem -out cert.pem -days 30 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE"
openssl x509 -in cert.pem -noout -subject -issuer \
    -ext subjectAltName,basicConstraints
