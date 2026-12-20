#!/usr/bin/env bash
# The stores that LoadStores needs: server.p12 and trust.p12 (self-signed-localhost.sh),
# then client.p12 (the client's key) and clients.p12 (the client certificates the server trusts).
# Pass a directory as $1 to keep the files.
set -euo pipefail

dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
here=$(cd "$(dirname "$0")" && pwd)
# server.p12 and trust.p12 come from the chapter 9 script (listing "self-signed certificate for localhost")
"$here/../../../../../chapter09-x509/src/main/resources/scripts/self-signed-localhost.sh" "$dir" > /dev/null 2>&1
cd "$dir"
echo "working in $dir"

set -x
keytool -genkeypair -keystore client.p12 -storepass changeit -alias client \
    -keyalg EC -groupname secp256r1 -dname "CN=client" -validity 30
keytool -exportcert -keystore client.p12 -storepass changeit -alias client \
    -rfc -file client.pem
keytool -importcert -keystore clients.p12 -storepass changeit -alias client \
    -file client.pem -noprompt
