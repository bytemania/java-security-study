#!/usr/bin/env bash
# Listing "keytool -list of the key store, the trust store and cacerts": the stores come from
# the chapter 9 script, and cacerts is the JDK's own trust store.
# Pass a directory as $1 to keep the files.
set -euo pipefail

dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
here=$(cd "$(dirname "$0")" && pwd)
"$here/../../../../../chapter09-x509/src/main/resources/scripts/self-signed-localhost.sh" "$dir" > /dev/null 2>&1
cd "$dir"
echo "working in $dir"

set -x
keytool -list -keystore server.p12 -storepass changeit
keytool -list -keystore trust.p12 -storepass changeit
keytool -list -cacerts -storepass changeit | grep -c trustedCertEntry
keytool -list -cacerts -storepass changeit | grep -c PrivateKeyEntry || true
