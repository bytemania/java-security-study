#!/usr/bin/env bash
# Listing "keytool -printcert of the server certificate": ServerCertificate writes server.pem,
# and keytool prints it. Build first: ./gradlew :chapter09-x509:installDist
# Pass a directory as $1 to keep the files.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
lib=$(cd "$here/../../../../build/install/chapter09-x509/lib" 2>/dev/null && pwd) || {
    echo "run ./gradlew :chapter09-x509:installDist first" >&2; exit 1; }
dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
cd "$dir"
echo "working in $dir"

# ServerCertificate writes server.pem into the current directory
java -cp "$lib/*" com.crypto.ch9.ServerCertificate > /dev/null

set -x
keytool -J-Duser.timezone=UTC -printcert -file server.pem
