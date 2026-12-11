#!/usr/bin/env bash
# Listing 3 of the chapter: the SHA-256 digest of "Hello World!" from the
# command line tools, compared with the digest printed by DigestExample.
#
#   ./gradlew -q :chapter04-digests:run | chapter04-digests/src/main/resources/compare-digest.sh
#   chapter04-digests/src/main/resources/compare-digest.sh <digest from Java>
#
# With no input, it only compares the two command line tools with each other.
# The exit status is 0 when every digest agrees and 1 otherwise.
set -eu

MESSAGE='Hello World!'

# The first field of the output, in lower case. shasum is on macOS and sha256sum on Linux.
if command -v shasum >/dev/null 2>&1; then
    sha_digest=$(printf '%s' "$MESSAGE" | shasum -a 256 | awk '{print tolower($1)}')
else
    sha_digest=$(printf '%s' "$MESSAGE" | sha256sum | awk '{print tolower($1)}')
fi
# OpenSSL 3 prints "SHA2-256(stdin)= <digest>", older versions "(stdin)= <digest>".
openssl_digest=$(printf '%s' "$MESSAGE" | openssl dgst -sha256 | awk '{print tolower($NF)}')

if [ $# -ge 1 ]; then
    java_digest=$(printf '%s' "$1" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
elif [ ! -t 0 ]; then
    java_digest=$(tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
else
    java_digest=""
fi

echo "shasum   : $sha_digest"
echo "openssl  : $openssl_digest"
[ -n "$java_digest" ] && echo "java     : $java_digest"

status=0
if [ "$sha_digest" = "$openssl_digest" ]; then
    echo "shasum and openssl agree"
else
    echo "shasum and openssl DIFFER" >&2
    status=1
fi
if [ -n "$java_digest" ]; then
    if [ "$java_digest" = "$sha_digest" ]; then
        echo "java matches the command line tools"
    else
        echo "java DIFFERS from the command line tools" >&2
        status=1
    fi
fi
exit $status
