#!/usr/bin/env bash
# Runs every program and every script of the book, and fails if one of them fails or hangs.
# Build first: ./gradlew installDist
# Usage: .github/scripts/run-programs.sh [log folder]
# SKIP holds the names of programs and scripts to leave out; by default:
#   RfcExampleCertificates  needs two certificates copied from RFC 9881 and RFC 9935
#   CsrByHand               needs a request; pq-keytool-request.sh runs it
#   ImageEncryptionRunner   runs as ./gradlew :chapter03-ciphers:encryptImage
#   make-stores.sh          run.sh of the same folder runs it
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LOGS="${1:-$ROOT/build/program-logs}"
LIMIT="${PROGRAM_TIMEOUT:-600}"
SKIP="${SKIP-RfcExampleCertificates CsrByHand ImageEncryptionRunner make-stores.sh}"
mkdir -p "$LOGS"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
failed=()
count=0

# macOS has no "timeout": run the program in its own process group, and end the group when late
with_limit() {
    perl -e '
        my $limit = shift;
        my $pid = fork() // die "fork: $!";
        if ($pid == 0) { setpgrp(0, 0); exec @ARGV or die "exec: $!"; }
        $SIG{ALRM} = sub { kill "KILL", -$pid; waitpid $pid, 0; print STDERR "too slow\n"; exit 124 };
        alarm $limit;
        waitpid $pid, 0;
        exit($? >> 8 || ($? ? 1 : 0));
    ' "$LIMIT" "$@"
}

# run <name> <command...>: in an empty folder of its own, unless the folder exists already
run() {
    local name="$1" log code start=$SECONDS
    shift
    if [[ " $SKIP " == *" ${name##*/} "* ]]; then
        echo "skipped $name"
        return
    fi
    log="$LOGS/$(echo "$name" | tr '/' '_').log"
    mkdir -p "$WORK/$name"
    (cd "$WORK/$name" && with_limit "$@") </dev/null >"$log" 2>&1
    code=$?
    count=$((count + 1))
    echo "$code $((SECONDS - start))s $name"
    if [ "$code" -ne 0 ]; then
        failed+=("$name")
        echo "::group::last lines of $name"
        tail -30 "$log"
        echo "::endgroup::"
    fi
}

# LoadStores reads its key stores from the current folder
mkdir -p "$WORK/chapter10-keystore/LoadStores"
"$ROOT/chapter10-keystore/src/main/resources/scripts/client-stores.sh" \
    "$WORK/chapter10-keystore/LoadStores" >"$LOGS/stores-for-LoadStores.log" 2>&1

for module in "$ROOT"/chapter* "$ROOT/appendix"; do
    lib="$module/build/install/${module##*/}/lib"
    [ -d "$lib" ] || { echo "run ./gradlew installDist first" >&2; exit 1; }
    while read -r file; do
        class="${file#"$module"/src/main/java/}"
        class="${class%.java}"
        args=()
        [ "${class##*/}" = ImageEncryption ] && args=(.)
        run "${module##*/}/${class##*/}" java -cp "$lib/*" "${class//\//.}" ${args[@]+"${args[@]}"}
    done < <(grep -rlE '^ +(public )?static void main\(' --include='*.java' "$module/src/main/java" | sort)
done

# The runs of the book that need options: a security file, or key stores
installed() { echo "$ROOT/$1/build/install/$1/lib/*"; }
run chapter02-overview/PrecedenceAndSelectionDemo-custom.security \
    java -Djava.security.properties="$ROOT/examples/custom.security" \
    -cp "$(installed chapter02-overview)" com.crypto.ch1.PrecedenceAndSelectionDemo
run appendix/InstallCheck-bc.security \
    java -Djava.security.properties="$ROOT/appendix/bc.security" \
    -cp "$(installed appendix)" com.crypto.appendix.a.InstallCheck
stores="$WORK/chapter10-keystore/LoadStores"
run chapter10-keystore/DefaultStores-both-stores \
    java -Djavax.net.ssl.keyStore="$stores/server.p12" -Djavax.net.ssl.keyStorePassword=changeit \
    -Djavax.net.ssl.trustStore="$stores/trust.p12" -Djavax.net.ssl.trustStorePassword=changeit \
    -cp "$(installed chapter10-keystore)" com.crypto.ch10.DefaultStores

while read -r script; do
    run "${script#"$ROOT"/}" "$script"
done < <(find "$ROOT"/chapter*/src/main/resources "$ROOT/appendix-pqtls" \
    -maxdepth 2 -name '*.sh' -not -path '*/build/*' | sort)

echo "ran $count, failed: ${#failed[@]} ${failed[*]-}"
[ "${#failed[@]}" -eq 0 ]
