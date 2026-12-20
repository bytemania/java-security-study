#!/bin/bash
# Builds the two programs, makes the stores and runs both stages of the tutorial.
# Usage: ./run.sh            (run from anywhere; the script changes to its own folder)
set -e
cd "$(dirname "$0")"
export STORE_PASSWORD=${STORE_PASSWORD:-changeit}
server_pid=

stop_server() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    server_pid=
  fi
}
trap stop_server EXIT

wait_for_server() {   # waits until port 8443 accepts connections
  for _ in $(seq 60); do
    (exec 3<>/dev/tcp/127.0.0.1/8443) 2>/dev/null && return 0
    sleep 0.5
  done
  echo "server did not start; see $log" >&2; exit 1
}

log=$(mktemp)

echo "== Build =="
../gradlew -q :appendix-pqtls:server:bootJar :appendix-pqtls:client:bootJar

echo "== Stage 1: EC P-256 certificates, hybrid X25519MLKEM768 key exchange (SunJSSE) =="
rm -rf stores
./make-stores.sh stores -keyalg EC -groupname secp256r1 > /dev/null
java -jar server/build/libs/server.jar > "$log" 2>&1 &
server_pid=$!
wait_for_server
java -jar client/build/libs/client.jar
echo "-- a client limited to the classical group x25519 is refused:"
java -Djdk.tls.namedGroups=x25519 -jar client/build/libs/client.jar 2>&1 | grep -m1 Exception || true
stop_server

echo "== Stage 2: ML-DSA-65 certificates on BCJSSE =="
rm -rf stores-pq
./make-stores.sh stores-pq -keyalg ML-DSA-65 > /dev/null
java -Dbcjsse=true -Djdk.tls.server.SignatureSchemes=mldsa65 \
  -jar server/build/libs/server.jar --spring.profiles.active=pq > "$log" 2>&1 &
server_pid=$!
wait_for_server
java -Dbcjsse=true -Djdk.tls.client.SignatureSchemes=mldsa65 \
  -jar client/build/libs/client.jar --spring.profiles.active=pq
stop_server
rm -f "$log"
