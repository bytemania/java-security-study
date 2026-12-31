#!/bin/bash
# make-stores.sh <dir> <keytool key options>; the password is in $STORE_PASSWORD
set -e
dir=$1; shift; key=("$@")
mkdir -p "$dir"; cd "$dir"
kt() { keytool "$@" -storepass:env STORE_PASSWORD; }

# 1. A private CA, and a trust store that holds only its certificate
kt -genkeypair -keystore ca.p12 -alias ca "${key[@]}" -dname "CN=Hello Root CA" \
   -ext bc:c -validity 365
kt -exportcert -keystore ca.p12 -alias ca -rfc -file ca.pem
kt -importcert -keystore trust.p12 -alias ca -file ca.pem -noprompt

# 2. For each side: a key pair, a request, and a certificate from the CA
issue() {   # issue <name> <extended key usage> [subject alternative names]
  kt -genkeypair -keystore "$1.p12" -alias "$1" "${key[@]}" -dname "CN=$1"
  kt -certreq -keystore "$1.p12" -alias "$1" -file "$1.csr"
  kt -gencert -keystore ca.p12 -alias ca -infile "$1.csr" -outfile "$1.pem" -rfc \
     -validity 90 -ext ku=digitalSignature -ext "eku=$2" ${3:+-ext "san=$3"}
  cat "$1.pem" ca.pem > "$1-chain.pem"     # its certificate, then the CA's
  kt -importcert -keystore "$1.p12" -alias "$1" -file "$1-chain.pem" -noprompt
}
issue server serverAuth dns:localhost,ip:127.0.0.1
issue client clientAuth
rm -f ./*.csr ./*-chain.pem
