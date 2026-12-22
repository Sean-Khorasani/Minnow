#!/bin/sh
# Generate self-signed demo certificates:
#   certs/alpha.crt/key  ECDSA P-256 (alpha.local + localhost + 127.0.0.1)
#   certs/beta.crt/key   RSA-2048    (beta.local)
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CERTS="$HERE/certs"
mkdir -p "$CERTS"

if [ -s "$CERTS/alpha.crt" ] && [ -s "$CERTS/alpha.key" ] \
   && [ -s "$CERTS/beta.crt" ] && [ -s "$CERTS/beta.key" ]; then
    exit 0
fi

umask 077
openssl ecparam -name prime256v1 -genkey -noout -out "$CERTS/alpha.key"
openssl req -x509 -new -key "$CERTS/alpha.key" -sha256 -days 825 \
    -subj "/CN=alpha.local" \
    -addext "subjectAltName=DNS:alpha.local,DNS:localhost,IP:127.0.0.1" \
    -out "$CERTS/alpha.crt"

openssl genrsa -out "$CERTS/beta.key" 2048
openssl req -x509 -new -key "$CERTS/beta.key" -sha256 -days 825 \
    -subj "/CN=beta.local" \
    -addext "subjectAltName=DNS:beta.local" \
    -out "$CERTS/beta.crt"

echo "generated demo certs in $CERTS"
