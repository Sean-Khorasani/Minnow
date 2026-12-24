#!/bin/sh
# Generate self-signed demo certificates for the TLS/PQC showcase.
#
# Usage:
#   sh gen-certs.sh          # classical algorithms only (any TLS backend)
#   sh gen-certs.sh pq       # classical + ML-DSA-44/65/87 + dual pairs
#
# Classical:
#   certs/ecdsa.{crt,key}            ECDSA P-256 (ecdsa.local; default in classical config)
#   certs/ec384.{crt,key}            ECDSA P-384 (ec384.local)
#   certs/rsa.{crt,key}              RSA-2048    (rsa.local)
#   certs/rsa3072.{crt,key}          RSA-3072    (rsa3072.local)
# Dual-certificate pairs (classical for TLS 1.2/classical clients + ML-DSA):
#   certs/mldsa44-dual-ecdsa.{crt,key}  ECDSA P-256 + certs/mldsa44.{crt,key} ML-DSA-44
#   certs/mldsa65-dual-ec384.{crt,key}  ECDSA P-384 + certs/mldsa65.{crt,key} ML-DSA-65
#   certs/mldsa87-dual-rsa3072.{crt,key} RSA-3072   + certs/mldsa87.{crt,key} ML-DSA-87
#
# ML-DSA material needs an OpenSSL >= 3.5 CLI (set PQ_OPENSSL to select one).
# Everything is generated into certs/ (git-ignored) on first run; existing
# key/cert pairs are left untouched, so delete a pair or certs/ to regenerate.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CERTS="$HERE/certs"
MODE=${1:-classical}
case "$MODE" in
    classical|pq) ;;
    *) echo "usage: $0 [classical|pq]" >&2; exit 2 ;;
esac

find_openssl() {
    for cand in ${OPENSSL:-} ${HOME:+$HOME/.local/bin/openssl} \
                "$(command -v openssl 2>/dev/null || true)" \
                /usr/local/bin/openssl /usr/bin/openssl; do
        [ -n "$cand" ] || continue
        [ -x "$cand" ] || continue
        if "$cand" version >/dev/null 2>&1; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

find_pq_openssl() {
    for cand in ${PQ_OPENSSL:-} ${OPENSSL:-} \
                ${HOME:+$HOME/.local/bin/openssl} \
                "$(command -v openssl 2>/dev/null || true)" \
                /usr/local/bin/openssl /usr/bin/openssl; do
        [ -n "$cand" ] || continue
        [ -x "$cand" ] || continue
        if "$cand" list -signature-algorithms 2>/dev/null | grep -q 'ML-DSA-44'; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

# Avoid the "can't open openssl.cnf" warning from relocatable CLI builds;
# classical/ML-DSA keygen and req need no configuration file. Keep an
# explicit OPENSSL_CONF from the caller.
if [ -z "${OPENSSL_CONF+x}" ]; then
    OPENSSL_CONF=/dev/null
    export OPENSSL_CONF
fi

OSSL=$(find_openssl) || {
    echo "gen-certs: openssl CLI not found" >&2
    exit 1
}
PQ_OSSL=
if [ "$MODE" = pq ]; then
    PQ_OSSL=$(find_pq_openssl) || {
        echo "gen-certs: ML-DSA keys/certs need an OpenSSL >= 3.5 CLI" >&2
        echo "  tried PQ_OPENSSL/OPENSSL/PATH/\$HOME/.local/bin/openssl" >&2
        echo "  e.g. PQ_OPENSSL=\$HOME/.local/bin/openssl sh $0 pq" >&2
        exit 1
    }
fi

mkdir -p "$CERTS"
umask 077

gen_req() { # <openssl> <key> <crt> <cn> <san>
    "$1" req -x509 -new -key "$2" -days 3650 \
        -subj "/CN=$4" -addext "subjectAltName=$5" -out "$3" >/dev/null 2>&1
    chmod 644 "$3"
}

gen_ec() { # <name> <curve> <cn>
    crt="$CERTS/$1.crt"
    key="$CERTS/$1.key"
    [ -s "$crt" ] && [ -s "$key" ] && return 0
    "$OSSL" ecparam -name "$2" -genkey -noout -out "$key" >/dev/null 2>&1
    gen_req "$OSSL" "$key" "$crt" "$3" \
        "DNS:$3,DNS:localhost,IP:127.0.0.1"
}

gen_rsa() { # <name> <bits> <cn>
    crt="$CERTS/$1.crt"
    key="$CERTS/$1.key"
    [ -s "$crt" ] && [ -s "$key" ] && return 0
    "$OSSL" genrsa -out "$key" "$2" >/dev/null 2>&1
    gen_req "$OSSL" "$key" "$crt" "$3" \
        "DNS:$3,DNS:localhost,IP:127.0.0.1"
}

gen_mldsa() { # <name> <44|65|87> <cn>
    crt="$CERTS/$1.crt"
    key="$CERTS/$1.key"
    [ -s "$crt" ] && [ -s "$key" ] && return 0
    "$PQ_OSSL" genpkey -algorithm "ML-DSA-$2" -out "$key" >/dev/null 2>&1
    gen_req "$PQ_OSSL" "$key" "$crt" "$3" \
        "DNS:$3,DNS:localhost,IP:127.0.0.1"
}

# Classical algorithm matrix (works with mbedTLS and OpenSSL backends).
gen_ec  ecdsa   prime256v1 ecdsa.local
gen_ec  ec384   secp384r1  ec384.local
gen_rsa rsa     2048       rsa.local
gen_rsa rsa3072 3072       rsa3072.local

if [ "$MODE" = pq ]; then
    # Dual-certificate pairs: classical fallback + ML-DSA parameter set.
    gen_ec    mldsa44-dual-ecdsa        prime256v1 mldsa44.local
    gen_mldsa mldsa44                   44         mldsa44.local
    gen_ec    mldsa65-dual-ec384        secp384r1  mldsa65.local
    gen_mldsa mldsa65                   65         mldsa65.local
    gen_rsa   mldsa87-dual-rsa3072      3072       mldsa87.local
    gen_mldsa mldsa87                   87         mldsa87.local
fi

echo "demo certificates ready in $CERTS"
