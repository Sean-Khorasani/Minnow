#!/bin/sh
# Verify the running TLS/PQC showcase on 127.0.0.1:8094 (HTTP redirect) and
# 127.0.0.1:8444 (HTTPS SNI virtual hosts, certificate algorithms, dual
# classical/ML-DSA selection, and hybrid/raw ML-KEM key-exchange groups).
#
#   sh probe.sh            # classical config (webserver.conf)
#   sh probe.sh pq         # + ML-DSA-44/65/87 dual-cert vhosts
#
# Needs curl plus an OpenSSL CLI; ML-KEM/ML-DSA checks use an OpenSSL >= 3.5
# CLI if one is available (PQ_OPENSSL overrides the search).
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
MODE=${1:-classical}
case "$MODE" in
    classical|pq) ;;
    *) echo "usage: $0 [classical|pq]" >&2; exit 2 ;;
esac
HTTP_PORT=${TLS_HTTP_PORT:-8094}
HTTPS_PORT=${TLS_HTTPS_PORT:-8444}
PASS=0
FAIL=0

if [ -z "${OPENSSL_CONF+x}" ]; then
    OPENSSL_CONF=/dev/null
    export OPENSSL_CONF
fi

find_openssl() {
    for cand in ${OPENSSL:-} ${HOME:+$HOME/.local/bin/openssl} \
                "$(command -v openssl 2>/dev/null || true)" \
                /usr/local/bin/openssl /usr/bin/openssl; do
        [ -n "$cand" ] && [ -x "$cand" ] || continue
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
        [ -n "$cand" ] && [ -x "$cand" ] || continue
        if "$cand" list -tls1_3 -tls-groups 2>/dev/null | grep -q X25519MLKEM768; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

ok()   { PASS=$((PASS + 1)); printf 'PASS %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
check_true() { # <description> <0/1 result>
    if [ "$2" = 1 ]; then ok "$1"; else bad "$1"; fi
}

OSSL=$(find_openssl) || { echo "probe: no openssl CLI found" >&2; exit 1; }
PQ_OSSL=$(find_pq_openssl || true)
if [ "$MODE" = pq ] && [ -z "$PQ_OSSL" ]; then
    echo "probe: ML-DSA/ML-KEM checks need an OpenSSL >= 3.5 CLI (set PQ_OPENSSL)" >&2
    exit 1
fi

# Probe handshake helper: sets PROBE_OUT (s_client transcript) and
# PROBE_CERT (x509 -text of the presented leaf certificate). PROBE_OSSL selects
# the client CLI (switched to the PQ-capable OpenSSL for ML-DSA checks).
PROBE_OUT=
PROBE_CERT=
PROBE_OSSL=$OSSL
probe_tls() {
    p_host=$1
    shift
    if [ -n "$p_host" ]; then
        PROBE_OUT=$(echo | timeout 5 "$PROBE_OSSL" s_client \
            -connect "127.0.0.1:$HTTPS_PORT" -servername "$p_host" "$@" 2>&1 || true)
    else
        PROBE_OUT=$(echo | timeout 5 "$PROBE_OSSL" s_client \
            -connect "127.0.0.1:$HTTPS_PORT" "$@" 2>&1 || true)
    fi
    PROBE_CERT=$(printf '%s\n' "$PROBE_OUT" | "$PROBE_OSSL" x509 -noout -text 2>/dev/null || true)
}
has_out()  { case "$PROBE_OUT" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
has_cert() { case "$PROBE_CERT" in *"$1"*) return 0 ;; *) return 1 ;; esac; }
has_cert_both() { has_cert "$1" && has_cert "$2"; }
# Certificate marker first, s_client transcript marker second.
has_both() { has_cert "$1" && has_out "$2"; }
works() { if "$@"; then echo 1; else echo 0; fi; }

# --- HTTP -> HTTPS redirect ------------------------------------------------
HDR=$(curl -s -D - -o /dev/null -m 3 "http://127.0.0.1:$HTTP_PORT/" || true)
case "$HDR" in *"HTTP/1.1 301"*) ok "HTTP :$HTTP_PORT answers 301" ;;
               *) bad "HTTP :$HTTP_PORT answers 301" ;; esac
case "$HDR" in *"Location: https://127.0.0.1:$HTTPS_PORT"*)
    ok "redirect Location points at HTTPS :$HTTPS_PORT" ;;
    *) bad "redirect Location points at HTTPS :$HTTPS_PORT" ;; esac

# --- HTTPS retrieval for every SNI vhost -----------------------------------
for host in ecdsa.local ec384.local rsa.local rsa3072.local; do
    body=$(curl -sk -m 3 --resolve "$host:$HTTPS_PORT:127.0.0.1" \
        "https://$host:$HTTPS_PORT/" || true)
    case "$body" in *"Minnow TLS"*) ok "GET https://$host:$HTTPS_PORT/ serves page" ;;
                    *) bad "GET https://$host:$HTTPS_PORT/ serves page" ;; esac
done

# --- Classical certificate algorithms --------------------------------------
# Default HTTPS URL (browser visiting https://127.0.0.1:8444/): no DNS SNI.
# Classical config uses ecdsa.local; pq config defaults to mldsa44.local's
# ECDSA fallback slot for classical-only clients.
probe_tls "" -tls1_3 -sigalgs ecdsa_secp256r1_sha256
if [ "$MODE" = pq ]; then DEF_CN='CN=mldsa44.local'; else DEF_CN='CN=ecdsa.local'; fi
check_true "no-SNI default HTTPS serves expected ECDSA vhost ($DEF_CN)" \
    "$(works has_both "$DEF_CN" 'Peer signature type: ecdsa_secp256r1_sha256')"

probe_tls ecdsa.local -tls1_3
check_true "ecdsa.local presents ECDSA P-256 cert (TLS 1.3)" \
    "$(works has_cert_both 'Public Key Algorithm: id-ecPublicKey' 'ASN1 OID: prime256v1')"

body=$(curl -skf -m 3 --tls-max 1.2 --resolve "ecdsa.local:$HTTPS_PORT:127.0.0.1" \
    "https://ecdsa.local:$HTTPS_PORT/" || true)
check_true "ecdsa.local accepts TLS 1.2" \
    "$(case "$body" in *"Minnow TLS"*) echo 1 ;; *) echo 0 ;; esac)"

probe_tls ec384.local -tls1_3
check_true "ec384.local presents ECDSA P-384 cert (TLS 1.3)" \
    "$(works has_cert_both 'Public Key Algorithm: id-ecPublicKey' 'ASN1 OID: secp384r1')"
if curl -skf -m 3 --tls-max 1.2 --resolve "ec384.local:$HTTPS_PORT:127.0.0.1" \
        "https://ec384.local:$HTTPS_PORT/" >/dev/null 2>&1; then
    bad "ec384.local enforces TLS 1.3 (rejects TLS 1.2)"
else
    ok "ec384.local enforces TLS 1.3 (rejects TLS 1.2)"
fi

probe_tls rsa.local -tls1_3
check_true "rsa.local presents RSA-2048 cert" \
    "$(works has_cert_both 'Public Key Algorithm: rsaEncryption' 'Public-Key: (2048 bit')"

probe_tls rsa3072.local -tls1_3
check_true "rsa3072.local presents RSA-3072 cert" \
    "$(works has_cert_both 'Public Key Algorithm: rsaEncryption' 'Public-Key: (3072 bit')"
if curl -skf -m 3 --tls-max 1.2 --resolve "rsa3072.local:$HTTPS_PORT:127.0.0.1" \
        "https://rsa3072.local:$HTTPS_PORT/" >/dev/null 2>&1; then
    bad "rsa3072.local enforces TLS 1.3 (rejects TLS 1.2)"
else
    ok "rsa3072.local enforces TLS 1.3 (rejects TLS 1.2)"
fi

# --- ML-DSA dual-certificate vhosts (all three FIPS 204 sets) --------------
if [ "$MODE" = pq ]; then
    PROBE_OSSL=$PQ_OSSL
    # Browser default URL without SNI (https://127.0.0.1:8444/) and the
    # SNI localhost alias must both hit the default ML-DSA-44 dual-cert site.
    probe_tls "" -tls1_3 -sigalgs mldsa44
    check_true "no-SNI default selects ML-DSA-44 for ML-DSA-capable client" \
        "$(works has_both 'Public Key Algorithm: ML-DSA-44' 'Peer signature type: mldsa44')"
    probe_tls localhost -tls1_3 -sigalgs mldsa44
    check_true "SNI localhost selects ML-DSA-44 on default dual-cert site" \
        "$(works has_both 'Public Key Algorithm: ML-DSA-44' 'Peer signature type: mldsa44')"
    probe_tls localhost -tls1_3 -sigalgs ecdsa_secp256r1_sha256
    check_true "SNI localhost classical-only client gets ECDSA fallback" \
        "$(works has_both 'Public Key Algorithm: id-ecPublicKey' 'Peer signature type: ecdsa_secp256r1_sha256')"

    # host, ML-DSA sigalg, certificate label, classical fallback sigalg,
    # classical certificate marker, TLS 1.2 classical cert marker.
    for spec in \
        "mldsa44.local|mldsa44|ML-DSA-44|ecdsa_secp256r1_sha256|ASN1 OID: prime256v1|ecdsa_secp256r1_sha256" \
        "mldsa65.local|mldsa65|ML-DSA-65|ecdsa_secp384r1_sha384|ASN1 OID: secp384r1|ecdsa_secp384r1_sha384" \
        "mldsa87.local|mldsa87|ML-DSA-87|rsa_pss_rsae_sha256|Public-Key: (3072 bit|rsa_pss_rsae_sha256"; do
        OLDIFS=$IFS
        IFS='|'
        set -- $spec
        IFS=$OLDIFS
        host=$1; sig=$2; label=$3; csig=$4; cmarker=$5; t12sig=$6
        body=$(curl -sk -m 3 --resolve "$host:$HTTPS_PORT:127.0.0.1" \
            "https://$host:$HTTPS_PORT/" || true)
        case "$body" in *"Minnow TLS"*) ok "GET https://$host:$HTTPS_PORT/ serves page" ;;
                        *) bad "GET https://$host:$HTTPS_PORT/ serves page" ;; esac
        probe_tls "$host" -tls1_3 -sigalgs "$sig"
        check_true "$host selects $label cert for -sigalgs $sig" \
            "$(works has_both "Public Key Algorithm: $label" "Peer signature type: $sig")"
        probe_tls "$host" -tls1_3 -sigalgs "$csig"
        check_true "$host falls back to classical cert for -sigalgs $csig" \
            "$(works has_cert "$cmarker")"
        probe_tls "$host" -tls1_2 -sigalgs "$t12sig"
        check_true "$host TLS 1.2 uses classical cert" \
            "$(works has_out 'New, TLSv1.2')"
    done
fi

# --- Hybrid and raw ML-KEM groups + classical groups -----------------------
if [ -n "$PQ_OSSL" ]; then
    for group in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 \
                 MLKEM512 MLKEM768 MLKEM1024; do
        out=$(echo | timeout 5 "$PQ_OSSL" s_client \
            -connect "127.0.0.1:$HTTPS_PORT" -servername ecdsa.local \
            -tls1_3 -groups "$group" 2>&1 || true)
        case "$out" in
            *"Negotiated TLS1.3 group: $group"*"New, TLSv1.3"*|*"New, TLSv1.3"*"Negotiated TLS1.3 group: $group"*)
                ok "TLS 1.3 negotiates PQ group $group" ;;
            *) bad "TLS 1.3 negotiates PQ group $group" ;;
        esac
    done
    for pair in "X25519|Peer Temp Key: X25519" \
                "P-256|Peer Temp Key: ECDH, prime256v1" \
                "P-384|Peer Temp Key: ECDH, secp384r1"; do
        group=${pair%%|*}
        marker=${pair##*|}
        out=$(echo | timeout 5 "$PQ_OSSL" s_client \
            -connect "127.0.0.1:$HTTPS_PORT" -servername ecdsa.local \
            -tls1_3 -groups "$group" 2>&1 || true)
        case "$out" in *"$marker"*) ok "classical group $group still works" ;;
                        *) bad "classical group $group still works" ;; esac
    done
else
    echo "SKIP ML-KEM group checks (no OpenSSL >= 3.5 CLI found)"
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
