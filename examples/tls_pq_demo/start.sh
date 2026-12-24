#!/bin/sh
# Start the HTTP->HTTPS redirect + TLS/PQC showcase.
#
#   sh start.sh          # classical algorithms (mbedTLS or OpenSSL backend)
#   sh start.sh pq       # classical + ML-DSA-44/65/87 dual certs
#                        # (requires webserver built with OpenSSL >= 3.5)
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/tls_pq_demo.log"
SOCK=/tmp/minnow-tls-pq-admin.sock
MODE=${1:-classical}
case "$MODE" in
    classical) CONF="$HERE/webserver.conf" ;;
    pq)        CONF="$HERE/webserver-pq.conf" ;;
    *) echo "usage: $0 [classical|pq]" >&2; exit 2 ;;
esac
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
    echo "building webserver..."
    make -C "$ROOT" >/dev/null
fi

# When the linked OpenSSL supports RFC 8879 zlib certificate compression,
# generate a runtime copy of the config under /tmp with tls_cert_compression 1
# on every TLS server block (tracked configs stay portable to all builds).
if "$ROOT/webserver" --tls-features 2>/dev/null | grep -q 'cert_compression_zlib=1'; then
    RUN_CONF="/tmp/minnow/tls_pq_demo_$(basename "$CONF")"
    mkdir -p /tmp/minnow
    python3 - "$CONF" "$RUN_CONF" "$HERE" <<'PYEOF'
import sys
src, dst, here = sys.argv[1], sys.argv[2], sys.argv[3]
out = []
for line in open(src, encoding='utf-8'):
    s = line.strip()
    indent = line[:len(line) - len(line.lstrip())]
    if s.startswith('root '):
        parts = s.split()
        if len(parts) >= 2 and not parts[1].startswith('/'):
            line = '%sroot %s/%s\n' % (indent, here, parts[1])
    if 'certs/' in line:
        line = line.replace('certs/', here + '/certs/')
    out.append(line if line.endswith('\n') else line + '\n')
    if s.startswith('tls_listen '):
        out.append('%stls_cert_compression 1\n' % indent)
open(dst, 'w', encoding='utf-8').write(''.join(out))
PYEOF
    CONF="$RUN_CONF"
    echo "tls_cert_compression 1 enabled on TLS vhosts (RFC 8879 zlib)"
fi

# Generated certs are reused if present; gen-certs.sh creates any missing pair.
if [ "$MODE" = pq ]; then
    sh "$HERE/gen-certs.sh" pq >/dev/null
else
    sh "$HERE/gen-certs.sh" classical >/dev/null
fi

fuser -k 8094/tcp 8444/tcp >/dev/null 2>&1 || true
sleep 0.3
rm -f "$SOCK"
setsid nohup "$ROOT/webserver" "$CONF" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -sf -m 1 --cacert "$HERE/certs/ecdsa.crt" \
            --resolve ecdsa.local:8444:127.0.0.1 \
            https://ecdsa.local:8444/ >/dev/null 2>&1; then
        if [ "$MODE" = pq ]; then
            if ! grep -q 'pq_auth=1' "$LOG"; then
                echo "webserver-pq.conf needs an OpenSSL >= 3.5 backend (ML-DSA)." >&2
                echo "Build it with:" >&2
                echo "  make clean && make TLS_BACKEND=openssl OPENSSL_PREFIX=\$HOME/.local/openssl-4.1.1" >&2
                tail -10 "$LOG" >&2 || true
                fuser -k 8094/tcp 8444/tcp >/dev/null 2>&1 || true
                exit 1
            fi
        fi
        echo "tls_pq_demo ($MODE) up:"
        echo "  HTTP  127.0.0.1:8094 -> 301 Location: https://127.0.0.1:8444"
        echo "  HTTPS 127.0.0.1:8444 (SNI virtual hosts):"
        if [ "$MODE" = pq ]; then
            echo "    mldsa44.local ECDSA P-256 + ML-DSA-44 dual cert (default, also SNI localhost)"
            echo "    mldsa65.local ECDSA P-384 + ML-DSA-65 dual cert"
            echo "    mldsa87.local RSA-3072    + ML-DSA-87 dual cert"
            echo "    ecdsa.local   ECDSA P-256 (classical-only, TLS 1.2+)"
            echo "    ec384.local   ECDSA P-384 (TLS 1.3), rsa.local RSA-2048, rsa3072.local RSA-3072 (JSON log)"
        else
            echo "    ecdsa.local   ECDSA P-256 (default, also SNI localhost, TLS 1.2+)"
            echo "    ec384.local   ECDSA P-384 (TLS 1.3)"
            echo "    rsa.local     RSA-2048    (TLS 1.2+)"
            echo "    rsa3072.local RSA-3072    (TLS 1.3)"
        fi
        echo
        echo "  redirect: curl -s -D - -o /dev/null http://127.0.0.1:8094/"
        echo "  https:    curl -s --cacert $HERE/certs/ecdsa.crt \\"
        echo "              --resolve ecdsa.local:8444:127.0.0.1 https://ecdsa.local:8444/"
        if [ "$MODE" = pq ]; then
            echo "  browser:  open https://localhost:8444/ or https://127.0.0.1:8444/ (default mldsa44.local)"
            echo "            ML-DSA cert requires a client advertising ML-DSA (signature_algorithms)."
            echo "            Firefox 162 release: about:config -> security.tls.enable_mldsa = true, restart."
            echo "            Clients without ML-DSA get the ECDSA fallback by design (ML-KEM key exchange still applies)."
            echo "  verify:   LD_LIBRARY_PATH=$HOME/.local/openssl-4.1.1/lib \\"
            echo "              $HOME/.local/openssl-4.1.1/bin/openssl s_client -connect 127.0.0.1:8444 -sigalgs mldsa44 </dev/null"
            echo "              | openssl x509 -noout -subject -text | grep 'Public Key Algorithm'"
        fi
        echo "  probe:    sh $HERE/probe.sh $MODE"
        echo "  logs:     tail -f $LOG"
        echo "  runtime logging (workers=2, shared, via --admin socket):"
        echo "    $ROOT/webserver --admin $SOCK log_level debug"
        echo "    $ROOT/webserver --admin $SOCK log_format json"
        echo "    $ROOT/webserver --admin $SOCK log_level"
        echo "    $ROOT/webserver --admin $SOCK status ecdsa.local"
        exit 0
    fi
    i=$((i + 1))
    sleep 0.25
done
echo "tls_pq_demo failed to start (see $LOG)" >&2
tail -20 "$LOG" >&2 || true
exit 1
