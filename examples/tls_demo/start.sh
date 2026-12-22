#!/bin/sh
# Start the HTTPS + SNI demo on https://127.0.0.1:8443/ (one webserver process).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/tls_demo.log"
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
    echo "building webserver..."
    make -C "$ROOT" >/dev/null
fi
sh "$HERE/gen-certs.sh"

fuser -k 8443/tcp 2>/dev/null || true
sleep 0.3
setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -sf --cacert "$HERE/certs/alpha.crt" \
        --resolve alpha.local:8443:127.0.0.1 -o /dev/null --max-time 1 \
        https://alpha.local:8443/; then
        echo "tls demo up on :8443 (TLS 1.2+1.3, SNI):"
        echo "  alpha.local (ECDSA P-256, TLS 1.2+, default):"
        echo "    curl --cacert $HERE/certs/alpha.crt --resolve alpha.local:8443:127.0.0.1 https://alpha.local:8443/"
        echo "  beta.local  (RSA-2048, TLS 1.3 only):"
        echo "    curl --cacert $HERE/certs/beta.crt --resolve beta.local:8443:127.0.0.1 https://beta.local:8443/"
        exit 0
    fi
    i=$((i + 1))
    sleep 0.25
done
echo "tls demo failed to answer on :8443 (see $LOG)" >&2
exit 1
