#!/bin/sh
# Start the HTTP/2 sample demo: cleartext h2c on :8096 and TLS ALPN h2 on :8446.
#
#   sh examples/http2_demo/start.sh
#
# Runtime root/certs/config live under /tmp/minnow/http2_demo so nothing
# generated is written into the git worktree.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
RUN_DIR=/tmp/minnow/http2_demo
CERTS="$RUN_DIR/certs"
SITE="$RUN_DIR/site"
LOG="$RUN_DIR/server.log"
SOCK=/tmp/minnow-h2-demo-admin.sock
HTTP_PORT=${H2_HTTP_PORT:-8096}
HTTPS_PORT=${H2_HTTPS_PORT:-8446}

if [ ! -x "$ROOT/webserver" ]; then
    echo "building webserver..."
    make -C "$ROOT" >/dev/null
fi

OSSL=
for c in "${OPENSSL:-}" "${HOME:+$HOME/.local/bin/openssl}" \
         "$(command -v openssl 2>/dev/null || true)"; do
    [ -n "$c" ] && [ -x "$c" ] || continue
    if "$c" version >/dev/null 2>&1; then OSSL=$c; break; fi
done
[ -n "$OSSL" ] || { echo "openssl CLI required to generate demo cert" >&2; exit 1; }

mkdir -p "$CERTS" "$SITE"
if [ ! -s "$CERTS/h2.crt" ] || [ ! -s "$CERTS/h2.key" ]; then
    OPENSSL_CONF=/dev/null "$OSSL" ecparam -name prime256v1 -genkey -noout \
        -out "$CERTS/h2.key" >/dev/null 2>&1
    OPENSSL_CONF=/dev/null "$OSSL" req -x509 -new -key "$CERTS/h2.key" -days 3650 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -out "$CERTS/h2.crt" >/dev/null 2>&1
    chmod 644 "$CERTS/h2.crt"
fi

cp "$HERE/site/index.html" "$SITE/index.html"
# Phase 5 sample assets:
#   style.css  -> dynamically gzip-compressed by Minnow
#   app.js     -> precompressed app.js.gz sidecar (generated with Python gzip)
cat > "$SITE/style.css" <<'CSSEOF'
/* Minnow HTTP/2 + gzip demo stylesheet */
body { font-family: system-ui, sans-serif; margin: 2rem; color: #1c2733; background: #f8fafc; }
h1 { color: #0f766e; font-size: 1.6rem; }
.card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; background: #ffffff; }
CSSEOF
python3 - "$SITE" <<'PYEOF'
import gzip, sys
site = sys.argv[1]
js = ('// Minnow HTTP/2 compression demo module\n'
      'export function greet(name) { return `Hello, ${name}, from compressed HTTP/2!`; }\n') * 80
open(site + '/app.js', 'w', encoding='utf-8').write(js)
open(site + '/app.js.gz', 'wb').write(gzip.compress(js.encode('utf-8'), compresslevel=9, mtime=0))
PYEOF
# Deterministic 256 KiB binary for download/multiplexing timing tests.
python3 -c "import sys; p=sys.argv[1]; data=bytes((i % 251) for i in range(262144)); open(p,'wb').write(data)" \
    "$SITE/big.bin" 2>/dev/null || python3 -c "open('$SITE/big.bin','wb').write(b'Z'*262144)"

cat > "$RUN_DIR/webserver.conf" <<EOF
workers 2
max_connections 512
admin_listen $SOCK
log_level info
log_format common

server {
    listen 127.0.0.1:$HTTP_PORT
    server_name localhost
    server_name 127.0.0.1
    root $SITE
    index index.html
    http2 1
    http2_prior_knowledge 1
    http2_max_streams 128
    gzip 1
    gzip_level 6
    gzip_min_size 256
    precompressed 1
    prefer_precompressed 1
}

server {
    tls_listen 127.0.0.1:$HTTPS_PORT
    server_name localhost
    tls_cert $CERTS/h2.crt
    tls_key $CERTS/h2.key
    tls_min_version 1.2
    tls_alpn h2,http/1.1
    root $SITE
    index index.html
    http2 1
    http2_max_streams 128
    gzip 1
    gzip_level 6
    gzip_min_size 256
    precompressed 1
    prefer_precompressed 1
}
EOF

fuser -k "$HTTP_PORT"/tcp "$HTTPS_PORT"/tcp >/dev/null 2>&1 || true
sleep 0.3
rm -f "$SOCK"
setsid nohup "$ROOT/webserver" "$RUN_DIR/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -skf --http2 -m 1 "https://127.0.0.1:$HTTPS_PORT/" >/dev/null 2>&1 && \
       curl -sf --http2-prior-knowledge -m 1 "http://127.0.0.1:$HTTP_PORT/" >/dev/null 2>&1; then
        echo "http2_demo up:"
        echo "  HTTP  http://127.0.0.1:$HTTP_PORT/   (h2c prior-knowledge, Upgrade: h2c, or HTTP/1.1)"
        echo "  HTTPS https://localhost:$HTTPS_PORT/  (self-signed cert; ALPN h2 or http/1.1)"
        echo "  certs: $CERTS/h2.crt"
        echo
        echo "  curl: curl --http2-prior-knowledge -o /dev/null -w 'version=%{http_version}' http://127.0.0.1:$HTTP_PORT/"
        echo "  curl: curl -k --http2 -o /dev/null -w 'version=%{http_version}' https://127.0.0.1:$HTTPS_PORT/"
        echo "  gzip: curl --http2-prior-knowledge --compressed -D- -o /dev/null http://127.0.0.1:$HTTP_PORT/style.css"
        echo "  sidecar .gz: curl --http2-prior-knowledge -H 'Accept-Encoding: gzip' -D- -o /dev/null http://127.0.0.1:$HTTP_PORT/app.js"
        echo "  logs: tail -f $LOG"
        echo "  log_level: $ROOT/webserver --admin $SOCK log_level debug"
        echo "  stop: fuser -k $HTTP_PORT/tcp $HTTPS_PORT/tcp"
        exit 0
    fi
    i=$((i + 1))
    sleep 0.25
done
echo "http2_demo failed to start (see $LOG)" >&2
tail -20 "$LOG" >&2 || true
exit 1
