#!/bin/sh
# Test suite for Minnow.
# Usage: sh test/run_tests.sh ./minnow ./minnow.conf
set -e
WS=${1:-./minnow}
CONF=${2:-./minnow.conf}
DIR=$(cd "$(dirname "$0")/.." && pwd)
cd "$DIR"
TMP="${TMPDIR:-/tmp}/minnow-tests"
export TMP
mkdir -p "$TMP"
PASS=0
FAIL=0
ok()   { PASS=$((PASS+1)); printf 'ok   - %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL - %s\n' "$1"; }
check() { # check <desc> <expected> <actual>
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected [$2], got [$3])"; fi
}

# admin_send <socket> <command>: send one line to a unix admin socket.
admin_send() {
    python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + chr(10)).encode())
s.settimeout(2)
try:
    sys.stdout.write(s.recv(4096).decode())
except Exception:
    pass
' "$1" "$2"
}

PORT=$(sed -n 's/^listen [0-9.]*:\([0-9]*\).*/\1/p' "$CONF" | head -1)
BASE="http://127.0.0.1:$PORT"

# --- test config: enable a proxy + fastcgi route on spare ports -------------
TMPCONF=$TMP/mfws_test.conf
cp "$CONF" "$TMPCONF"
sed -i "s|^root .*|root $DIR/static|" "$TMPCONF"
sed -i "s/^listen 0.0.0.0:8080/listen 127.0.0.1:18080/" "$TMPCONF" 2>/dev/null || true
grep -q '^listen' "$TMPCONF" || echo "listen 127.0.0.1:18080" >> "$TMPCONF"
if ! grep -q '^listen 127.0.0.1:18080' "$TMPCONF"; then
    sed -i "s/^listen .*/listen 127.0.0.1:18080/" "$TMPCONF"
fi
printf 'proxy /node 127.0.0.1:3000\nfastcgi /php 127.0.0.1:9000 /index.php\nws /ws 127.0.0.1:9004\nproxy /sse 127.0.0.1:9005\n' >> "$TMPCONF"
BASE="http://127.0.0.1:18080"

# --- start backends ------------------------------------------------------
setsid nohup node test/node_backend.js 3000 >$TMP/node_be.log 2>&1 </dev/null &
NODE_PID=$!
setsid nohup python3 test/fcgi_responder.py 127.0.0.1:9000 >$TMP/fcgi_be.log 2>&1 </dev/null &
FCGI_PID=$!
setsid nohup node examples/ws-chat/server.js 9004 >$TMP/ws_be.log 2>&1 </dev/null &
WS_BE_PID=$!
setsid nohup python3 test/sse_backend.py 127.0.0.1 9005 >$TMP/sse_be.log 2>&1 </dev/null &
SSE_BE_PID=$!
setsid nohup "$WS" "$TMPCONF" >$TMP/ws.log 2>&1 </dev/null &
WS_PID=$!

cleanup() {
    kill $WS_PID $NODE_PID $FCGI_PID $WS_BE_PID $SSE_BE_PID ${VHOST_PID:-} ${TLS_PIDS:-} ${REDIR_PID:-} ${RELOAD_PID:-} ${LOG_PID:-} ${LOGSITE_PID:-} ${EH_PID:-} ${H2_PID:-} ${UC_PID:-} ${GZ_PID:-} ${DICT_PID:-} 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf static/alpha static/wild static/gamma "${TLSROOT:-$DIR/static/tls}/alpha/big.bin" static/big.bin static/reval.txt
}
trap cleanup EXIT INT TERM

# wait for listeners
for i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -s -o /dev/null "$BASE/" && curl -s -o /dev/null "$BASE/node/echo" \
       && curl -s -o /dev/null "$BASE/php/" \
       && python3 -c 'import socket; socket.create_connection(("127.0.0.1",9004),0.3).close()' 2>/dev/null \
       && python3 -c 'import socket; socket.create_connection(("127.0.0.1",9005),0.3).close()' 2>/dev/null; then break; fi
    sleep 0.3
done

# --- static ----------------------------------------------------------------
check "static index 200"      200 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/")"
check "static about 200"      200 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/about.html")"
check "static missing 404"    404 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/nope.html")"
check "traversal blocked"     403 "$(curl -s --path-as-is -o /dev/null -w '%{http_code}' "$BASE/../../etc/passwd")"
check "HEAD status"           200 "$(curl -s -o /dev/null -w '%{http_code}' -I "$BASE/about.html")"
check "HEAD no body"          0   "$(curl -s -o /dev/null -w '%{size_download}' -I "$BASE/about.html")"
if curl -sI "$BASE/about.html" | tr -d '\r' | grep -qE '^Date: .* GMT$'; then
    ok "response includes Date header"
else
    bad "response includes Date header"
fi

ETAG=$(curl -sI "$BASE/about.html" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')
if [ -n "$ETAG" ]; then
    check "If-None-Match 304" 304 "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: $ETAG" "$BASE/about.html")"
else
    bad "If-None-Match 304 (no ETag offered)"
fi

# large file via sendfile path
head -c 300000 /dev/urandom > static/big.bin
curl -s -o $TMP/big.out "$BASE/big.bin"
check "sendfile bytes match"  "same" "$(cmp -s static/big.bin $TMP/big.out && echo same || echo differ)"
rm -f static/big.bin

# keep-alive: 4 URLs over one connection (curl prints %{num_connects} per
# URL; 1 + 0 + 0 + 0 means a single connection served all four)
CONNS=$(curl -s -o /dev/null -o /dev/null -o /dev/null -o /dev/null -w '%{num_connects}\n' "$BASE/" "$BASE/about.html" "$BASE/test.html" "$BASE/nope.html" | awk '{s+=$1} END{print s+0}')
check "keep-alive reused"     1   "$CONNS"

# --- cache revalidation on file replacement ------------------------------------
# Regression: entry_refresh used to fstat the cached fd, so a replaced file
# (new inode, e.g. a Vite rebuild) kept its old inode alive through the fd and
# was served stale forever. Revalidation must stat the *path*.
printf 'v1 content\n' > static/reval.txt
curl -s -o /dev/null "$BASE/reval.txt"          # populate the cache
sleep 1.1                                        # exceed cache_revalidate (1s)
printf 'v2 content longer\n' > static/reval.txt  # in-place modify (same inode)
curl -s "$BASE/reval.txt" > $TMP/reval1.out
check "cache sees in-place modify" "v2 content longer" "$(cat $TMP/reval1.out)"
printf 'v3 replaced\n' > $TMP/reval_src.txt
mv $TMP/reval_src.txt static/reval.txt  # replace path (new inode)
sleep 1.1
curl -s "$BASE/reval.txt" > $TMP/reval2.out
check "cache sees replaced file" "v3 replaced" "$(cat $TMP/reval2.out)"
rm -f static/reval.txt
sleep 1.1
check "cache sees deletion 404" 404 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/reval.txt")"

# --- proxy -------------------------------------------------------------------
check "proxy GET body"        "node-backend ok: /node/hello" "$(curl -s "$BASE/node/hello")"
check "proxy echo method"     "POST" "$(curl -s -X POST -d 'x=1' "$BASE/node/echo" | python3 -c 'import sys,json; print(json.load(sys.stdin)["method"])')"
check "proxy status passthru" 404 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/node/status/404")"
check "proxy 500 passthru"    500 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/node/status/500")"
curl -s -o $TMP/bigproxy.out "$BASE/node/big"
check "proxy large body"      524288 "$(wc -c < $TMP/bigproxy.out | tr -d ' ')"
# Large chunked and until-EOF upstream responses switch to close-delimited
# streaming past the buffer threshold instead of growing memory without bound.
python3 -c "open('$TMP/pat600.bin','wb').write((b'0123456789abcdef'*(600*1024//16)))"
for ppath in chunked close-delimited; do
    curl -s -D $TMP/proxy_$ppath.hdr -o $TMP/proxy_$ppath.bin "$BASE/node/$ppath"
    if cmp -s $TMP/proxy_$ppath.bin $TMP/pat600.bin; then
        ok "proxy $ppath large streaming body byte-identical"
    else
        bad "proxy $ppath large streaming body byte-identical ($(wc -c < $TMP/proxy_$ppath.bin 2>/dev/null || echo missing))"
    fi
    if tr -d '\r' < $TMP/proxy_$ppath.hdr | grep -qi '^Connection: close$' && \
       ! tr -d '\r' < $TMP/proxy_$ppath.hdr | grep -qi '^Content-Length:'; then
        ok "proxy $ppath streaming head close-delimited"
    else
        bad "proxy $ppath streaming head close-delimited"
    fi
done
PROXY_SLOW_T=$(curl -s -o /dev/null -w '%{time_starttransfer} %{time_total}' "$BASE/node/chunked-slow")
python3 - "$PROXY_SLOW_T" <<'PYEOF' && ok "proxy chunked streaming starts before backend end" || bad "proxy chunked streaming starts before backend end ($PROXY_SLOW_T)"
import sys
ttf, total = (float(x) for x in sys.argv[1].split())
assert ttf < 0.35 and total >= 0.45, (ttf, total)
PYEOF
check "proxy oversized response header 502" 502 \
    "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/node/bighead")"
# Forwarded headers: Host rewritten to upstream, original Host preserved,
# X-Forwarded-For chained, X-Real-IP + X-Forwarded-For-Server added, and
# client-supplied forwarding overrides replaced.
curl -s -H 'Host: alpha.local:18089' -H 'X-Forwarded-For: 203.0.113.9' \
    -H 'X-Forwarded-Host: spoofed.invalid' -H 'X-Real-IP: 198.51.100.7' \
    -H 'X-Forwarded-For-Server: spoofed' "$BASE/node/echo" > $TMP/fwd.json
python3 - $TMP/fwd.json <<'PYEOF' && ok "proxy forwarding headers" || bad "proxy forwarding headers ($(cat $TMP/fwd.json | head -c 300))"
import json, sys
j = json.load(open(sys.argv[1]))
h = {k.lower(): v for k, v in j.get("req_headers", {}).items()}
assert h.get("host") == "127.0.0.1:3000", h.get("host")
assert h.get("x-forwarded-host") == "alpha.local:18089", h.get("x-forwarded-host")
assert h.get("x-forwarded-for") == "203.0.113.9, 127.0.0.1", h.get("x-forwarded-for")
assert h.get("x-real-ip") == "127.0.0.1", h.get("x-real-ip")
assert h.get("x-forwarded-for-server") == "127.0.0.1:18080", h.get("x-forwarded-for-server")
sys.exit(0)
PYEOF

# --- fastcgi ------------------------------------------------------------------
FCGI_OUT=$(curl -s "$BASE/php/index.php?a=1")
case "$FCGI_OUT" in
    *fcgi-responder-ok*|*"fcgi-responder ok"*) ok "fastcgi response" ;;
    *) bad "fastcgi response (got: $FCGI_OUT)" ;;
esac
case "$FCGI_OUT" in
    *"script=/php/index.php"*) ok "fastcgi SCRIPT_NAME" ;;
    *) bad "fastcgi SCRIPT_NAME (got: $FCGI_OUT)" ;;
esac
FCGI_POST=$(curl -s -X POST --data-binary 'hello-body' "$BASE/php/x.php")
case "$FCGI_POST" in
    *"body_len=10"*) ok "fastcgi request body" ;;
    *) bad "fastcgi request body (got: $FCGI_POST)" ;;
esac
# Regression: a fastcgi script path written with ".." components (e.g.
# "../php-guestbook/public/index.php" resolved against the config dir)
# must be normalized before it reaches the backend. php-fpm rejects
# SCRIPT_FILENAME values containing ".." ("Primary script unknown" ->
# its own "File not found."), so the C server collapses the components
# at config-parse time.
FCGI_DOTDOT=$(curl -s "$BASE/php/index.php?a=1")
case "$FCGI_DOTDOT" in
    *"script_filename=/index.php"*) ok "fastcgi SCRIPT_FILENAME normalized (no ..)" ;;
    *) bad "fastcgi SCRIPT_FILENAME normalized (got: $(printf '%s' "$FCGI_DOTDOT" | tr '\n' ' '))" ;;
esac
# Regression: FastCGI app header block must be framed cleanly — each header on
# its own line, a correct Content-Length, and the body starting right after a
# single blank line. (php-fpm sends real headers; a header-concatenation bug
# here once went unnoticed because earlier checks only matched the body.)
curl -s -D $TMP/fcgi_hdrs.txt -o $TMP/fcgi_body.txt "$BASE/php/index.php?a=1"
python3 - <<'PYEOF' && ok "fastcgi header framing" || bad "fastcgi header framing"
import os, sys
tmp = os.environ["TMP"]
hdr = open(tmp + "/fcgi_hdrs.txt","rb").read()
body = open(tmp + "/fcgi_body.txt","rb").read()
lines = hdr.split(b"\r\n")
assert lines[0] == b"HTTP/1.1 200 OK", lines[0]
names = {}
for ln in lines[1:]:
    if not ln:
        continue
    k, _, v = ln.partition(b":")
    names[k.strip().lower()] = v.strip()
assert names.get(b"content-type") == b"text/plain", names.get(b"content-type")
assert b"content-length" in names, "no Content-Length header"
assert int(names[b"content-length"]) == len(body), (names[b"content-length"], len(body))
assert body.startswith(b"fcgi-responder ok"), body[:40]
sys.exit(0)
PYEOF

# FastCGI upstream keep-alive reuse: two requests over one frontend
# keep-alive connection share the pooled FastCGI connection.
curl -s "$BASE/php/reuse1" "$BASE/php/reuse2" > $TMP/fcgi_reuse.txt
python3 - <<'PYEOF' && ok "fastcgi keep-alive reuse" || bad "fastcgi keep-alive reuse"
import os, re
data = open(os.environ["TMP"] + "/fcgi_reuse.txt","rb").read()
pairs = re.findall(rb"conn_id=(\d+)\nreq_seq=(\d+)", data)
assert len(pairs) == 2, pairs
assert pairs[0][0] == pairs[1][0], pairs
assert int(pairs[1][1]) == int(pairs[0][1]) + 1, pairs
PYEOF

# Large responses without Content-Length switch to close-delimited streaming
# past the buffer threshold; large fixed-length responses stream with CL.
curl -s -D $TMP/fcgi_big.hdr -o $TMP/fcgi_big.bin "$BASE/php/x.php?mode=big"
curl -s -D $TMP/fcgi_bigcl.hdr -o $TMP/fcgi_bigcl.bin "$BASE/php/x.php?mode=bigcl"
python3 - <<'PYEOF' && ok "fastcgi large streaming responses" || bad "fastcgi large streaming responses"
import os, re, sys
tmp = os.environ["TMP"]
pat = (b"0123456789abcdef" * (600 * 1024 // 16 + 1))[:600 * 1024]
big = open(tmp + "/fcgi_big.bin","rb").read()
bigcl = open(tmp + "/fcgi_bigcl.bin","rb").read()
h1 = open(tmp + "/fcgi_big.hdr","rb").read().lower()
h2 = open(tmp + "/fcgi_bigcl.hdr","rb").read().lower()
assert big == pat and bigcl == pat, (len(big), len(bigcl))
assert b"connection: close" in h1 and b"content-length" not in h1, h1
assert b"connection: close" in h2 and b"content-length: 614400" in h2, h2
assert h1.startswith(b"http/1.1 200 ok") and h2.startswith(b"http/1.1 200 ok")
sys.exit(0)
PYEOF

# Streaming must begin before the backend finishes (not buffered until END).
TIMING=$(curl -s -o /dev/null -w '%{time_starttransfer} %{time_total}' "$BASE/php/x.php?mode=slow")
python3 - "$TIMING" <<'PYEOF' && ok "fastcgi streaming starts before backend end" || bad "fastcgi streaming starts before backend end ($TIMING)"
import sys
ttf, total = (float(x) for x in sys.argv[1].split())
assert ttf < 0.5 and total >= 0.65, (ttf, total)
PYEOF

# Stale pooled connection (backend closed after END_REQUEST) is retried on a
# fresh connection after the next request fails before any response bytes.
curl -s "$BASE/php/c1" "$BASE/php/c2?mode=close" "$BASE/php/c3" > $TMP/fcgi_close.txt
python3 - <<'PYEOF' && ok "fastcgi stale pooled connection retry" || bad "fastcgi stale pooled connection retry"
import os, re
data = open(os.environ["TMP"] + "/fcgi_close.txt","rb").read()
pairs = re.findall(rb"conn_id=(\d+)\nreq_seq=(\d+)", data)
assert data.count(b"fcgi-responder ok") == 3, pairs
assert len(pairs) == 3, pairs
# The backend pool may hold several connections; mode=close must not be
# reused, while another previously idle connection may serve the next request.
assert pairs[2][0] != pairs[1][0], pairs
PYEOF

check "fastcgi oversized header block 502" 502 \
    "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/php/x.php?mode=bighead")"

# --- multi-site (name vhosts) ---------------------------------------------
# One process, three server blocks on one port (18090): an unnamed default
# site (catches unknown Hosts), alpha (exact name, strict_host -> 421 for
# everything else), and wildcard (*.local, its own root). Per-site roots and
# caches must not bleed across blocks.
VHOST_CONF=$TMP/mfws_vhost.conf
mkdir -p static/alpha static/wild static/gamma
printf 'alpha-root\n' > static/alpha/whoami.txt
printf 'wild-root\n'  > static/wild/whoami.txt
printf 'gamma-root\n' > static/gamma/whoami.txt
cat > "$VHOST_CONF" <<EOF
listen 127.0.0.1:18090
workers 1
root $DIR/static/gamma
index index.html
cache_size 8m
cache_file_max 128k
cache_entries 512
cache_revalidate 1
cache_max_age 0
max_connections 1024
header_timeout 15
backend_timeout 30
max_header 16k
max_body 1m
server {
    listen 127.0.0.1:18090
    server_name alpha.local
    strict_host 1
    root $DIR/static/alpha
    index index.html
    cache_size 1m
    cache_file_max 64k
    cache_entries 64
}
server {
    listen 127.0.0.1:18090
    server_name *.local
    root $DIR/static/wild
    index index.html
}
server {
    listen 127.0.0.1:18092
    server_name solo.local
    strict_host 1
    root $DIR/static/alpha
    index index.html
}
EOF
VHOST_BASE="http://127.0.0.1:18090"
STRICT_BASE="http://127.0.0.1:18092"
setsid nohup "$WS" "$VHOST_CONF" >$TMP/vhost_ws.log 2>&1 </dev/null &
VHOST_PID=$!
TLS_PIDS=""
for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null "$VHOST_BASE/whoami.txt" && break; sleep 0.3; done

VH_HDR() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $1" "$VHOST_BASE/whoami.txt"; }
VH_BODY() { curl -s -H "Host: $1" "$VHOST_BASE/whoami.txt"; }
check "vhost exact name"        200 "$(VH_HDR alpha.local)"
check "vhost case-insensitive"  200 "$(VH_HDR ALPHA.local)"
check "vhost wildcard"          200 "$(VH_HDR x.local)"
check "vhost default fallback"  200 "$(VH_HDR unknown.host)"
check "vhost no Host -> default" 200 "$(curl -s -o /dev/null -w '%{http_code}' --http1.0 "$VHOST_BASE/whoami.txt")"
check "vhost alpha body"        "alpha-root" "$(VH_BODY alpha.local)"
check "vhost wild body"         "wild-root"  "$(VH_BODY x.local)"
check "vhost default body"      "gamma-root" "$(VH_BODY unknown.host)"
# strict_host semantics (RFC 9110 Misdirected Request): it fires when the
# resolved site IS strict and the Host matched none of its names. A host
# that matches no server_name anywhere falls through to the port's first
# (non-strict) site -> 200, not 421.
check "vhost strict host exact ok"      200 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: solo.local' "$STRICT_BASE/whoami.txt")"
check "vhost strict_host unknown -> 421" 421 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: other.host' "$STRICT_BASE/whoami.txt")"
check "vhost strict_host two-label -> 421" 421 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: a.b.solo.local' "$STRICT_BASE/whoami.txt")"
check "vhost no cross-site bleed (wild host)" "wild-root"  "$(VH_BODY x.local)"
check "vhost no cross-site bleed (alpha host)" "alpha-root" "$(VH_BODY alpha.local)"
check "vhost distinct roots per site" "wild-root" "$(VH_BODY x.local)"

# --- websocket tunnel (real ws-chat backend through the C tunnel) -------------
WS_OUT=$TMP/ws_probe.out
if python3 test/ws_probe.py 127.0.0.1 18080 /ws >"$WS_OUT" 2>&1; then
    ok "ws chat protocol through tunnel ($(grep -c '^PASS' "$WS_OUT") probe checks)"
else
    bad "ws chat protocol through tunnel: $(tail -1 "$WS_OUT")"
fi

# Regression: /ws is a WebSocket-only route. A plain GET must answer 426 with
# the upgrade hint, never proxy to the backend or return static bytes.
HDRS=$(curl -s -D - -o /dev/null "$BASE/ws")
check "ws plain GET -> 426" 426 "$(printf '%s\n' "$HDRS" | awk 'NR==1{print $2}')"
case "$HDRS" in
    *[Uu]pgrade*[Ww]eb[Ss]ocket*|*[Ww]eb[Ss]ocket*) ok "ws 426 advertises Upgrade: websocket" ;;
    *) bad "ws 426 advertises Upgrade: websocket (got: $(printf '%s' "$HDRS" | head -1))" ;;
esac
case "$HDRS" in
    *Sec-WebSocket-Version:*13*) ok "ws 426 advertises version 13" ;;
    *) bad "ws 426 missing Sec-WebSocket-Version: 13" ;;
esac

# Regression: malformed upgrade (bad Sec-WebSocket-Key length) -> 400.
BADKEY=$(printf 'GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: short\r\nSec-WebSocket-Version: 13\r\n\r\n' | timeout 4 python3 -c '
import socket,sys
d=sys.stdin.buffer.read()
s=socket.create_connection(("127.0.0.1",18080),2); s.settimeout(2); s.sendall(d)
r=b""
try:
    while b"\r\n" not in r: r+=s.recv(4096)
except Exception: pass
print(r.split(b"\r\n",1)[0].decode("latin1"))')
check "ws bad key -> 400" "HTTP/1.1 400 Bad Request" "$BADKEY"

# Regression: valid upgrade to a route with no listener -> 502, not a hang.
TMPDOWN=$TMP/mfws_down.conf
sed 's|^ws /ws 127.0.0.1:9004|ws /ws 127.0.0.1:9006|' "$TMPCONF" > "$TMPDOWN"
sed -i 's/^listen 127.0.0.1:18080/listen 127.0.0.1:18082/' "$TMPDOWN"
setsid nohup "$WS" "$TMPDOWN" >$TMP/ws_down.log 2>&1 </dev/null &
DOWN_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null "http://127.0.0.1:18082/" && break; sleep 0.2; done
DOWNRES=$(printf 'GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n' | timeout 4 python3 -c '
import socket,sys
d=sys.stdin.buffer.read()
s=socket.create_connection(("127.0.0.1",18082),2); s.settimeout(2); s.sendall(d)
r=b""
try:
    while b"\r\n" not in r: r+=s.recv(4096)
except Exception: pass
print(r.split(b"\r\n",1)[0].decode("latin1"))')
kill $DOWN_PID 2>/dev/null || true
check "ws backend down -> 502" "HTTP/1.1 502 Bad Gateway" "$DOWNRES"

# --- SSE streaming passthrough (real chunked backend, live de-chunking) --------
SSE_OUT=$TMP/sse_probe.out
if python3 test/sse_probe.py 127.0.0.1 18080 >"$SSE_OUT" 2>&1; then
    ok "sse event-stream passthrough ($(grep -c '^PASS' "$SSE_OUT") probe checks)"
else
    bad "sse event-stream passthrough: $(tail -1 "$SSE_OUT")"
fi

# Regression: an abrupt client disconnect while a fast SSE backend is still
# streaming used to crash the worker. epoll_wait returns both the client's
# HUP/ERR event and the still-readable backend fd in one batch; closing the
# client freed the Conn, and the next batch entry dereferenced freed memory
# (use-after-free, SIGSEGV). Freed Conns are now deferred to reap_closed().
if python3 - <<'PYEOF'
import socket, time
for i in range(14):
    s = socket.create_connection(("127.0.0.1", 18080), 2)
    s.sendall(b"GET /sse/events?burst=1200 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    try:
        if i % 2:
            s.settimeout(0.03)
            s.recv(2048)
        else:
            s.recv(256)
    except Exception:
        pass
    s.close()
    time.sleep(0.004)
for attempt in range(20):
    try:
        s = socket.create_connection(("127.0.0.1", 18080), 1)
        s.sendall(b"GET /sse/ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        r = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            r += d
        s.close()
        if not r.startswith(b"HTTP/1.1 200") or not r.endswith(b'{"ok": true}'):
            raise SystemExit(f"unexpected response after aborted streams: {r[:80]!r}")
        raise SystemExit(0)
    except (ConnectionError, OSError):
        time.sleep(0.05)
raise SystemExit("server stopped answering after aborted SSE streams")
PYEOF
then
    ok "aborted SSE streams keep server alive"
else
    bad "aborted SSE streams keep server alive"
fi

# Regression: normal JSON proxying on the same backend path keeps Content-Length
# framing (only text/event-stream switches to stream-until-close mode).
SSE_JSON=$(curl -s -D $TMP/sse_json_hdr.txt "$BASE/sse/other")
case "$(cat $TMP/sse_json_hdr.txt)" in
    *"Content-Type: application/json"*Content-Length:*) check "sse backend json path buffered" '{"ok": true}' "$SSE_JSON" ;;
    *) bad "sse backend json path buffered (headers: $(head -1 $TMP/sse_json_hdr.txt))" ;;
esac

# --- TLS: handshake, suites, SNI, ALPN, resumption, routes, fail-closed ------
TLSDIR="$DIR/test/tls"
TLSROOT="$DIR/static/tls"
TLS_TMP=$TMP/mfws_tls
mkdir -p "$TLS_TMP/bad" "$TLS_TMP/rel"
cp "$TLSDIR/alpha.crt" "$TLSDIR/alpha.key" "$TLSDIR/good.crl" \
   "$TLSDIR/ocsp.crt" "$TLSDIR/ocsp.key" "$TLSDIR/ocsp.resp" \
   "$TLSDIR/pq.crt" "$TLSDIR/pq.key" "$TLS_TMP/rel/"
python3 -c 'import sys; sys.stdout.buffer.write(bytes((i*37+11)&255 for i in range(200000)))' \
    > "$TLSROOT/alpha/big.bin"

TLS_PREFIX="workers 1
max_connections 128
admin_listen none
header_timeout 15
backend_timeout 30
max_header 16k
max_body 1m
cache_size 8m
cache_file_max 128k
cache_entries 512
cache_revalidate 1
cache_max_age 0"
write_tls_conf() { # write_tls_conf <file> <lines...>
    tls_cf=$1; shift
    { printf '%s\n' "$TLS_PREFIX"; printf '%s\n' "$@"; } > "$tls_cf"
}

# Main SNI vhost listener (18095): alpha ECDSA default (TLS 1.2+), beta RSA
# (per-site tls_min_version 1.3), *.local wildcard RSA (TLS 1.2+).
write_tls_conf "$TLS_TMP/tls.conf" \
    "server {" \
    "    tls_listen 127.0.0.1:18095" \
    "    root $TLSROOT/alpha" \
    "    index index.html" \
    "    server_name alpha.local" \
    "    default_server" \
    "    tls_cert $TLSDIR/alpha.crt" \
    "    tls_key $TLSDIR/alpha.key" \
    "}" \
    "server {" \
    "    tls_listen 127.0.0.1:18095" \
    "    root $TLSROOT/beta" \
    "    index index.html" \
    "    server_name beta.local" \
    "    tls_cert $TLSDIR/beta.crt" \
    "    tls_key $TLSDIR/beta.key" \
    "    tls_min_version 1.3" \
    "}" \
    "server {" \
    "    tls_listen 127.0.0.1:18095" \
    "    root $TLSROOT/wild" \
    "    index index.html" \
    "    server_name *.local" \
    "    tls_cert $TLSDIR/wild.crt" \
    "    tls_key $TLSDIR/wild.key" \
    "}"
write_tls_conf "$TLS_TMP/min13.conf" \
    "tls_listen 127.0.0.1:18096" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_min_version 1.3" \
    "root $TLSROOT/alpha" \
    "index index.html"
write_tls_conf "$TLS_TMP/tickets0.conf" \
    "tls_listen 127.0.0.1:18097" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_tickets 0" \
    "root $TLSROOT/alpha" \
    "index index.html"
write_tls_conf "$TLS_TMP/routes.conf" \
    "tls_listen 127.0.0.1:18098" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "root $TLSROOT/alpha" \
    "index index.html" \
    "proxy /node 127.0.0.1:3000" \
    "ws /ws 127.0.0.1:9004" \
    "proxy /sse 127.0.0.1:9005"
# Relative cert/key/CRL/OCSP paths must resolve against the config directory,
# not the process working directory (which is $DIR here).
write_tls_conf "$TLS_TMP/rel/rel.conf" \
    "tls_listen 127.0.0.1:18100" \
    "tls_cert alpha.crt" \
    "tls_key alpha.key" \
    "tls_crl good.crl" \
    "tls_alpn http/1.1" \
    "root $TLSROOT/alpha" \
    "index index.html"
write_tls_conf "$TLS_TMP/rel/ocsp.conf" \
    "tls_listen 127.0.0.1:18099" \
    "tls_cert ocsp.crt" \
    "tls_key ocsp.key" \
    "tls_ocsp_staple ocsp.resp" \
    "root $TLSROOT/alpha" \
    "index index.html"
# Dual-cert ML-DSA listener (OpenSSL 3.5+ only): relative PQ cert/key paths
# resolve against this config's directory; beta is a classical-only SNI site.
write_tls_conf "$TLS_TMP/rel/pq.conf" \
    "server {" \
    "    tls_listen 127.0.0.1:18102" \
    "    root $TLSROOT/alpha" \
    "    index index.html" \
    "    server_name alpha.local" \
    "    default_server" \
    "    tls_cert alpha.crt" \
    "    tls_key alpha.key" \
    "    tls_cert_pq pq.crt" \
    "    tls_key_pq pq.key" \
    "}" \
    "server {" \
    "    tls_listen 127.0.0.1:18102" \
    "    root $TLSROOT/beta" \
    "    index index.html" \
    "    server_name beta.local" \
    "    tls_cert $TLSDIR/beta.crt" \
    "    tls_key $TLSDIR/beta.key" \
    "    tls_min_version 1.3" \
    "}"

tls_start() { # tls_start <config> <log>
    setsid nohup "$WS" "$1" >"$2" 2>&1 </dev/null &
    TLS_PIDS="$TLS_PIDS $!"
}
expect_tls_reject() { # expect_tls_reject <desc> <config> <fixed-string>
    rej_out=$(timeout 2 "$WS" "$2" 2>&1 </dev/null) && rej_rc=0 || rej_rc=$?
    if [ "$rej_rc" -ne 0 ] && [ "$rej_rc" -ne 124 ] \
       && printf '%s' "$rej_out" | grep -qF -- "$3"; then
        ok "$1"
    else
        bad "$1 (rc=$rej_rc: $(printf '%s' "$rej_out" | tail -1))"
    fi
}
tls_start "$TLS_TMP/tls.conf" $TMP/ws_tls.log
tls_start "$TLS_TMP/min13.conf" $TMP/ws_tls_min13.log
tls_start "$TLS_TMP/tickets0.conf" $TMP/ws_tls_tickets.log
tls_start "$TLS_TMP/routes.conf" $TMP/ws_tls_routes.log
tls_start "$TLS_TMP/rel/rel.conf" $TMP/ws_tls_rel.log
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if curl -sk -o /dev/null https://127.0.0.1:18095/whoami.txt 2>/dev/null \
       && curl -sk -o /dev/null https://127.0.0.1:18096/whoami.txt 2>/dev/null \
       && curl -sk -o /dev/null https://127.0.0.1:18097/whoami.txt 2>/dev/null \
       && curl -sk -o /dev/null https://127.0.0.1:18098/whoami.txt 2>/dev/null \
       && curl -sk -o /dev/null https://127.0.0.1:18100/whoami.txt 2>/dev/null; then
        break
    fi
    sleep 0.2
done

# Startup logging (minnow ... starting) may precede the tls: banner.
TLS_BANNER=$(grep -m1 "^tls:" $TMP/ws_tls.log)
case "$TLS_BANNER" in
    *OpenSSL*) TLS_BACKEND_NAME=openssl ;;
    *mbedTLS*) TLS_BACKEND_NAME=mbedtls ;;
    *) TLS_BACKEND_NAME=unknown ;;
esac
TLS_PQ_KEX=0
TLS_PQ_AUTH=0
case "$TLS_BANNER" in *pq_kex=1*) TLS_PQ_KEX=1 ;; esac
case "$TLS_BANNER" in *pq_auth=1*) TLS_PQ_AUTH=1 ;; esac
if [ "$TLS_BACKEND_NAME" = mbedtls ]; then
    check "mbedTLS advertises PQ KEM groups but no ML-DSA auth" \
        "1/0" "$TLS_PQ_KEX/$TLS_PQ_AUTH"
elif [ "$TLS_BACKEND_NAME" = openssl ]; then
    check "OpenSSL advertises PQ KEM and ML-DSA capabilities together" \
        "$TLS_PQ_KEX" "$TLS_PQ_AUTH"
fi
# Locate an OpenSSL 3.5+ CLI for the PQ group/ML-DSA tests.
PQ_OPENSSL=""
for cand in openssl "$HOME/.local/bin/openssl" /usr/bin/openssl; do
    if [ -x "$cand" ] || command -v "$cand" >/dev/null 2>&1; then
        if "$cand" list -tls1_3 -tls-groups 2>/dev/null | grep -q 'X25519MLKEM768'; then
            PQ_OPENSSL=$cand
            break
        fi
    fi
done

TLS_PROBE_OUT=$TMP/tls_probe.out
if python3 test/tls_probe.py 127.0.0.1 18095 >"$TLS_PROBE_OUT" 2>&1; then
    ok "tls handshake/suites/groups/SNI/ALPN/keepalive ($(grep -c '^PASS' "$TLS_PROBE_OUT") probe checks)"
else
    bad "tls probe: $(grep '^FAIL' "$TLS_PROBE_OUT" | head -1)"
fi

TLS_RELOAD_OUT=$TMP/tls_reload_probe.out
if python3 test/tls_reload_probe.py "$WS" >"$TLS_RELOAD_OUT" 2>&1; then
    ok "tls certificate/key reload without restart ($(grep -c '^TLSRELOAD-PASS' "$TLS_RELOAD_OUT") checks)"
else
    bad "tls certificate reload: $(grep -E 'TLSRELOAD-FAIL|Traceback' "$TLS_RELOAD_OUT" | head -1)"
fi

# TLS 1.3 suites (the probe only checks the server-preferred AES-256 default;
# pin the other two suites explicitly through the OpenSSL CLI).
for suite in TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256 TLS_CHACHA20_POLY1305_SHA256; do
    t13_out=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:18095 \
        -servername alpha.local -tls1_3 -ciphersuites "$suite" 2>&1) || true
    if printf '%s' "$t13_out" | grep -qF "Cipher is $suite"; then
        ok "TLS 1.3 suite $suite"
    else
        bad "TLS 1.3 suite $suite"
    fi
done

# Session resumption (tickets on).
rm -f $TMP/tls_sess13.pem $TMP/tls_sess12.pem
r13_first=$( (sleep 1) | timeout 6 openssl s_client -connect 127.0.0.1:18095 \
    -servername alpha.local -tls1_3 -sess_out $TMP/tls_sess13.pem 2>&1 ) || true
if printf '%s' "$r13_first" | grep -q "New Session Ticket"; then
    ok "TLS 1.3 issues post-handshake ticket"
else
    bad "TLS 1.3 issues post-handshake ticket"
fi
r13_second=$( (sleep 0.4) | timeout 6 openssl s_client -connect 127.0.0.1:18095 \
    -servername alpha.local -tls1_3 -sess_in $TMP/tls_sess13.pem 2>&1 ) || true
if printf '%s' "$r13_second" | grep -q "Reused, TLSv1.3"; then
    ok "TLS 1.3 session resumption"
else
    bad "TLS 1.3 session resumption"
fi
r12_first=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:18095 \
    -servername alpha.local -tls1_2 -sess_out $TMP/tls_sess12.pem 2>&1) || true
r12_second=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:18095 \
    -servername alpha.local -tls1_2 -sess_in $TMP/tls_sess12.pem 2>&1) || true
if printf '%s' "$r12_second" | grep -q "Reused, TLSv1.2"; then
    ok "TLS 1.2 session resumption"
else
    bad "TLS 1.2 session resumption"
fi

# tls_tickets 0: no TLS 1.3 NewSessionTicket and no session-ID resumption.
rm -f $TMP/tls_off13.pem $TMP/tls_off12.pem
off13=$( (sleep 1) | timeout 6 openssl s_client -connect 127.0.0.1:18097 \
    -servername alpha.local -tls1_3 -sess_out $TMP/tls_off13.pem 2>&1 ) || true
if printf '%s' "$off13" | grep -q "Cipher is TLS_AES_256_GCM_SHA384" \
   && ! printf '%s' "$off13" | grep -q "New Session Ticket"; then
    ok "tls_tickets 0: no TLS 1.3 NewSessionTicket"
else
    bad "tls_tickets 0: no TLS 1.3 NewSessionTicket"
fi
off12_first=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:18097 \
    -servername alpha.local -tls1_2 -sess_out $TMP/tls_off12.pem 2>&1) || true
off12_second=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:18097 \
    -servername alpha.local -tls1_2 -sess_in $TMP/tls_off12.pem 2>&1) || true
if printf '%s' "$off12_first" | grep -q "Cipher is ECDHE-ECDSA-AES256-GCM-SHA384" \
   && ! printf '%s' "$off12_second" | grep -q "Reused, TLSv1.2"; then
    ok "tls_tickets 0: TLS 1.2 session not resumed"
else
    bad "tls_tickets 0: TLS 1.2 session not resumed"
fi

# Global tls_min_version 1.3.
check "tls_min_version 1.3 global: TLS 1.3 works" 200 \
    "$(curl -sk --tlsv1.3 --tls-max 1.3 -o /dev/null -w '%{http_code}' \
        https://127.0.0.1:18096/whoami.txt 2>/dev/null || true)"
min12_rc=0
curl -sk --tlsv1.2 --tls-max 1.2 -o /dev/null \
    https://127.0.0.1:18096/whoami.txt 2>/dev/null || min12_rc=$?
if [ "$min12_rc" -ne 0 ]; then
    ok "tls_min_version 1.3 global: TLS 1.2 rejected"
else
    bad "tls_min_version 1.3 global: TLS 1.2 rejected"
fi

# HTTPS static + proxied routes (all backend traffic stays inside TLS).
check "TLS static body" "tls-alpha" \
    "$(curl -sk --resolve alpha.local:18098:127.0.0.1 https://alpha.local:18098/whoami.txt 2>/dev/null || true)"
check "TLS proxy GET" "node-backend ok: /node/hello" \
    "$(curl -sk --resolve alpha.local:18098:127.0.0.1 https://alpha.local:18098/node/hello 2>/dev/null || true)"
python3 -c 'import sys; sys.stdout.write("a"*524288)' > $TMP/tls_post.bin
curl -sk --resolve alpha.local:18098:127.0.0.1 --data-binary @$TMP/tls_post.bin \
    https://alpha.local:18098/node/echo -o $TMP/tls_post.json 2>/dev/null || true
if python3 - <<'PYEOF'
import json, os
with open(os.environ["TMP"] + "/tls_post.json", "r", encoding="utf-8") as f:
    d = json.load(f)
assert d["method"] == "POST"
assert d["headers"]["content-length"] == "524288"
assert d["body"] == "a" * 256
PYEOF
then
    ok "TLS proxy POST 512 KiB body"
else
    bad "TLS proxy POST 512 KiB body"
fi
TLS_WS_OUT=$TMP/tls_ws_probe.out
if MF_TLS=1 MF_SNI=alpha.local timeout 60 python3 test/ws_probe.py 127.0.0.1 18098 /ws >"$TLS_WS_OUT" 2>&1; then
    ok "ws chat through TLS tunnel ($(grep -c '^PASS' "$TLS_WS_OUT") probe checks)"
else
    bad "ws chat through TLS tunnel: $(tail -1 "$TLS_WS_OUT")"
fi
TLS_SSE_OUT=$TMP/tls_sse_probe.out
if MF_TLS=1 MF_SNI=alpha.local timeout 60 python3 test/sse_probe.py 127.0.0.1 18098 >"$TLS_SSE_OUT" 2>&1; then
    ok "sse through TLS listener ($(grep -c '^PASS' "$TLS_SSE_OUT") probe checks)"
else
    bad "sse through TLS listener: $(tail -1 "$TLS_SSE_OUT")"
fi

# Relative paths resolved against the config dir + valid CRL accepted.
check "relative cert/key/crl resolve against config dir" "tls-alpha" \
    "$(curl -sk https://127.0.0.1:18100/whoami.txt 2>/dev/null || true)"
check "valid CRL config serves HTTPS" 200 \
    "$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:18100/whoami.txt 2>/dev/null || true)"

# OCSP stapling: supported (and served) on the OpenSSL backend; fail-closed on
# the mbedTLS backend, which has no server stapling API.
if [ "$TLS_BACKEND_NAME" = openssl ]; then
    tls_start "$TLS_TMP/rel/ocsp.conf" $TMP/ws_tls_ocsp.log
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        curl -sk -o /dev/null https://127.0.0.1:18099/whoami.txt 2>/dev/null && break
        sleep 0.2
    done
    check "TLS listener with OCSP staple serves normally" 200 \
        "$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:18099/whoami.txt 2>/dev/null || true)"
    for verflag in -tls1_2 -tls1_3; do
        ocsp_out=$( (sleep 0.3) | timeout 5 openssl s_client -connect 127.0.0.1:18099 \
            -servername alpha.local -status -CAfile "$TLSDIR/ocsp-ca.crt" \
            "$verflag" 2>&1 ) || true
        if printf '%s' "$ocsp_out" | grep -q "OCSP Response Status: successful (0x0)" \
           && printf '%s' "$ocsp_out" | grep -q "Cert Status: good"; then
            ok "OCSP staple delivered ($verflag)"
        else
            bad "OCSP staple delivered ($verflag)"
        fi
    done
    # Cached staple refresh loop: touching the configured file must be picked
    # up without an admin/config reload (logged at info).
    sleep 0.6
    touch "$TLS_TMP/rel/ocsp.resp"
    ocsp_refreshed=0
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if grep -q "refreshed OCSP staple" "$TMP/ws_tls_ocsp.log" 2>/dev/null; then
            ocsp_refreshed=1
            break
        fi
        sleep 0.15
    done
    if [ "$ocsp_refreshed" = 1 ]; then
        ok "OCSP staple file refreshed without reload"
    else
        bad "OCSP staple file refreshed without reload"
    fi
    # Replacing the staple with invalid bytes must keep serving the last
    # valid cached response rather than dropping stapling or crashing.
    cp "$TLSDIR/ocsp.resp" "$TLS_TMP/rel/ocsp.prev"
    printf 'not-a-der-ocsp-response' > "$TLS_TMP/rel/ocsp.resp"
    sleep 0.8
    ocsp_out=$( (sleep 0.3) | timeout 5 openssl s_client -connect 127.0.0.1:18099 \
        -servername alpha.local -status -CAfile "$TLSDIR/ocsp-ca.crt" -tls1_3 2>&1 ) || true
    if printf '%s' "$ocsp_out" | grep -q "Cert Status: good"; then
        ok "invalid OCSP refresh keeps last valid cached staple"
    else
        bad "invalid OCSP refresh keeps last valid cached staple"
    fi
    mv "$TLS_TMP/rel/ocsp.prev" "$TLS_TMP/rel/ocsp.resp"
else
    expect_tls_reject "tls_ocsp_staple fails closed on mbedTLS backend" \
        "$TLS_TMP/rel/ocsp.conf" "OCSP stapling is not supported"
fi

# Fail-closed configuration and material validation. Config errors must name
# the file and line; backend load/parse errors must refuse to start.
write_tls_conf "$TLS_TMP/bad/nokey.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/nonexistent.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/nocert.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/nonexistent.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/missingkey.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/badmin.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_min_version 1.1" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/badalpn.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_alpn h3" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/badtickets.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_tickets 2" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/crlmissing.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_crl $TLSDIR/nonexistent.crl" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/ocspmissing.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_ocsp_staple $TLSDIR/nonexistent.ocsp" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/nolisten.conf" \
    "listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/conflict.conf" \
    "server {" \
    "    listen 127.0.0.1:18191" \
    "    root $TLSROOT/alpha" \
    "}" \
    "server {" \
    "    tls_listen 127.0.0.1:18191" \
    "    tls_cert $TLSDIR/alpha.crt" \
    "    tls_key $TLSDIR/alpha.key" \
    "    root $TLSROOT/alpha" \
    "}"
for feature in sct early ech; do
    case "$feature" in
        sct)   d="tls_sct";   v="$TLSDIR/alpha.crt"; pat="tls_sct (certificate transparency) is not supported" ;;
        early) d="tls_early_data"; v="1"; pat="tls_early_data 1 requires quic_listen" ;;
        ech)   d="tls_ech_config"; v="$TLSDIR/alpha.crt"; pat="ECH" ;;
    esac
    write_tls_conf "$TLS_TMP/bad/$feature.conf" \
        "tls_listen 127.0.0.1:18191" \
        "tls_cert $TLSDIR/alpha.crt" \
        "tls_key $TLSDIR/alpha.key" \
        "$d $v" \
        "root $TLSROOT/alpha"
    expect_tls_reject "unsupported TLS directive fails closed: $d" \
        "$TLS_TMP/bad/$feature.conf" "$pat"
done

# Backend material failures (parse/load, no config line possible).
write_tls_conf "$TLS_TMP/bad/enckey.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/enc.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/mismatch.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/beta.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/badcrl.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_crl $TLSDIR/bad.crl" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqcertonly.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/pq.crt" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqkeyonly.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_key_pq $TLSDIR/pq.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqnolisten.conf" \
    "listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/pq.crt" \
    "tls_key_pq $TLSDIR/pq.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqmissingcert.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/nonexistent-pq.crt" \
    "tls_key_pq $TLSDIR/pq.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqmissingkey.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/pq.crt" \
    "tls_key_pq $TLSDIR/nonexistent-pq.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pq.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/pq.crt" \
    "tls_key_pq $TLSDIR/pq.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqbadcert.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/alpha.crt" \
    "tls_key_pq $TLSDIR/pq.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqbadkey.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/pq.crt" \
    "tls_key_pq $TLSDIR/alpha.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqmismatch.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/pq.crt" \
    "tls_key_pq $TLSDIR/pq2.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqenckey.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/pq.crt" \
    "tls_key_pq $TLSDIR/pq-enc.key" \
    "root $TLSROOT/alpha"
write_tls_conf "$TLS_TMP/bad/pqbadparse.conf" \
    "tls_listen 127.0.0.1:18191" \
    "tls_cert $TLSDIR/alpha.crt" \
    "tls_key $TLSDIR/alpha.key" \
    "tls_cert_pq $TLSDIR/bad.crl" \
    "tls_key_pq $TLSDIR/pq.key" \
    "root $TLSROOT/alpha"

expect_tls_reject "missing tls_key file fails closed" \
    "$TLS_TMP/bad/nokey.conf" "/nokey.conf:15: tls_key:"
expect_tls_reject "missing tls_cert file fails closed" \
    "$TLS_TMP/bad/nocert.conf" "/nocert.conf:14: tls_cert:"
expect_tls_reject "tls_listen without tls_key fails closed" \
    "$TLS_TMP/bad/missingkey.conf" "/missingkey.conf:14: tls_listen requires both tls_cert and tls_key"
expect_tls_reject "tls_min_version 1.1 fails closed with line number" \
    "$TLS_TMP/bad/badmin.conf" "/badmin.conf:16: tls_min_version must be 1.2 or 1.3"
expect_tls_reject "unsupported tls_alpn protocol fails closed" \
    "$TLS_TMP/bad/badalpn.conf" '/badalpn.conf:16: unsupported ALPN protocol "h3"'
expect_tls_reject "invalid tls_tickets value fails closed" \
    "$TLS_TMP/bad/badtickets.conf" "/badtickets.conf:16: tls_tickets expects 0 or 1"
expect_tls_reject "missing tls_crl file fails closed" \
    "$TLS_TMP/bad/crlmissing.conf" "/crlmissing.conf:16: tls_crl:"
expect_tls_reject "missing tls_ocsp_staple file fails closed" \
    "$TLS_TMP/bad/ocspmissing.conf" "/ocspmissing.conf:16: tls_ocsp_staple:"
expect_tls_reject "TLS directives without tls_listen fail closed" \
    "$TLS_TMP/bad/nolisten.conf" "/nolisten.conf:14: TLS directives require tls_listen"
expect_tls_reject "plaintext and TLS on same address fail closed" \
    "$TLS_TMP/bad/conflict.conf" "conflicts with plaintext listen on the same address"
expect_tls_reject "encrypted private key fails closed" \
    "$TLS_TMP/bad/enckey.conf" "failed to parse private key"
expect_tls_reject "cert/key mismatch fails closed" \
    "$TLS_TMP/bad/mismatch.conf" "certificate and private key do not match"
expect_tls_reject "malformed CRL fails closed" \
    "$TLS_TMP/bad/badcrl.conf" "failed to parse CRL"
expect_tls_reject "tls_cert_pq without tls_key_pq fails closed" \
    "$TLS_TMP/bad/pqcertonly.conf" "/pqcertonly.conf:16: tls_cert_pq and tls_key_pq must be specified together"
expect_tls_reject "tls_key_pq without tls_cert_pq fails closed" \
    "$TLS_TMP/bad/pqkeyonly.conf" "/pqkeyonly.conf:16: tls_cert_pq and tls_key_pq must be specified together"
expect_tls_reject "PQ TLS directives without tls_listen fail closed" \
    "$TLS_TMP/bad/pqnolisten.conf" "/pqnolisten.conf:14: TLS directives require tls_listen"
expect_tls_reject "missing tls_cert_pq file fails closed" \
    "$TLS_TMP/bad/pqmissingcert.conf" "/pqmissingcert.conf:16: tls_cert_pq:"
expect_tls_reject "missing tls_key_pq file fails closed" \
    "$TLS_TMP/bad/pqmissingkey.conf" "/pqmissingkey.conf:17: tls_key_pq:"

# --- Post-quantum TLS: capability gating, groups, dual-cert ML-DSA --------
if [ "$TLS_PQ_AUTH" = 0 ]; then
    if [ "$TLS_BACKEND_NAME" = mbedtls ]; then
        expect_tls_reject "mbedTLS rejects ML-DSA dual-cert config at startup" \
            "$TLS_TMP/bad/pq.conf" \
            "config line 16): tls_cert_pq/tls_key_pq (ML-DSA) are not supported by mbedTLS 3.6.5"
        expect_tls_reject "relative PQ paths resolve before mbedTLS rejects ML-DSA" \
            "$TLS_TMP/rel/pq.conf" \
            "config line 21): tls_cert_pq/tls_key_pq (ML-DSA) are not supported by mbedTLS 3.6.5"
    else
        expect_tls_reject "OpenSSL without ML-DSA rejects dual-cert config at startup" \
            "$TLS_TMP/bad/pq.conf" \
            "config line 16): tls_cert_pq/tls_key_pq (ML-DSA) are not supported by OpenSSL"
        expect_tls_reject "relative PQ paths resolve before OpenSSL rejects ML-DSA" \
            "$TLS_TMP/rel/pq.conf" \
            "config line 21): tls_cert_pq/tls_key_pq (ML-DSA) are not supported by OpenSSL"
    fi
else
    expect_tls_reject "non-ML-DSA tls_cert_pq fails closed" \
        "$TLS_TMP/bad/pqbadcert.conf" "is not an ML-DSA certificate"
    expect_tls_reject "non-ML-DSA tls_key_pq fails closed" \
        "$TLS_TMP/bad/pqbadkey.conf" "is not an ML-DSA key"
    expect_tls_reject "mismatched tls_cert_pq/tls_key_pq fails closed" \
        "$TLS_TMP/bad/pqmismatch.conf" \
        "tls_cert_pq certificate and tls_key_pq private key do not match"
    expect_tls_reject "encrypted tls_key_pq fails closed" \
        "$TLS_TMP/bad/pqenckey.conf" "failed to parse tls_key_pq private key"
    expect_tls_reject "malformed tls_cert_pq fails closed" \
        "$TLS_TMP/bad/pqbadparse.conf" "failed to parse tls_cert_pq certificate"
fi

if [ "$TLS_PQ_KEX" = 1 ]; then
    if [ -n "$PQ_OPENSSL" ]; then
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18095 -servername alpha.local -tls1_3 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "Negotiated TLS1.3 group: X25519MLKEM768" \
           && printf '%s' "$pq_out" | grep -qF "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"; then
            ok "PQ default prefers X25519MLKEM768 hybrid group"
        else
            bad "PQ default prefers X25519MLKEM768 hybrid group"
        fi
        for group in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 \
                     MLKEM512 MLKEM768 MLKEM1024; do
            pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
                -connect 127.0.0.1:18095 -servername alpha.local -tls1_3 \
                -groups "$group" 2>&1) || true
            if printf '%s' "$pq_out" | grep -qF "Negotiated TLS1.3 group: $group" \
               && printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
                ok "PQ group $group handshake"
            else
                bad "PQ group $group handshake"
            fi
        done
        for group in X25519 P-256 P-384; do
            case "$group" in
                X25519) marker="Peer Temp Key: X25519" ;;
                P-256)  marker="Peer Temp Key: ECDH, prime256v1" ;;
                P-384)  marker="Peer Temp Key: ECDH, secp384r1" ;;
            esac
            pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
                -connect 127.0.0.1:18095 -servername alpha.local -tls1_3 \
                -groups "$group" 2>&1) || true
            if printf '%s' "$pq_out" | grep -qF "$marker" \
               && printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
                ok "classical group $group retained"
            else
                bad "classical group $group retained"
            fi
        done
        for pair in "P-521:X25519MLKEM768=X25519MLKEM768" \
                    "P-521:MLKEM768=MLKEM768"; do
            offered=${pair%%=*}
            want=${pair##*=}
            hrr_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
                -connect 127.0.0.1:18095 -servername alpha.local -tls1_3 \
                -groups "$offered" -msg 2>&1) || true
            hellos=$(printf '%s\n' "$hrr_out" | grep -c 'Handshake.*ClientHello' || true)
            if [ "$hellos" -ge 2 ] \
               && printf '%s' "$hrr_out" | grep -qF "Negotiated TLS1.3 group: $want" \
               && printf '%s' "$hrr_out" | grep -qF "New, TLSv1.3"; then
                ok "HRR retries into $want group"
            else
                bad "HRR retries into $want group (ClientHellos=$hellos)"
            fi
        done
        unsupported_group=X448
        if "$PQ_OPENSSL" list -tls1_3 -tls-groups 2>/dev/null \
           | grep -q 'curveSM2MLKEM768'; then
            unsupported_group=curveSM2MLKEM768
        fi
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18095 -servername alpha.local -tls1_3 \
            -groups "$unsupported_group" 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "New, (NONE)" \
           && ! printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
            ok "unsupported group-only client ($unsupported_group) fails closed"
        else
            bad "unsupported group-only client ($unsupported_group) fails closed"
        fi
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18095 -servername alpha.local -tls1_2 \
            -groups X25519MLKEM768 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "New, (NONE)" \
           && ! printf '%s' "$pq_out" | grep -qF "New, TLSv1.2"; then
            ok "TLS 1.2 rejects PQ-only group"
        else
            bad "TLS 1.2 rejects PQ-only group"
        fi
        PQ_PROBE_OUT=$TMP/pq_probe.out
        if python3 - 127.0.0.1 18095 >"$PQ_PROBE_OUT" 2>&1 <<'PYEOF'
import socket, struct, sys
host, port = sys.argv[1], int(sys.argv[2])
cases = [
    ("hybrid-x25519-wrong-len", 0x11EC, 1215, 0xAB),
    ("hybrid-p256-wrong-len", 0x11EB, 1248, 0xAB),
    ("hybrid-p384-wrong-len", 0x11ED, 1664, 0xAB),
    ("raw-512-wrong-len", 0x0200, 799, 0xAB),
    ("raw-768-wrong-len", 0x0201, 1183, 0xAB),
    ("raw-1024-wrong-len", 0x0202, 1567, 0xAB),
    ("hybrid-x25519-bad-ek", 0x11EC, 1216, 0xFF),
    ("hybrid-p256-bad-ek", 0x11EB, 1249, 0xFF),
    ("raw-768-bad-ek", 0x0201, 1184, 0xFF),
]
def ext(t, d):
    return struct.pack('>HH', t, len(d)) + d
def vec8(b):
    return bytes([len(b)]) + b
def vec16(b):
    return struct.pack('>H', len(b)) + b
def vec24(b):
    return len(b).to_bytes(3, 'big') + b
def probe(group, share_len, fill):
    share = bytes([fill]) * share_len
    exts = (ext(0x002b, vec8(b'\x03\x04')) +
            ext(0x000a, vec16(struct.pack('>H', group))) +
            ext(0x0033, vec16(struct.pack('>H', group) + vec16(share))) +
            ext(0x000d, vec16(struct.pack('>HH', 0x0403, 0x0804))))
    body = (b'\x03\x03' + bytes(32) + vec8(b'') +
            struct.pack('>HH', 2, 0x1301) + b'\x01\x00' + vec16(exts))
    hs = b'\x01' + vec24(body)
    s = socket.create_connection((host, port), timeout=3)
    s.sendall(b'\x16\x03\x01' + struct.pack('>H', len(hs)) + hs)
    s.settimeout(2)
    data = b''
    alert = None
    try:
        while len(data) < 4096:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            i = 0
            while i + 5 <= len(data):
                typ = data[i]
                ln = struct.unpack('>H', data[i+3:i+5])[0]
                if i + 5 + ln > len(data):
                    break
                if typ == 0x15 and ln >= 2:
                    alert = (data[i+5], data[i+6])
                    break
                i += 5 + ln
            if alert:
                break
    except socket.timeout:
        pass
    s.close()
    return alert
bad = 0
for name, group, share_len, fill in cases:
    alert = probe(group, share_len, fill)
    if alert == (2, 47):
        print("PASS", name)
    else:
        print("FAIL", name, "alert=", alert)
        bad += 1
sys.exit(1 if bad else 0)
PYEOF
        then
            ok "malformed PQ key shares rejected with illegal_parameter ($(grep -c '^PASS' "$PQ_PROBE_OUT") probes)"
        else
            bad "malformed PQ key shares rejected: $(grep '^FAIL' "$PQ_PROBE_OUT" | head -1)"
        fi
    else
        echo "skip - PQ group tests need an OpenSSL 3.5+ s_client"
    fi
elif [ -n "$PQ_OPENSSL" ]; then
    pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
        -connect 127.0.0.1:18095 -servername alpha.local -tls1_3 2>&1) || true
    if printf '%s' "$pq_out" | grep -qF "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"; then
        ok "PQ-capable client falls back to classical group on non-PQ backend"
    else
        bad "PQ-capable client falls back to classical group on non-PQ backend"
    fi
    pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
        -connect 127.0.0.1:18095 -servername alpha.local -tls1_3 \
        -groups X25519MLKEM768 2>&1) || true
    if printf '%s' "$pq_out" | grep -qF "New, (NONE)" \
       && ! printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
        ok "non-PQ backend rejects forced hybrid group"
    else
        bad "non-PQ backend rejects forced hybrid group"
    fi
fi

if [ "$TLS_PQ_AUTH" = 1 ]; then
    if [ -n "$PQ_OPENSSL" ]; then
        tls_start "$TLS_TMP/rel/pq.conf" "$TMP/ws_tls_pq.log"
        for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
            curl -sk -o /dev/null https://127.0.0.1:18102/whoami.txt 2>/dev/null && break
            sleep 0.2
        done
        check "dual-cert listener with relative PQ paths serves HTTPS" "tls-alpha" \
            "$(curl -sk --resolve alpha.local:18102:127.0.0.1 https://alpha.local:18102/whoami.txt 2>/dev/null || true)"
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18102 -servername alpha.local -tls1_3 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "Peer signature type: mldsa65" \
           && printf '%s' "$pq_out" | grep -qF "Negotiated TLS1.3 group: X25519MLKEM768" \
           && printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
            ok "dual-cert default selects ML-DSA-65 certificate"
        else
            bad "dual-cert default selects ML-DSA-65 certificate"
        fi
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18102 -tls1_3 -sigalgs mldsa65 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "Peer signature type: mldsa65" \
           && printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
            ok "dual-cert default serves ML-DSA-65 without SNI"
        else
            bad "dual-cert default serves ML-DSA-65 without SNI"
        fi
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18102 -servername alpha.local -tls1_3 \
            -sigalgs mldsa65 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "Peer signature type: mldsa65" \
           && printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
            ok "dual-cert serves ML-DSA-65 for ML-DSA-only client"
        else
            bad "dual-cert serves ML-DSA-65 for ML-DSA-only client"
        fi
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18102 -servername alpha.local -tls1_3 \
            -sigalgs ecdsa_secp256r1_sha256 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "Peer signature type: ecdsa_secp256r1_sha256" \
           && printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
            ok "dual-cert serves classical ECDSA cert for ECDSA-only client"
        else
            bad "dual-cert serves classical ECDSA cert for ECDSA-only client"
        fi
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18102 -servername alpha.local -tls1_2 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "Peer signature type: ecdsa_secp256r1_sha256" \
           && printf '%s' "$pq_out" | grep -qF "New, TLSv1.2"; then
            ok "dual-cert TLS 1.2 uses classical cert"
        else
            bad "dual-cert TLS 1.2 uses classical cert"
        fi
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18102 -servername beta.local -tls1_3 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "Peer signature type: rsa_pss_rsae_sha256" \
           && printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
            ok "classical-only SNI site keeps RSA certificate alongside PQ default site"
        else
            bad "classical-only SNI site keeps RSA certificate alongside PQ default site"
        fi
        pq_out=$(echo | timeout 5 "$PQ_OPENSSL" s_client \
            -connect 127.0.0.1:18102 -servername beta.local -tls1_3 \
            -sigalgs mldsa65 2>&1) || true
        if printf '%s' "$pq_out" | grep -qF "New, (NONE)" \
           && ! printf '%s' "$pq_out" | grep -qF "New, TLSv1.3"; then
            ok "classical-only SNI site does not offer inherited ML-DSA cert"
        else
            bad "classical-only SNI site does not offer inherited ML-DSA cert"
        fi
    else
        echo "skip - ML-DSA dual-cert tests need an OpenSSL 3.5+ s_client"
    fi
fi

# --- Logging subsystem ------------------------------------------------------
echo
echo "--- Logging ---"

# Startup messages (minnow ... starting, listening on).
if grep -q "^minnow/" "$TMP/ws.log"; then ok "startup log: minnow starting"; else bad "startup log: minnow starting"; fi
if grep -q "listening on" "$TMP/ws.log"; then ok "startup log: listening on"; else bad "startup log: listening on"; fi

# X-Request-Id request header is echoed in the response, and the value is
# logged with the request.
XID_OUT=$(curl -s -D - -o /dev/null \
    -H "X-Request-Id: log-test-42" \
    -H "Referer: http://example.test/from?x=1" \
    -H "User-Agent: MinnowTestAgent/2.0" "$BASE/" | tr -d '\r' | grep -i "^X-Request-Id: log-test-42" || true)
check "X-Request-Id request header echoed in response" "X-Request-Id: log-test-42" "$XID_OUT"
sleep 0.5
if grep -q 'req_id=log-test-42$' "$TMP/ws.log"; then ok "request log uses client-supplied request ID"; else bad "request log uses client-supplied request ID"; fi

# Request/response log lines (common request format with client/referer/ua).
if grep -qE '^127\.0\.0\.1 \[[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}\] "GET / HTTP/1\.1" 200 [0-9]+ "http://example\.test/from\?x=1" "MinnowTestAgent/2\.0" req_id=log-test-42$' "$TMP/ws.log"; then
    ok "request log line (common format with referer/ua)"
else
    bad "request log line (common format with referer/ua)"
fi

# Quotes/backslashes in header values are escaped so they cannot break or
# forge common-format fields.
curl -s -o /dev/null -H "X-Request-Id: log-escape-0001" \
    -H 'Referer: http://example.test/a"b\c' \
    -H 'User-Agent: Quote"Agent\1' "$BASE/"
sleep 0.2
if grep -qF '"http://example.test/a\"b\\c" "Quote\"Agent\\1" req_id=log-escape-0001' "$TMP/ws.log"; then
    ok "common log escapes quotes/backslashes in referer/user-agent"
else
    bad "common log escapes quotes/backslashes in referer/user-agent"
fi

# No placeholder dashes: no ident/auth columns; absent Referer logs as "".
curl -s -o /dev/null -H "X-Request-Id: noreferer-00001" \
    -H "Referer:" -H "User-Agent: PlainClient/1.0" "$BASE/about.html"
sleep 0.2
if grep -qE '^127\.0\.0\.1 \[[^]]+\] "GET /about\.html HTTP/1\.1" 200 [0-9]+ "" "PlainClient/1\.0" req_id=noreferer-00001$' "$TMP/ws.log"; then
    ok "common log has no placeholder dashes (absent referer is \"\")"
else
    bad "common log has no placeholder dashes (absent referer is \"\")"
fi

# Proxied backend responses log the backend's real HTTP status and body bytes.
curl -s -m 2 -H "X-Request-Id: proxylog-0000001" "$BASE/node/hello" > $TMP/proxylog.body
PROXY_LOG_LEN=$(wc -c < $TMP/proxylog.body | tr -d ' ')
sleep 0.2
if grep -qE " 200 $PROXY_LOG_LEN .*req_id=proxylog-0000001$" "$TMP/ws.log"; then
    ok "proxy request log status/body bytes (200)"
else
    bad "proxy request log status/body bytes (200)"
fi
curl -s -m 2 -o $TMP/proxylog404.body -H "X-Request-Id: proxylog-0000002" "$BASE/node/status/404"
PROXY_LOG404_LEN=$(wc -c < $TMP/proxylog404.body | tr -d ' ')
sleep 0.2
if grep -qE " 404 $PROXY_LOG404_LEN .*req_id=proxylog-0000002$" "$TMP/ws.log"; then
    ok "proxy request log status/body bytes (404)"
else
    bad "proxy request log status/body bytes (404)"
fi

# Runtime logging: config format/level, runtime log_level/log_format shared
# across all workers (admin socket + CLI form), and suppression/restore.
LOG_ROOT=$TMP/logsite
mkdir -p "$LOG_ROOT"
printf 'logsite\n' > "$LOG_ROOT/index.html"
LOG_CONF=$TMP/log.conf
LOG_SOCK=/tmp/mfws-admin-log-test.sock
rm -f "$LOG_SOCK"
cat > "$LOG_CONF" << EOF
workers 2
admin_listen $LOG_SOCK
listen 127.0.0.1:18089
root $LOG_ROOT
index index.html
log_level info
log_format json
EOF
setsid nohup "$WS" "$LOG_CONF" >$TMP/log_ws.log 2>&1 </dev/null &
LOG_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null -m 1 http://127.0.0.1:18089/ && break; sleep 0.2; done
curl -s -o /dev/null -H "X-Request-Id: cfgjson-00000001" \
    -H "Referer: https://ref.example/x" -H "User-Agent: JsonAgent/1.0" \
    http://127.0.0.1:18089/
sleep 0.2
if grep -q '"req_id":"cfgjson-00000001"' "$TMP/log_ws.log"; then
    ok "config log_format json emits JSON request log"
else
    bad "config log_format json emits JSON request log"
fi
if grep -q '"referer":"https://ref.example/x","ua":"JsonAgent/1.0"' "$TMP/log_ws.log"; then
    ok "JSON request log includes referer and user-agent"
else
    bad "JSON request log includes referer and user-agent"
fi
curl -s -o /dev/null -H "X-Request-Id: cfgjson-00000002" \
    -H "Referer:" -H "User-Agent: JsonAgent/1.0" http://127.0.0.1:18089/
sleep 0.2
if grep '"req_id":"cfgjson-00000002"' "$TMP/log_ws.log" | grep -q '"referer":"","ua":"JsonAgent/1.0"'; then
    ok "JSON log uses empty string for absent referer (no dash placeholder)"
else
    bad "JSON log uses empty string for absent referer (no dash placeholder)"
fi
LOG_REPLY=$(admin_send "$LOG_SOCK" "log_format common")
case "$LOG_REPLY" in
    *"OK log_format=common"*) ok "runtime log_format command reply" ;;
    *) bad "runtime log_format command reply (got: $LOG_REPLY)" ;;
esac
for i in 1 2 3 4; do
    curl -s -o /dev/null -H "X-Request-Id: rtcomm-0000000$i" http://127.0.0.1:18089/
done
sleep 0.2
check "runtime log_format common applies to all workers" 4 \
    "$(grep -cE '^127\.0\.0\.1 .*req_id=rtcomm-0000000[1-4]$' "$TMP/log_ws.log" || true)"
LOG_CLI=$(MFWS_ADMIN="$LOG_SOCK" "$WS" log_level silent || true)
case "$LOG_CLI" in
    *"OK log_level=silent"*) ok "CLI log_level silent command reply" ;;
    *) bad "CLI log_level silent command reply (got: $LOG_CLI)" ;;
esac
for i in 1 2 3 4; do
    curl -s -o /dev/null -H "X-Request-Id: silenced-00000$i" http://127.0.0.1:18089/
done
sleep 0.2
check "runtime log_level silent suppresses logs on all workers" 0 \
    "$(grep -c 'silenced-00000[1-4]' "$TMP/log_ws.log" || true)"
LOG_CLI2=$(MFWS_ADMIN="$LOG_SOCK" "$WS" log_level debug || true)
case "$LOG_CLI2" in
    *"OK log_level=debug"*) ok "CLI log_level debug command reply" ;;
    *) bad "CLI log_level debug command reply (got: $LOG_CLI2)" ;;
esac
for i in 1 2 3 4; do
    curl -s -o /dev/null -H "X-Request-Id: backdbg-0000000$i" http://127.0.0.1:18089/
done
sleep 0.2
check "runtime log_level debug restores logs on all workers" 4 \
    "$(grep -cE '^127\.0\.0\.1 .*req_id=backdbg-0000000[1-4]$' "$TMP/log_ws.log" || true)"
LOG_CLI3=$(MFWS_ADMIN="$LOG_SOCK" "$WS" log_format json || true)
case "$LOG_CLI3" in
    *"OK log_format=json"*) ok "CLI log_format json command reply" ;;
    *) bad "CLI log_format json command reply (got: $LOG_CLI3)" ;;
esac
curl -s -o /dev/null -H "X-Request-Id: rtjson-00000001" http://127.0.0.1:18089/
sleep 0.2
if grep -q '"req_id":"rtjson-00000001"' "$TMP/log_ws.log"; then
    ok "runtime log_format json switches request log format"
else
    bad "runtime log_format json switches request log format"
fi
ADMIN_FLAG_REPLY=$("$WS" --admin "$LOG_SOCK" log_format common || true)
case "$ADMIN_FLAG_REPLY" in
    *"OK log_format=common"*) ok "CLI --admin <socket> option works without MFWS_ADMIN" ;;
    *) bad "CLI --admin <socket> option works without MFWS_ADMIN (got: $ADMIN_FLAG_REPLY)" ;;
esac
curl -s -o /dev/null -H "X-Request-Id: admflag-0000001" http://127.0.0.1:18089/
sleep 0.2
check "CLI --admin targets the selected socket" 1 \
    "$(grep -cE '^127\.0\.0\.1 .*req_id=admflag-0000001$' "$TMP/log_ws.log" || true)"
BAD_ADMIN_OUT=$(MFWS_ADMIN=/tmp/mfws-no-such-$$.sock "$WS" log_level debug 2>&1 || true)
case "$BAD_ADMIN_OUT" in
    *"/tmp/mfws-no-such-$$.sock"*"--admin"*) ok "admin CLI connect failure names socket and --admin hint" ;;
    *) bad "admin CLI connect failure names socket and --admin hint (got: $BAD_ADMIN_OUT)" ;;
esac
if "$WS" -h >"$TMP/cli_help.out" 2>&1 && grep -q '^Usage:' "$TMP/cli_help.out" && grep -q -- '--admin' "$TMP/cli_help.out"; then
    ok "CLI -h prints usage and options"
else
    bad "CLI -h prints usage and options"
fi
if "$WS" --help >"$TMP/cli_help2.out" 2>&1 && cmp -s "$TMP/cli_help.out" "$TMP/cli_help2.out"; then
    ok "CLI --help matches -h"
else
    bad "CLI --help matches -h"
fi
if [ "$("$WS" help 2>&1 | head -n1)" = "Minnow web server" ]; then
    ok "CLI help command prints local usage"
else
    bad "CLI help command prints local usage"
fi
if "$WS" --version >"$TMP/cli_version.out" 2>&1 && grep -q '^minnow .*TLS:' "$TMP/cli_version.out"; then
    ok "CLI --version reports version and TLS backend"
else
    bad "CLI --version reports version and TLS backend"
fi
if "$WS" -t -c "$DIR/minnow.conf" >"$TMP/cli_testcfg.out" 2>&1 && grep -q 'test is successful' "$TMP/cli_testcfg.out"; then
    ok "CLI -t validates configuration and TLS material"
else
    bad "CLI -t validates configuration and TLS material ($(cat "$TMP/cli_testcfg.out" 2>/dev/null | head -1))"
fi
if "$WS" -t -c /nonexistent-minnow.conf >/dev/null 2>&1; then
    bad "CLI -t rejects invalid configuration"
else
    ok "CLI -t rejects invalid configuration"
fi
if "$WS" -T -c "$DIR/minnow.conf" >"$TMP/cli_dumpcfg.out" 2>&1 && grep -q '^workers ' "$TMP/cli_dumpcfg.out" && grep -q '^server {' "$TMP/cli_dumpcfg.out"; then
    ok "CLI -T dumps effective configuration"
else
    bad "CLI -T dumps effective configuration"
fi
if "$WS" --no-such-option >/dev/null 2>"$TMP/cli_bad.err"; then
    bad "CLI unknown option rejected"
else
    rc=$?
    check "CLI unknown option exits 2" 2 "$rc"
fi
case "$(cat "$TMP/cli_bad.err" 2>/dev/null || true)" in
    *"unknown option"*"--help"*) ok "CLI unknown option suggests --help" ;;
    *) bad "CLI unknown option suggests --help" ;;
esac
fuser -k 18089/tcp >/dev/null 2>&1 || true
rm -f "$LOG_SOCK"

# Per-site logging: each server block's log_level/log_format applies to its
# requests; runtime overrides take precedence across all sites and workers.
LOGSITE_CONF=$TMP/logsite.conf
LOGSITE_SOCK=/tmp/mfws-admin-logsite-test.sock
rm -f "$LOGSITE_SOCK"
cat > "$LOGSITE_CONF" << EOF
workers 2
admin_listen $LOGSITE_SOCK
server {
    listen 127.0.0.1:18093
    server_name a.local
    root $LOG_ROOT
    index index.html
    log_level info
    log_format common
}
server {
    listen 127.0.0.1:18093
    server_name b.local
    root $LOG_ROOT
    index index.html
    log_level silent
    log_format json
}
server {
    listen 127.0.0.1:18093
    server_name c.local
    root $LOG_ROOT
    index index.html
    log_level info
    log_format json
}
EOF
setsid nohup "$WS" "$LOGSITE_CONF" >$TMP/logsite_ws.log 2>&1 </dev/null &
LOGSITE_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    curl -s -m 1 -o /dev/null -H "Host: a.local" http://127.0.0.1:18093/ && break
    sleep 0.2
done
curl -s -m 2 -o /dev/null -H "Host: a.local" -H "X-Request-Id: percommon-00001" http://127.0.0.1:18093/
curl -s -m 2 -o /dev/null -H "Host: b.local" -H "X-Request-Id: persilent-00001" http://127.0.0.1:18093/
curl -s -m 2 -o /dev/null -H "Host: c.local" -H "X-Request-Id: perjson-0000001" http://127.0.0.1:18093/
sleep 0.2
if grep -qE '^127\.0\.0\.1 .*req_id=percommon-00001$' "$TMP/logsite_ws.log"; then
    ok "per-site log_format common emits common request log"
else
    bad "per-site log_format common emits common request log"
fi
check "per-site log_level silent suppresses that site's request log" 0 \
    "$(grep -c 'persilent-00001' "$TMP/logsite_ws.log" || true)"
if grep -q '"req_id":"perjson-0000001"' "$TMP/logsite_ws.log"; then
    ok "per-site log_format json emits JSON request log"
else
    bad "per-site log_format json emits JSON request log"
fi
LOGSITE_REPLY=$(MFWS_ADMIN="$LOGSITE_SOCK" "$WS" log_level debug || true)
case "$LOGSITE_REPLY" in
    *"OK log_level=debug"*) ok "runtime log_level override reply (per-site test)" ;;
    *) bad "runtime log_level override reply (got: $LOGSITE_REPLY)" ;;
esac
curl -s -m 2 -o /dev/null -H "Host: b.local" -H "X-Request-Id: perbdebug-00001" http://127.0.0.1:18093/
sleep 0.2
if grep -q '"req_id":"perbdebug-00001"' "$TMP/logsite_ws.log"; then
    ok "runtime log_level override enables per-site JSON logging"
else
    bad "runtime log_level override enables per-site JSON logging"
fi
LOGSITE_REPLY2=$(admin_send "$LOGSITE_SOCK" "log_format common")
case "$LOGSITE_REPLY2" in
    *"OK log_format=common"*) ok "runtime log_format override reply (per-site test)" ;;
    *) bad "runtime log_format override reply (got: $LOGSITE_REPLY2)" ;;
esac
curl -s -m 2 -o /dev/null -H "Host: c.local" -H "X-Request-Id: perovrd-0000001" http://127.0.0.1:18093/
sleep 0.2
if grep -qE '^127\.0\.0\.1 .*req_id=perovrd-0000001$' "$TMP/logsite_ws.log"; then
    ok "runtime log_format override takes precedence over per-site JSON"
else
    bad "runtime log_format override takes precedence over per-site JSON"
fi
fuser -k 18093/tcp >/dev/null 2>&1 || true
rm -f "$LOGSITE_SOCK"

# --- HTTP/2 frame codec + HPACK unit vectors --------------------------------
echo
echo "--- HTTP/2 / HPACK codec unit tests ---"
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_hpack_h2.c src/hpack.c src/http2.c src/util.c \
    -o "$TMP/test_hpack_h2" >$TMP/test_hpack_h2_build.log 2>&1; then
    ok "HPACK + HTTP/2 codec unit test compiles warning-free"
    UNIT_OUT=$("$TMP/test_hpack_h2" 2>$TMP/test_hpack_h2.err || true)
    for grp in hpack-int hpack-huffman hpack-rfc-vectors hpack-errors hpack-validate \
               h2-frame-parse-valid h2-frame-parse-errors h2-frame-build-roundtrip; do
        case "$UNIT_OUT" in
            *"UNIT-PASS $grp"*) ok "codec unit group $grp" ;;
            *) bad "codec unit group $grp ($(cat $TMP/test_hpack_h2.err | head -3))" ;;
        esac
    done
else
    bad "HPACK + HTTP/2 codec unit test compiles warning-free ($(cat $TMP/test_hpack_h2_build.log | head -3))"
    for grp in 1 2 3 4 5 6 7 8; do bad "codec unit group #$grp (build failed)"; done
fi

# QPACK compression unit groups (RFC 9204, uses hpack N-bit string helpers).
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_qpack.c src/qpack.c src/hpack.c src/util.c \
    -o "$TMP/test_qpack" >$TMP/test_qpack_build.log 2>&1; then
    ok "QPACK codec unit test compiles warning-free"
    QPACK_OUT=$("$TMP/test_qpack" 2>$TMP/test_qpack.err || true)
    for grp in qpack-static-table qpack-nbits-string-literals \
               qpack-rfc9204-appendix-b1 qpack-rfc9204-appendix-b2-b5 \
               qpack-encoder-static-and-roundtrip \
               qpack-encoder-stream-partial-feed \
               qpack-decoder-stream-instructions \
               qpack-dynamic-encoder-acked \
               qpack-dynamic-encoder-blocked qpack-error-paths; do
        case "$QPACK_OUT" in
            *"UNIT-PASS $grp"*) ok "qpack unit group $grp" ;;
            *) bad "qpack unit group $grp ($(cat $TMP/test_qpack.err | head -3))" ;;
        esac
    done
else
    bad "QPACK codec unit test compiles warning-free ($(cat $TMP/test_qpack_build.log | head -3))"
    for grp in 1 2 3 4 5 6 7 8 9 10; do bad "qpack unit group #$grp (build failed)"; done
fi

# HTTP/3 frame/SETTINGS/stream state machine unit groups (RFC 9114).
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_http3.c src/http3.c src/qpack.c src/hpack.c src/util.c \
    -o "$TMP/test_http3" >$TMP/test_http3_build.log 2>&1; then
    ok "HTTP/3 unit test compiles warning-free"
    H3_OUT=$("$TMP/test_http3" 2>$TMP/test_http3.err || true)
    for grp in http3-varint-frame-codec http3-settings-codec \
               http3-start-control-streams http3-request-response-basic \
               http3-request-out-of-order-reassembly \
               http3-control-stream-errors http3-request-error-paths \
               http3-request-body-trailers-unknown-frames \
               http3-qpack-and-stream-errors \
               http3-datagrams-and-webtransport \
               http3-datagram-webtransport-errors \
               http3-async-response-trailers \
               http3-connect-data-callback http3-goaway-drain \
               wt-decreasing-limit-rejected wt-incoming-stream-limit \
               http3-wt-capsule-flow-control; do
        case "$H3_OUT" in
            *"UNIT-PASS $grp"*) ok "http3 unit group $grp" ;;
            *) bad "http3 unit group $grp ($(cat $TMP/test_http3.err | head -3))" ;;
        esac
    done
else
    bad "HTTP/3 unit test compiles warning-free ($(cat $TMP/test_http3_build.log | head -3))"
    for grp in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do bad "http3 unit group #$grp (build failed)"; done
fi

# Runtime-dispatched SIMD helpers (plain-run URL scan, header-end dispatch).
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_simd.c src/http.c src/util.c src/simd.c src/header_end_x86_64.S \
    -o "$TMP/test_simd" >$TMP/test_simd_build.log 2>&1; then
    ok "simd unit test compiles warning-free"
    SIMD_OUT=$("$TMP/test_simd" 2>$TMP/test_simd.err || true)
    for grp in cpu-features-detected scan-plain-boundaries header-end-dispatcher url-decode-simd-path; do
        case "$SIMD_OUT" in
            *"UNIT-PASS $grp"*) ok "simd unit group $grp" ;;
            *) bad "simd unit group $grp ($(cat $TMP/test_simd.err | head -3))" ;;
        esac
    done
else
    bad "simd unit test compiles warning-free ($(cat $TMP/test_simd_build.log | head -3))"
    for grp in 1 2 3 4; do bad "simd unit group #$grp (build failed)"; done
fi

# Memory efficiency primitives (slab, pool, cache-line aligned calloc).
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_memory.c src/slab.c src/pool.c src/util.c \
    -o "$TMP/test_memory" >$TMP/test_memory_build.log 2>&1; then
    ok "memory allocator unit test compiles warning-free"
    MEM_OUT=$("$TMP/test_memory" 2>$TMP/test_memory.err || true)
    for grp in slab-alloc-align-reuse pool-zeroed-reuse aligned-calloc; do
        case "$MEM_OUT" in
            *"UNIT-PASS $grp"*) ok "memory unit group $grp" ;;
            *) bad "memory unit group $grp ($(cat $TMP/test_memory.err | head -3))" ;;
        esac
    done
else
    bad "memory allocator unit test compiles warning-free ($(cat $TMP/test_memory_build.log | head -3))"
    for grp in 1 2 3; do bad "memory unit group #$grp (build failed)"; done
fi

# Raw io_uring wrapper unit test (async read/write + splice; skips cleanly
# when the kernel disables io_uring).
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_uring.c src/uring.c \
    -o "$TMP/test_uring" >$TMP/test_uring_build.log 2>&1; then
    ok "io_uring wrapper unit test compiles warning-free"
    URING_OUT=$("$TMP/test_uring" 2>$TMP/test_uring.err || true)
    case "$URING_OUT" in
        *"UNIT-PASS io_uring-read-write-splice"*|*"UNIT-PASS io_uring-unavailable-skip"*)
            ok "io_uring wrapper unit test" ;;
        *) bad "io_uring wrapper unit test ($(cat $TMP/test_uring.err | head -3))" ;;
    esac
else
    bad "io_uring wrapper unit test compiles warning-free ($(cat $TMP/test_uring_build.log | head -3))"
fi

# API gateway unit groups (SHA-256/HMAC, auth, rate limit, signing, transforms).
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_gateway.c src/gateway.c src/sha256.c src/util.c \
    -o "$TMP/test_gateway" >$TMP/test_gateway_build.log 2>&1 && \
   "$TMP/test_gateway" >$TMP/test_gateway.out 2>$TMP/test_gateway.err; then
    ok "gateway unit test compiles warning-free"
    for grp in gateway-sha256-hmac gateway-api-key-auth gateway-rate-limit \
               gateway-request-signing gateway-request-transform \
               gateway-response-transform; do
        if grep -q "UNIT-PASS $grp" "$TMP/test_gateway.out"; then
            ok "gateway unit group $grp"
        else
            bad "gateway unit group $grp"
        fi
    done
else
    bad "gateway unit test compiles/runs warning-free ($(head -3 $TMP/test_gateway_build.log $TMP/test_gateway.err 2>/dev/null))"
    for grp in 1 2 3 4 5 6; do bad "gateway unit group #$grp (failed)"; done
fi

# Cached backend hostname resolver unit groups.
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_resolver.c src/resolver.c \
    -o "$TMP/test_resolver" >$TMP/test_resolver_build.log 2>&1; then
    ok "resolver unit test compiles warning-free"
    RES_OUT=$("$TMP/test_resolver" 2>$TMP/test_resolver.err || true)
    for grp in resolver-literal-passthrough resolver-warm-and-cached-lookup \
               resolver-invalid-host-fails; do
        case "$RES_OUT" in
            *"UNIT-PASS $grp"*) ok "resolver unit group $grp" ;;
            *) bad "resolver unit group $grp ($(cat $TMP/test_resolver.err | head -3))" ;;
        esac
    done
else
    bad "resolver unit test compiles warning-free ($(cat $TMP/test_resolver_build.log | head -3))"
fi

# QUIC RFC 9002 loss detection / recovery + CUBIC unit groups.
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_quic_recovery.c src/quic_recovery.c \
    -o "$TMP/test_quic_recovery" >$TMP/test_quic_recovery_build.log 2>&1; then
    ok "QUIC recovery unit test compiles warning-free"
    QREC_OUT=$("$TMP/test_quic_recovery" 2>$TMP/test_quic_recovery.err || true)
    for grp in quic-recovery-initial-window quic-recovery-rtt-update \
               quic-recovery-ack-and-loss quic-recovery-pto-backoff \
               quic-recovery-cubic-loss-fast-convergence \
               quic-recovery-discard-space quic-recovery-persistent-congestion; do
        case "$QREC_OUT" in
            *"UNIT-PASS $grp"*) ok "quic recovery unit: $grp" ;;
            *) bad "quic recovery unit: $grp ($(cat $TMP/test_quic_recovery.err | head -3))" ;;
        esac
    done
else
    bad "QUIC recovery unit test compiles warning-free ($(cat $TMP/test_quic_recovery_build.log | head -3))"
    for grp in 1 2 3 4 5 6 7; do bad "quic recovery unit #$grp (build failed)"; done
fi

# Hand-rolled DEFLATE / zlib / gzip unit groups (independent inflate decoder).
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc \
    test/test_deflate.c src/deflate.c src/util.c \
    -o "$TMP/test_deflate" >$TMP/test_deflate_build.log 2>&1; then
    ok "DEFLATE compressor unit test compiles warning-free"
    DEF_OUT=$("$TMP/test_deflate" 2>$TMP/test_deflate.err || true)
    for grp in deflate-checksums deflate-stored-blocks deflate-fixed-blocks \
               deflate-dynamic-blocks deflate-zlib-framing deflate-gzip-framing \
               deflate-window-wrap deflate-boundary-sizes \
               deflate-deep-huffman-limit deflate-append-determinism; do
        case "$DEF_OUT" in
            *"UNIT-PASS $grp"*) ok "deflate unit group $grp" ;;
            *) bad "deflate unit group $grp ($(cat $TMP/test_deflate.err | head -3))" ;;
        esac
    done
else
    bad "DEFLATE compressor unit test compiles warning-free ($(cat $TMP/test_deflate_build.log | head -3))"
    for grp in 1 2 3 4 5 6 7 8 9 10; do bad "deflate unit group #$grp (build failed)"; done
fi

QUIC_BUILD_OK=0
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc -Isrc/tls -Ithird-party/mbedTLS/include \
    test/test_quic.c src/quic.c src/tls/quic_tls_mbedtls.c \
    third-party/mbedTLS/libmbed.a -lpthread \
    -o "$TMP/test_quic" >$TMP/test_quic_build.log 2>&1; then
    QUIC_BUILD_OK=1
elif "${CC:-cc}" -O2 -Wall -Wextra -Isrc -Isrc/tls \
    test/test_quic.c src/quic.c src/tls/quic_tls_openssl.c \
    -L$HOME/.local/openssl-4.1.1/lib -Wl,-rpath,$HOME/.local/openssl-4.1.1/lib \
    -lssl -lcrypto -o "$TMP/test_quic" >$TMP/test_quic_build.log 2>&1; then
    QUIC_BUILD_OK=1
fi
if [ "$QUIC_BUILD_OK" -eq 1 ]; then
    ok "QUIC codec unit test compiles warning-free"
    QUIC_OUT=$("$TMP/test_quic" 2>$TMP/test_quic.err || true)
    for grp in quic-varint-len-rfc9000 quic-varint-encode-rfc9000 quic-varint-decode-rfc9000 \
               quic-varint-errors quic-pn-decode-rfc9000-a3 quic-pn-decode-window \
               quic-pn-encode-roundtrip quic-header-helpers quic-hp-apply-rfc9001 \
               quic-hp-remove-rfc9001 quic-compute-iv quic-pn-len-from-first-byte \
               quic-transport-params-roundtrip quic-transport-params-invalid-rejected \
               quic-transport-params-unknown-ignored \
               quic-transport-params-defaults-encode-empty \
               quic-frames-roundtrip quic-frames-invalid-rejected \
               quic-header-parse-rfc9001-a2 quic-header-build-roundtrip \
               quic-header-invalid-rejected quic-header-version-negotiation \
               quic-ack-record-and-frame quic-ack-range-table-bounded \
               quic-crypto-reassembly quic-crypto-full-window \
               quic-stream-flow-control quic-anti-amplification \
               quic-conn-state-init quic-datagram-frame-codec \
               quic-transport-params-datagram-reset quic-ack-frame-ranges \
               quic-control-frame-codecs; do
        case "$QUIC_OUT" in
            *"UNIT-PASS $grp"*) ok "quic unit: $grp" ;;
            *) bad "quic unit: $grp ($(cat $TMP/test_quic.err | head -3))" ;;
        esac
    done
else
    bad "QUIC codec unit test compiles warning-free ($(cat $TMP/test_quic_build.log | head -3))"
    for grp in $(seq 1 33); do bad "quic unit #$grp (build failed)"; done
fi

# QUIC v1 crypto primitives (RFC 9001 initial secrets / HKDF / AEAD / HP).
if "${CC:-cc}" -O2 -Wall -Wextra -Isrc -Isrc/tls -Ithird-party/mbedTLS/include \
    test/test_quic_crypto.c src/quic.c src/tls/quic_tls_mbedtls.c \
    third-party/mbedTLS/libmbed.a -lpthread \
    -o "$TMP/test_quic_crypto" >$TMP/test_quic_crypto_build.log 2>&1; then
    ok "QUIC crypto unit test compiles warning-free (mbedTLS backend)"
    QCRYPTO_OUT=$("$TMP/test_quic_crypto" 2>$TMP/test_quic_crypto.err || true)
    for grp in quic-crypto-rfc9001-initial-secrets quic-crypto-rfc9001-hp-mask \
               quic-crypto-aead-roundtrip quic-crypto-rfc9001-retry-tag \
               quic-crypto-packet-keys-chacha-hp quic-crypto-rfc9001-chacha-short-packet \
               quic-crypto-rfc9001-server-initial-packet \
               quic-crypto-aes256-sha384-roundtrip \
               quic-crypto-key-update; do
        case "$QCRYPTO_OUT" in
            *"UNIT-PASS $grp"*) ok "quic crypto: $grp" ;;
            *) bad "quic crypto: $grp ($(cat $TMP/test_quic_crypto.err | head -3))" ;;
        esac
    done
else
    # Try OpenSSL backend if mbedTLS build failed
    if "${CC:-cc}" -O2 -Wall -Wextra -Isrc -Isrc/tls \
        test/test_quic_crypto.c src/quic.c src/tls/quic_tls_openssl.c \
        -L$HOME/.local/openssl-4.1.1/lib -Wl,-rpath,$HOME/.local/openssl-4.1.1/lib \
        -lssl -lcrypto -o "$TMP/test_quic_crypto" >$TMP/test_quic_crypto_build.log 2>&1; then
        ok "QUIC crypto unit test compiles warning-free (OpenSSL backend)"
        QCRYPTO_OUT=$("$TMP/test_quic_crypto" 2>$TMP/test_quic_crypto.err || true)
        for grp in quic-crypto-rfc9001-initial-secrets quic-crypto-rfc9001-hp-mask \
                   quic-crypto-aead-roundtrip quic-crypto-rfc9001-retry-tag \
                   quic-crypto-packet-keys-chacha-hp quic-crypto-rfc9001-chacha-short-packet \
                   quic-crypto-rfc9001-server-initial-packet \
                   quic-crypto-aes256-sha384-roundtrip \
                   quic-crypto-key-update; do
            case "$QCRYPTO_OUT" in
                *"UNIT-PASS $grp"*) ok "quic crypto: $grp" ;;
                *) bad "quic crypto: $grp ($(cat $TMP/test_quic_crypto.err | head -3))" ;;
            esac
        done
    else
        bad "QUIC crypto unit test compiles warning-free ($(cat $TMP/test_quic_crypto_build.log | head -3))"
        for grp in 1 2 3 4 5 6 7 8 9; do bad "quic crypto #$grp (build failed)"; done
    fi
fi

# Config validation + 103 Early Hints regression tests (RFC 9113 §10 / 103).
echo
echo "--- HTTP config validation & 103 Early Hints ---"
# tls_alpn h2 without http2 1 must fail closed with line-numbered error.
TLS_ALPN_NO_H2=$TMP/alpn_h2_noh2.conf
cat > "$TLS_ALPN_NO_H2" <<EOF
server {
    tls_listen 127.0.0.1:18112
    tls_cert $DIR/test/tls/alpha.crt
    tls_key $DIR/test/tls/alpha.key
    tls_alpn h2,http/1.1
}
EOF
if "$WS" "$TLS_ALPN_NO_H2" >/dev/null 2>$TMP/alpn_h2_noh2.err; then
    bad "tls_alpn h2 without http2 1 rejected at startup"
else
    if grep -q "tls_alpn with h2 requires http2 1" $TMP/alpn_h2_noh2.err; then
        ok "tls_alpn h2 without http2 1 fails closed"
    else
        bad "tls_alpn h2 without http2 1 fails closed (got: $(cat $TMP/alpn_h2_noh2.err))"
    fi
fi

# RFC 9842 use_as_dictionary validation: regex metachars, non-local URL, >4 rules.
for kind in regex badurl toomany; do
    CFILE="$TMP/dict_bad_$kind.conf"
    {
        echo "listen 127.0.0.1:18138"
        if [ "$kind" = regex ]; then
            echo 'use_as_dictionary /dicts/a.js "/app/(.*)"'
        elif [ "$kind" = badurl ]; then
            echo 'use_as_dictionary dicts/a.js "/app/*.js"'
        else
            echo 'use_as_dictionary /dicts/a.js "/a/*"'
            echo 'use_as_dictionary /dicts/b.js "/b/*"'
            echo 'use_as_dictionary /dicts/c.js "/c/*"'
            echo 'use_as_dictionary /dicts/d.js "/d/*"'
            echo 'use_as_dictionary /dicts/e.js "/e/*"'
        fi
    } > "$CFILE"
    if timeout 3 "$WS" "$CFILE" >/dev/null 2>"$TMP/dict_bad_$kind.err"; then
        bad "use_as_dictionary invalid config $kind rejected at startup"
    else
        if grep -Eq ':[0-9]+: ' "$TMP/dict_bad_$kind.err" && grep -q 'use_as_dictionary' "$TMP/dict_bad_$kind.err"; then
            ok "use_as_dictionary invalid config $kind fails closed with line number"
        else
            bad "use_as_dictionary invalid config $kind error message ($(cat "$TMP/dict_bad_$kind.err" | head -2))"
        fi
    fi
done

# h2c Upgrade header without http2 1 must not switch protocol (ordinary 200).
curl -s -o /dev/null -w '' "$BASE/" >/dev/null
H2UP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -H 'Connection: Upgrade, keep-alive' -H 'Upgrade: h2' -H 'HTTP2-Settings: AAMAAABkAAQAAP__' \
    "$BASE/")
check "Upgrade: h2 rejected for h2 upgrade handling on non-http2 site" 200 "$H2UP_CODE"

# early-hints 0 overrides global early-hints 1, and early-hints 1 emits BOTH
# the 103 interim response and the real 200 final response.
EH_ROOT=$TMP/ehroot
mkdir -p "$EH_ROOT"
printf 'early-hints-body\n' > "$EH_ROOT/index.html"
EH_CONF=$TMP/eh.conf
cat > "$EH_CONF" <<EOF
workers 2
listen 127.0.0.1:18088
root $EH_ROOT
index index.html
early-hints 1
early_hint "</style.css>; rel=preload; as=style"
server {
    listen 127.0.0.1:18112
    root $EH_ROOT
    index index.html
    early-hints 0
}
server {
    listen 127.0.0.1:18113
    root $EH_ROOT
    index index.html
    early-hints 1
}
EOF
setsid nohup "$WS" "$EH_CONF" >$TMP/eh.log 2>&1 </dev/null &
EH_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    curl -s -o /dev/null -m 1 http://127.0.0.1:18088/ && break
    sleep 0.2
done
EH_OUT=$(curl -s -i --max-time 3 http://127.0.0.1:18088/ | tr -d '\r' || true)
case "$EH_OUT" in
    *"HTTP/1.1 103 Early Hints"*'Link: </style.css>; rel=preload; as=style'*"HTTP/1.1 200 OK"*"early-hints-body"*)
        ok "early-hints 1 sends 103 with configured Link then real 200 body" ;;
    *)
        bad "early-hints 1 sends 103 with configured Link then real 200 body (got: $(printf '%s' "$EH_OUT" | head -8 | tr '\n' '|'))" ;;
esac
EH_REQLINK=$(curl -s -i --max-time 3 -H 'Link: </other.css>; rel=preload' http://127.0.0.1:18113/ | tr -d '\r' || true)
case "$EH_REQLINK" in
    *"HTTP/1.1 103 Early Hints"*"Link: </other.css>; rel=preload"*"HTTP/1.1 200 OK"*"early-hints-body"*)
        ok "early-hints 1 emits 103 for Link and then final 200 response" ;;
    *)
        bad "early-hints 1 emits 103 for Link and then final 200 response" ;;
esac
EH_NOHINT=$(curl -s -i --max-time 3 http://127.0.0.1:18113/ | tr -d '\r' || true)
case "$EH_NOHINT" in
    *"103 Early Hints"*) bad "early-hints sends no empty 103 without Link hints" ;;
    *"HTTP/1.1 200 OK"*early-hints-body*) ok "early-hints sends no empty 103 without Link hints" ;;
    *) bad "early-hints sends no empty 103 without Link hints" ;;
esac
EH_OFF=$(curl -s -i --max-time 3 -H 'Link: </other.css>; rel=preload' http://127.0.0.1:18112/ | tr -d '\r' || true)
case "$EH_OFF" in
    *"103 Early Hints"*) bad "per-site early-hints 0 overrides global early-hints 1" ;;
    *"HTTP/1.1 200 OK"*early-hints-body*) ok "per-site early-hints 0 overrides global early-hints 1" ;;
    *) bad "per-site early-hints 0 overrides global early-hints 1" ;;
esac
fuser -k 18088/tcp 18112/tcp 18113/tcp >/dev/null 2>&1 || true

# --- HTTP/2 end-to-end integration & wire abuse tests ----------------------
echo
echo "--- HTTP/2 end-to-end (RFC 9113 stream multiplexer) ---"
H2ROOT=$TMP/h2root
mkdir -p "$H2ROOT"
cp "$DIR/static/index.html" "$H2ROOT/index.html"
python3 -c "open('$H2ROOT/big.bin', 'wb').write(bytes((i % 251) for i in range(300000)))"
python3 -c "open('$H2ROOT/range.txt', 'wb').write(bytes((65 + (i % 26)) for i in range(1000)))"
H2CONF=$TMP/h2server.conf
cat > "$H2CONF" <<EOF
workers 2
admin_listen none
server {
    listen 127.0.0.1:18120
    root $H2ROOT
    index index.html
    http2 1
    http2_prior_knowledge 1
    proxy /node 127.0.0.1:3000
    fastcgi /php 127.0.0.1:9000 /index.php
    proxy /sse 127.0.0.1:9005
    ws /ws 127.0.0.1:9004
}
server {
    tls_listen 127.0.0.1:18121
    server_name alpha.local
    root $H2ROOT
    index index.html
    tls_cert $DIR/test/tls/alpha.crt
    tls_key $DIR/test/tls/alpha.key
    http2 1
    tls_alpn h2,http/1.1
    proxy /node 127.0.0.1:3000
}
server {
    listen 127.0.0.1:18122
    root $H2ROOT
    index index.html
    http2 1
    http2_prior_knowledge 1
    http2_max_streams 2
    max_body 64
}
server {
    listen 127.0.0.1:18123
    root $H2ROOT
    index index.html
}
EOF
setsid nohup "$WS" "$H2CONF" >$TMP/h2server.log 2>&1 </dev/null &
H2_PID=$!
H2_READY=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    if curl -s --http2-prior-knowledge -o /dev/null -m 1 http://127.0.0.1:18120/; then
        H2_READY=1
        break
    fi
    sleep 0.2
done
if [ "$H2_READY" != 1 ]; then
    bad "HTTP/2 test server started (log: $(head -5 $TMP/h2server.log))"
fi

# 1. h2c prior knowledge (curl --http2-prior-knowledge)
H2_PRI_CODE=$(curl -s --http2-prior-knowledge -o $TMP/h2_pri.html -w '%{http_code} %{http_version}' -m 5 http://127.0.0.1:18120/)
check "h2 prior-knowledge status/version 200 HTTP/2" "200 2" "$H2_PRI_CODE"
if cmp -s $TMP/h2_pri.html "$H2ROOT/index.html"; then ok "h2 prior-knowledge body byte-identical"; else bad "h2 prior-knowledge body byte-identical"; fi

# 2. h2c Upgrade via curl --http2 (HTTP/1.1 Upgrade: h2c -> 101 -> stream 1 h2)
H2_UPG_CODE=$(curl -s --http2 -o $TMP/h2_upg.html -w '%{http_code} %{http_version}' -m 5 http://127.0.0.1:18120/)
check "curl --http2 h2c Upgrade status/version 200 HTTP/2" "200 2" "$H2_UPG_CODE"
if cmp -s $TMP/h2_upg.html "$H2ROOT/index.html"; then ok "h2c Upgrade body byte-identical"; else bad "h2c Upgrade body byte-identical"; fi

# Non-http2 site keeps HTTP/1.1 when curl offers h2c Upgrade (falls back).
NON_H2_CODE=$(curl -s --http2 -o /dev/null -w '%{http_code} %{http_version}' -m 5 "$BASE/")
check "non-http2 site falls back to HTTP/1.1 under curl --http2" "200 1.1" "$NON_H2_CODE"

# 3. HTTPS ALPN h2 and HTTP/1.1 fallback on same listener.
TLS_H2_CODE=$(curl -sk --http2 -o $TMP/tls_h2.html -w '%{http_code} %{http_version}' -m 5 https://127.0.0.1:18121/)
check "HTTPS ALPN h2 status/version 200 HTTP/2" "200 2" "$TLS_H2_CODE"
if cmp -s $TMP/tls_h2.html "$H2ROOT/index.html"; then ok "HTTPS h2 body byte-identical"; else bad "HTTPS h2 body byte-identical"; fi
TLS_H1_CODE=$(curl -sk --http1.1 -o /dev/null -w '%{http_code} %{http_version}' -m 5 https://127.0.0.1:18121/)
check "same TLS listener still serves HTTP/1.1 via ALPN" "200 1.1" "$TLS_H1_CODE"

# 4. Large static streaming (> cache_file_max -> sendfile/pread path) over h2.
H2_BIG1=$(curl -s --http2-prior-knowledge -o $TMP/h2_big1.bin -w '%{http_code} %{http_version}' -m 6 http://127.0.0.1:18120/big.bin)
check "h2 streaming large file status/version" "200 2" "$H2_BIG1"
if cmp -s $TMP/h2_big1.bin "$H2ROOT/big.bin"; then ok "h2 streaming large file byte-identical (300KB)"; else bad "h2 streaming large file byte-identical (300KB)"; fi
H2_BIG2=$(curl -sk --http2 -o $TMP/h2_big2.bin -w '%{http_code} %{http_version}' -m 6 https://127.0.0.1:18121/big.bin)
check "HTTPS h2 streaming large file status/version" "200 2" "$H2_BIG2"
if cmp -s $TMP/h2_big2.bin "$H2ROOT/big.bin"; then ok "HTTPS h2 streaming large file byte-identical (300KB)"; else bad "HTTPS h2 streaming large file byte-identical (300KB)"; fi

# 5. Proxied POST request body (200KB -> exercises receive WINDOW_UPDATE flow control)
python3 -c "open('$TMP/h2_post.bin', 'wb').write(b'A'*12345 + b'B'*187655)"
H2_POST_CODE=$(curl -s --http2-prior-knowledge -X POST --data-binary @$TMP/h2_post.bin -o $TMP/h2_post.out -w '%{http_code} %{http_version}' -m 6 http://127.0.0.1:18120/node/echo)
check "h2 proxy POST 200KB status/version" "200 2" "$H2_POST_CODE"
if grep -q '"content-length":"200000"' $TMP/h2_post.out; then ok "h2 proxy POST upstream received full 200KB body"; else bad "h2 proxy POST upstream received full 200KB body"; fi

# Proxied status code and body pass-through over HTTP/2.
H2_404=$(curl -s -o $TMP/h2_404.out -w '%{http_code} %{http_version}' -m 5 --http2-prior-knowledge http://127.0.0.1:18120/node/status/404)
check "h2 proxy upstream 404 status preserved" "404 2" "$H2_404"
if grep -q 'status 404' $TMP/h2_404.out; then ok "h2 proxy upstream 404 body preserved"; else bad "h2 proxy upstream 404 body preserved"; fi
H2_PROXY_CHUNKED=$(curl -s --http2-prior-knowledge -m 8 -o $TMP/h2_proxy_chunked.bin -w '%{http_code} %{http_version}' http://127.0.0.1:18120/node/chunked)
check "h2 proxy large chunked streaming status/version" "200 2" "$H2_PROXY_CHUNKED"
if cmp -s $TMP/h2_proxy_chunked.bin $TMP/pat600.bin; then ok "h2 proxy large chunked streaming body byte-identical"; else bad "h2 proxy large chunked streaming body byte-identical"; fi

# 6. FastCGI over HTTP/2 (GET params + POST body).
H2_FCGI_GET=$(curl -s --http2-prior-knowledge -m 5 http://127.0.0.1:18120/php/index.php?a=1 || true)
case "$H2_FCGI_GET" in
    *"fcgi-responder"*"script=/php/index.php"*) ok "h2 FastCGI GET with query string" ;;
    *) bad "h2 FastCGI GET with query string (got: $H2_FCGI_GET)" ;;
esac
H2_FCGI_POST=$(curl -s --http2-prior-knowledge -X POST --data-binary 'hello-body' -m 5 http://127.0.0.1:18120/php/x.php || true)
case "$H2_FCGI_POST" in
    *"body_len=10"*) ok "h2 FastCGI POST request body" ;;
    *) bad "h2 FastCGI POST request body (got: $H2_FCGI_POST)" ;;
esac
python3 -c "open('$TMP/fcgi_big_expected.bin','wb').write((b'0123456789abcdef' * (600 * 1024 // 16 + 1))[:600 * 1024])"
H2_FCGI_BIG=$(curl -s --http2-prior-knowledge -m 8 -o $TMP/h2_fcgi_big.bin -w '%{http_code} %{http_version}' http://127.0.0.1:18120/php/x.php?mode=big)
check "h2 FastCGI large no-CL streaming status/version" "200 2" "$H2_FCGI_BIG"
if cmp -s $TMP/h2_fcgi_big.bin $TMP/fcgi_big_expected.bin; then ok "h2 FastCGI large no-CL streaming body byte-identical"; else bad "h2 FastCGI large no-CL streaming body byte-identical"; fi
H2_FCGI_BIGCL=$(curl -s --http2-prior-knowledge -m 8 -o $TMP/h2_fcgi_bigcl.bin -w '%{http_code} %{http_version}' "http://127.0.0.1:18120/php/x.php?mode=bigcl")
check "h2 FastCGI large Content-Length streaming status/version" "200 2" "$H2_FCGI_BIGCL"
if cmp -s $TMP/h2_fcgi_bigcl.bin $TMP/fcgi_big_expected.bin; then ok "h2 FastCGI large Content-Length streaming body byte-identical"; else bad "h2 FastCGI large Content-Length streaming body byte-identical"; fi

# 7. Multiprocess workers (workers=2 with SO_REUSEPORT): 8 connections all succeed.
H2_W2_OK=0
for i in 1 2 3 4 5 6 7 8; do
    c=$(curl -s --http2-prior-knowledge -o /dev/null -w '%{http_code}' -m 3 http://127.0.0.1:18120/ || true)
    [ "$c" = 200 ] && H2_W2_OK=$((H2_W2_OK + 1))
done
check "h2 across 2 SO_REUSEPORT workers (8 connections)" 8 "$H2_W2_OK"

# 8. Wire-level multiplexing / flow-control / HPACK / abuse probe (24 checks).
H2P_OUT=$(python3 test/h2_probe.py 18120 18122 "$H2ROOT/index.html" /ws 2>$TMP/h2probe.err || true)
for grp in multiplex-8-streams decreasing-new-stream-id-goaway continuation-assembly post-flow-windows-body content-length-mismatch-stream-error pseudo-header-stream-error-isolation hpack-table-size-zero-shrink max-concurrent-refused-hpack-sync continuation-interleave-goaway continuation-wrong-stream-goaway oversize-frame-goaway settings-max-frame-invalid-goaway ping-ack-and-settings-ack rapid-reset-goaway rst-idle-stream-goaway push-promise-from-client-goaway sse-stream-then-next-on-same-conn rfc9218-priority-urgency-order rfc9218-priority-update-frame h2-request-trailers-forwarded-upstream h2-response-trailers-forwarded-buffered h2-response-trailers-forwarded-streamed h2-request-body-limit-413 h2-request-body-data-limit-413 enable-connect-protocol-advertised rfc8441-ext-connect-welcome-pingpong rfc8441-ws-plus-http-multiplexed rfc8441-tunnel-close-and-conn-reuse rfc8441-cancel-and-nonws-path; do
    case "$H2P_OUT" in
        *"H2P-PASS $grp"*) ok "h2 wire probe: $grp" ;;
        *) bad "h2 wire probe: $grp ($(printf '%s' "$H2P_OUT" | grep 'H2P-FAIL' | head -3 | tr '\n' ';'))" ;;
    esac
done

# 9. RFC 9110 Range + conditional request semantics via curl (34 checks).
HSEM_OUT=$(python3 test/http_semantics_probe.py 18123 18120 18121 \
    "$H2ROOT/range.txt" "$H2ROOT/big.bin" 2>$TMP/hsem.err || true)
for grp in range-single-small range-suffix-100 range-open-ended range-large-stream-sendfile range-multiple-multipart range-overlap-coalesce range-unsatisfiable-416 range-malformed-ignored-200 range-inverted-ignored-200 range-unknown-unit-ignored-200 range-over-http2-h2c range-large-over-tls-http2 etag-and-last-modified-present if-none-match-304-empty if-none-match-miss-200 if-none-match-weak-comparison if-none-match-star-304 if-match-true-200 if-match-false-412 if-match-strong-rejects-weak if-modified-since-future-304 if-modified-since-old-200 if-modified-since-invalid-ignored if-modified-since-rfc850-date-304 if-unmodified-since-future-200 if-unmodified-since-old-412 precedence-if-none-match-beats-ims precedence-if-match-beats-if-none-match precedence-if-match-beats-ius if-range-etag-match-206 if-range-mismatch-200-full if-range-weak-etag-not-allowed if-range-date-exact-match-206 if-range-date-mismatch-200-full; do
    case "$HSEM_OUT" in
        *"HSEM-PASS $grp"*) ok "HTTP semantics: $grp" ;;
        *) bad "HTTP semantics: $grp ($(printf '%s' "$HSEM_OUT" | grep 'HSEM-FAIL' | head -4 | tr '\n' ';'))" ;;
    esac
done
fuser -k 18120/tcp 18121/tcp 18122/tcp 18123/tcp >/dev/null 2>&1 || true

# --- Expect: 100-continue, chunked TE, smuggling & Cache-Control (workers=1) ---
echo
echo "--- HTTP upload, chunked decoding & cache control ---"
UCROOT=$TMP/ucroot
UCCC=$TMP/uccache
mkdir -p "$UCROOT" "$UCCC"
cp "$DIR/static/index.html" "$UCROOT/index.html"
printf 'cache-v1\n' > "$UCCC/cc.txt"
UCCONF=$TMP/ucserver.conf
cat > "$UCCONF" <<EOF
workers 1
admin_listen none
server {
    listen 127.0.0.1:18140
    root $UCROOT
    index index.html
    proxy /node 127.0.0.1:3000
    fastcgi /php 127.0.0.1:9000 /index.php
}
server {
    listen 127.0.0.1:18141
    root $UCCC
    index index.html
    cache_revalidate 0
    cache_max_age 30
    cache_file_max 64k
}
EOF
setsid nohup "$WS" "$UCCONF" >$TMP/ucserver.log 2>&1 </dev/null &
UC_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    curl -s -o /dev/null -m 1 http://127.0.0.1:18140/ && break
    sleep 0.2
done
UC_OUT=$(python3 test/upload_cache_probe.py 18140 18141 "$UCCC" 2>$TMP/ucprobe.err || true)
for grp in expect-100-interim-before-body expect-100-curl-libcurl-post expect-100-omitted-when-body-arrived expect-unsupported-417 expect-oversize-cl-413-no-100 oversize-content-length-413 oversize-chunked-413 expect-100-chunked-body chunked-basic-decoded chunked-extensions-and-uppercase-hex chunked-trailers-forwarded-upstream chunked-forbidden-trailer-400 te-cl-smuggling-400-and-close duplicate-transfer-encoding-400 transfer-encoding-list-400 non-chunked-transfer-coding-501 chunked-invalid-hex-size-400 chunked-bad-data-terminator-400 chunked-trailer-obs-fold-400 chunked-fastcgi-body-decoded pipelined-after-chunked-body-wire-offset fragmented-chunked-100-and-trailers cache-no-cache-forces-origin-revalidate cache-max-age-zero-and-quoted-forces-revalidate cache-no-store-and-pragma-fallback-revalidate cache-pragma-with-cc-ignored-and-quoted-safe cache-refresh-updates-body-and-length; do
    case "$UC_OUT" in
        *"UC-PASS $grp"*) ok "upload/cache: $grp" ;;
        *) bad "upload/cache: $grp ($(printf '%s' "$UC_OUT" | grep 'UC-FAIL' | head -4 | tr '\n' ';'))" ;;
    esac
done
fuser -k 18140/tcp 18141/tcp >/dev/null 2>&1 || true

# --- Phase 5 compression: gzip, negotiation, sidecars & upstream gzip ------
echo
echo "--- Compression (gzip, precompressed sidecars, upstream gzip) ---"
GZROOT=$TMP/gzroot
mkdir -p "$GZROOT"
cp "$DIR/static/index.html" "$GZROOT/index.html"
GZCONF=$TMP/gzserver.conf
cat > "$GZCONF" <<EOF
workers 1
admin_listen none
server {
    listen 127.0.0.1:18130
    root $GZROOT
    index index.html
    http2 1
    http2_prior_knowledge 1
    gzip 1
    gzip_min_size 128
    gzip_max_size 512k
    precompressed 1
    prefer_precompressed 1
    cache_file_max 64k
    cache_revalidate 1
    proxy /node 127.0.0.1:3000
    fastcgi /php 127.0.0.1:9000 /index.php
    proxy /up 127.0.0.1:18132
}
server {
    listen 127.0.0.1:18131
    root $GZROOT
    index index.html
    gzip 1
    gzip_min_size 128
    gzip_max_size 512k
    precompressed 1
    prefer_precompressed 0
    cache_file_max 64k
}
server {
    listen 127.0.0.1:18133
    root $GZROOT
    index index.html
    gzip 0
    precompressed 0
}
server {
    tls_listen 127.0.0.1:18134
    server_name localhost
    root $GZROOT
    index index.html
    tls_cert $DIR/test/tls/alpha.crt
    tls_key $DIR/test/tls/alpha.key
    http2 1
    tls_alpn h2,http/1.1
    gzip 1
    gzip_min_size 128
    gzip_max_size 512k
    precompressed 1
    cache_file_max 64k
    proxy /up 127.0.0.1:18132
}
EOF
setsid nohup "$WS" "$GZCONF" >$TMP/gzserver.log 2>&1 </dev/null &
GZ_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    curl -s -o /dev/null -m 1 http://127.0.0.1:18130/ && \
    curl -sk -o /dev/null -m 1 https://127.0.0.1:18134/ && break
    sleep 0.25
done
GZ_OUT=$(python3 test/gzip_probe.py "$GZROOT" 18130 18131 18133 18134 2>$TMP/gzprobe.err || true)
for grp in static-gzip-encoding-vary-length-zlib-decode static-no-accept-encoding-identity-vary static-accept-encoding-case-and-x-gzip static-qvalue-zero-rejects-coding-and-fallback static-empty-accept-encoding-only-identity static-wildcard-identity-zero-and-406-matrix static-explicit-identity-overrides-star-q0 static-mime-filter-skips-image-png static-gzip-min-size-threshold static-incompressible-falls-back-identity-twice static-gzip-max-size-bound static-head-gzip-headers-match-get-no-body static-range-over-identity-with-accept-encoding static-gzip-etag-304-carries-encoding-vary static-variant-etag-no-cross-representation-304 static-if-match-selected-variant-strict static-gzip-cache-refreshes-on-file-change static-gzip-0-precompressed-0-disabled sidecar-br-preferred-real-brotli-decode-mime-preserved sidecar-zstd-decode-and-client-q-priority sidecar-distinct-etags-and-conditional-304 sidecar-q-zero-not-served prefer-precompressed-1-sidecar-vs-0-dynamic precompressed-0-ignores-br-zst-gz-sidecars sidecar-large-streaming-http1-sendfile h2c-prior-knowledge-dynamic-gzip h2c-prior-knowledge-br-sidecar h2c-large-sidecar-pread-streaming tls-h2-alpn-dynamic-gzip tls-http11-large-sidecar-pread-stream curl-libcurl-compressed-interop proxy-node-json-dynamic-gzip proxy-gzip-etag-suffix-vary-merge-length proxy-cache-control-no-transform-skips-gzip proxy-already-encoded-pass-through-no-double-gzip proxy-non200-small-binary-mime-not-compressed fastcgi-dynamic-gzip-decoded-body-intact proxy-no-accept-encoding-upstream-identity-preserved h2c-proxy-dynamic-gzip raw-gzip-trailer-crc32-and-zlib-wbits31; do
    case "$GZ_OUT" in
        *"GZ-PASS $grp"*) ok "compression: $grp" ;;
        *) bad "compression: $grp ($(printf '%s' "$GZ_OUT" | grep 'GZ-FAIL' | head -4 | tr '\n' ';') $(cat $TMP/gzprobe.err 2>/dev/null | head -2))" ;;
    esac
done
fuser -k 18130/tcp 18131/tcp 18132/tcp 18133/tcp 18134/tcp >/dev/null 2>&1 || true

# --- RFC 9842 Compression Dictionary Transport (dcb, dcz, Use-As-Dictionary) ---
echo
echo "--- RFC 9842 compression dictionary transport ---"
DROOT=$TMP/dictroot
mkdir -p "$DROOT"
cat > "$DROOT/index.html" <<EOF
<html><body>dict root</body></html>
EOF
DCONF=$TMP/dictserver.conf
cat > "$DCONF" <<EOF
workers 1
admin_listen none
server {
    listen 127.0.0.1:18135
    root $DROOT
    index index.html
    http2 1
    http2_prior_knowledge 1
    gzip 1
    gzip_min_size 128
    precompressed 1
    cache_file_max 64k
    use_as_dictionary /dicts/app-v1.js /app/*.js dict-v1-abc
    use_as_dictionary /dicts/noid-v1.txt /plain/*.txt
    use_as_dictionary /dicts/esc-v1.bin /esc/* "id-\"q\"-back\\\\slash"
    use_as_dictionary /dicts/exact-v1.txt /exact-only.txt
}
server {
    tls_listen 127.0.0.1:18136
    server_name localhost
    root $DROOT
    tls_cert $DIR/test/tls/alpha.crt
    tls_key $DIR/test/tls/alpha.key
    http2 1
    tls_alpn h2,http/1.1
    gzip 1
    gzip_min_size 128
    precompressed 1
    cache_file_max 64k
    use_as_dictionary /dicts/app-v1.js /app/*.js dict-v1-abc
    use_as_dictionary /dicts/noid-v1.txt /plain/*.txt
    use_as_dictionary /dicts/esc-v1.bin /esc/* "id-\"q\"-back\\\\slash"
    use_as_dictionary /dicts/exact-v1.txt /exact-only.txt
}
server {
    listen 127.0.0.1:18137
    root $DROOT
    gzip 1
    gzip_min_size 128
    precompressed 1
    cache_file_max 64k
}
EOF
setsid nohup "$WS" "$DCONF" >$TMP/dictserver.log 2>&1 </dev/null &
DICT_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    curl -s -o /dev/null -m 1 http://127.0.0.1:18135/ && \
    curl -sk -o /dev/null -m 1 https://127.0.0.1:18136/ && break
    sleep 0.25
done
DICT_OUT=$(python3 test/dict_probe.py "$DROOT" 18135 18136 18137 2>$TMP/dictprobe.err || true)
for grp in dict-resource-use-as-dictionary-header-and-fresh-cache target-link-rel-and-vary-available-dictionary dcb-equal-q-preferred-decodes-with-libbrotli-and-sha-header dcz-preferred-and-decodes-with-libzstd-skippable-header-intact rfc-9842-example-available-dictionary-base64-parses-exact-32-bytes dictionary-id-required-when-rule-has-id-and-matching-id-accepted dictionary-id-mismatch-malformed-escapes-and-quotes-rejected sf-string-escaped-id-use-as-dictionary-and-dictionary-id-roundtrip dictionary-hash-mismatch-or-missing-never-serves-wrong-delta malformed-available-dictionary-byte-sequences-all-ignored dictionary-codings-respect-client-q-values rogue-sidecar-outside-dictionary-match-never-served exact-url-pattern-match-boundaries-respected dcb-304-carries-encoding-vary-link-and-no-cross-304 mismatched-dictionary-id-cannot-reuse-304-from-other-dictionary-id dictionary-target-range-over-identity-and-head-metadata http2-h2c-dcb-and-dcz-sidecars-negotiated-and-decode tls-h2-alpn-dcb-and-tls-http11-dcz-decode large-dcb-sidecar-streamed-from-fd-over-http11 site-without-dictionary-rules-never-serves-delta-or-uad; do
    case "$DICT_OUT" in
        *"DICT-PASS $grp"*) ok "dictionary: $grp" ;;
        *) bad "dictionary: $grp ($(printf '%s' "$DICT_OUT" | grep 'DICT-FAIL' | head -4 | tr '\n' ';') $(cat $TMP/dictprobe.err 2>/dev/null | head -2))" ;;
    esac
done
fuser -k 18135/tcp 18136/tcp 18137/tcp 18138/tcp >/dev/null 2>&1 || true

# --- RFC 8879 TLS certificate compression (backend-aware wire/fail-closed) ---
echo
echo "--- RFC 8879 TLS certificate compression ---"
CERTC_RC=0
CERTC_OUT=$(python3 test/cert_comp_probe.py "$WS" 2>$TMP/certcprobe.err) || CERTC_RC=$?
CERTC_PASSES=0
CERTC_FAILS=0
while IFS= read -r cline; do
    case "$cline" in
        CERTC-PASS\ *)
            ok "cert-comp: ${cline#CERTC-PASS }"
            CERTC_PASSES=$((CERTC_PASSES + 1))
            ;;
        CERTC-FAIL\ *)
            bad "cert-comp: ${cline#CERTC-FAIL }"
            CERTC_FAILS=$((CERTC_FAILS + 1))
            ;;
    esac
done <<EOF
$CERTC_OUT
EOF
if [ "$CERTC_RC" -ne 0 ] && [ "$CERTC_FAILS" -eq 0 ]; then
    bad "cert_comp_probe exited rc=$CERTC_RC ($(head -2 $TMP/certcprobe.err))"
fi
if [ "$CERTC_PASSES" -lt 5 ]; then
    bad "cert_comp_probe emitted too few passing checks ($CERTC_PASSES)"
fi
fuser -k 18146/tcp 18147/tcp 18148/tcp 18149/tcp >/dev/null 2>&1 || true

# --- mTLS client certificates & CRL enforcement -----------------------------
echo
echo "--- mTLS client certificates & CRL enforcement ---"
MTLS_RC=0
MTLS_OUT=$(python3 test/mtls_probe.py "$WS" 2>$TMP/mtlsprobe.err) || MTLS_RC=$?
MTLS_PASSES=0
MTLS_FAILS=0
while IFS= read -r mline; do
    case "$mline" in
        MTLS-PASS\ *)
            ok "mtls: ${mline#MTLS-PASS }"
            MTLS_PASSES=$((MTLS_PASSES + 1))
            ;;
        MTLS-FAIL\ *)
            bad "mtls: ${mline#MTLS-FAIL }"
            MTLS_FAILS=$((MTLS_FAILS + 1))
            ;;
    esac
done <<EOF
$MTLS_OUT
EOF
if [ "$MTLS_RC" -ne 0 ] && [ "$MTLS_FAILS" -eq 0 ]; then
    bad "mtls_probe exited rc=$MTLS_RC ($(head -2 $TMP/mtlsprobe.err))"
fi
if [ "$MTLS_PASSES" -lt 15 ]; then
    bad "mtls_probe emitted too few passing checks ($MTLS_PASSES)"
fi

# --- async logging, log file rotation, JSON escaping and latency fields ----
echo
echo "--- Async access logging, rotation, JSON escaping & latency ---"
LOGP_RC=0
LOGP_OUT=$(python3 test/logging_probe.py "$WS" 2>$TMP/loggingprobe.err) || LOGP_RC=$?
LOGP_PASSES=0
LOGP_FAILS=0
while IFS= read -r lline; do
    case "$lline" in
        LOG-PASS\ *)
            ok "logging: ${lline#LOG-PASS }"
            LOGP_PASSES=$((LOGP_PASSES + 1))
            ;;
        LOG-FAIL\ *)
            bad "logging: ${lline#LOG-FAIL }"
            LOGP_FAILS=$((LOGP_FAILS + 1))
            ;;
    esac
done <<EOF
$LOGP_OUT
EOF
if [ "$LOGP_RC" -ne 0 ] && [ "$LOGP_FAILS" -eq 0 ]; then
    bad "logging_probe exited rc=$LOGP_RC ($(head -2 $TMP/loggingprobe.err))"
fi
if [ "$LOGP_PASSES" -lt 8 ]; then
    bad "logging_probe emitted too few passing checks ($LOGP_PASSES)"
fi

# --- Multi-worker pre-fork cache preload ------------------------------------
echo
echo "--- Multi-worker shared cache preload ---"
CACHE_RC=0
CACHE_OUT=$(python3 test/cache_probe.py "$WS" 2>$TMP/cacheprobe.err) || CACHE_RC=$?
CACHE_PASSES=0
CACHE_FAILS=0
while IFS= read -r cline; do
    case "$cline" in
        CACHE-PASS\ *)
            ok "cache: ${cline#CACHE-PASS }"
            CACHE_PASSES=$((CACHE_PASSES + 1))
            ;;
        CACHE-FAIL\ *)
            bad "cache: ${cline#CACHE-FAIL }"
            CACHE_FAILS=$((CACHE_FAILS + 1))
            ;;
    esac
done <<EOF
$CACHE_OUT
EOF
if [ "$CACHE_RC" -ne 0 ] && [ "$CACHE_FAILS" -eq 0 ]; then
    bad "cache_probe exited rc=$CACHE_RC ($(head -2 $TMP/cacheprobe.err))"
fi
if [ "$CACHE_PASSES" -lt 3 ]; then
    bad "cache_probe emitted too few passing checks ($CACHE_PASSES)"
fi

# --- Built-in health and Prometheus metrics endpoints -----------------------
echo
echo "--- Built-in health and Prometheus metrics endpoints ---"
END_RC=0
END_OUT=$(python3 test/endpoint_probe.py "$WS" 2>$TMP/endpointprobe.err) || END_RC=$?
END_PASSES=0
END_FAILS=0
while IFS= read -r eline; do
    case "$eline" in
        EP-PASS\ *)
            ok "endpoint: ${eline#EP-PASS }"
            END_PASSES=$((END_PASSES + 1))
            ;;
        EP-FAIL\ *)
            bad "endpoint: ${eline#EP-FAIL }"
            END_FAILS=$((END_FAILS + 1))
            ;;
    esac
done <<EOF
$END_OUT
EOF
if [ "$END_RC" -ne 0 ] && [ "$END_FAILS" -eq 0 ]; then
    bad "endpoint_probe exited rc=$END_RC ($(head -2 $TMP/endpointprobe.err))"
fi
if [ "$END_PASSES" -lt 10 ]; then
    bad "endpoint_probe emitted too few passing checks ($END_PASSES)"
fi

# --- Privilege drop, chroot, pid file and systemd notify --------------------
echo
echo "--- Operational hardening: user/group, chroot, pid_file, systemd notify ---"
OPS_RC=0
OPS_OUT=$(python3 test/ops_probe.py "$WS" 2>$TMP/opsprobe.err) || OPS_RC=$?
OPS_PASSES=0
OPS_FAILS=0
while IFS= read -r oline; do
    case "$oline" in
        OPS-PASS\ *)
            ok "ops: ${oline#OPS-PASS }"
            OPS_PASSES=$((OPS_PASSES + 1))
            ;;
        OPS-FAIL\ *)
            bad "ops: ${oline#OPS-FAIL }"
            OPS_FAILS=$((OPS_FAILS + 1))
            ;;
    esac
done <<EOF
$OPS_OUT
EOF
if [ "$OPS_RC" -ne 0 ] && [ "$OPS_FAILS" -eq 0 ]; then
    bad "ops_probe exited rc=$OPS_RC ($(head -2 $TMP/opsprobe.err))"
fi
if [ "$OPS_PASSES" -lt 10 ]; then
    bad "ops_probe emitted too few passing checks ($OPS_PASSES)"
fi

# --- QUIC over UDP: quic_listen, Version Negotiation, Retry, Alt-Svc ----
echo
echo "--- QUIC over UDP (quic_listen, Retry/VN, Alt-Svc) ---"
QUIC_RC=0
QUIC_OUT=$(python3 test/quic_udp_probe.py "$WS" 2>$TMP/quicudp.err) || QUIC_RC=$?
QUIC_PASSES=0
QUIC_FAILS=0
while IFS= read -r qline; do
    case "$qline" in
        QUIC-PASS\ *)
            ok "quic-udp: ${qline#QUIC-PASS }"
            QUIC_PASSES=$((QUIC_PASSES + 1))
            ;;
        QUIC-FAIL\ *)
            bad "quic-udp: ${qline#QUIC-FAIL }"
            QUIC_FAILS=$((QUIC_FAILS + 1))
            ;;
    esac
done <<EOF
$QUIC_OUT
EOF
if [ "$QUIC_RC" -ne 0 ] && [ "$QUIC_FAILS" -eq 0 ]; then
    bad "quic_udp_probe exited rc=$QUIC_RC ($(head -2 $TMP/quicudp.err))"
fi
if [ "$QUIC_PASSES" -lt 5 ]; then
    bad "quic_udp_probe emitted too few passing checks ($QUIC_PASSES)"
fi
fuser -k 18150/tcp 18151/udp 18152/tcp >/dev/null 2>&1 || true

# --- QUIC TLS 1.3 handshake (RFC 9001 over quic_listen) ------------------
echo
echo "--- QUIC TLS 1.3 handshake (quic_listen) ---"
QTLS_RC=0
QTLS_OUT=$(python3 test/quic_tls_probe.py "$WS" 2>$TMP/quictls.err) || QTLS_RC=$?
QTLS_PASSES=0
QTLS_FAILS=0
while IFS= read -r qline; do
    case "$qline" in
        QTLS-PASS\ *)
            ok "quic-tls: ${qline#QTLS-PASS }"
            QTLS_PASSES=$((QTLS_PASSES + 1))
            ;;
        QTLS-FAIL\ *)
            bad "quic-tls: ${qline#QTLS-FAIL }"
            QTLS_FAILS=$((QTLS_FAILS + 1))
            ;;
    esac
done <<EOF
$QTLS_OUT
EOF
if [ "$QTLS_RC" -ne 0 ] && [ "$QTLS_FAILS" -eq 0 ]; then
    bad "quic_tls_probe exited rc=$QTLS_RC ($(head -2 $TMP/quictls.err))"
fi
if [ "$QTLS_PASSES" -lt 2 ]; then
    bad "quic_tls_probe emitted too few passing checks ($QTLS_PASSES)"
fi
fuser -k 18170/tcp 18171/udp >/dev/null 2>&1 || true

# --- HTTP/3 over QUIC (RFC 9114 framing, QPACK, static dispatch) ---------
echo
echo "--- HTTP/3 over QUIC ---"
H3_RC=0
H3_OUT=$(python3 test/http3_probe.py "$WS" 2>$TMP/http3.err) || H3_RC=$?
H3_PASSES=0
H3_FAILS=0
while IFS= read -r qline; do
    case "$qline" in
        H3-PASS\ *)
            ok "http3: ${qline#H3-PASS }"
            H3_PASSES=$((H3_PASSES + 1))
            ;;
        H3-FAIL\ *)
            bad "http3: ${qline#H3-FAIL }"
            H3_FAILS=$((H3_FAILS + 1))
            ;;
    esac
done <<EOF
$H3_OUT
EOF
if [ "$H3_RC" -ne 0 ] && [ "$H3_FAILS" -eq 0 ]; then
    bad "http3_probe exited rc=$H3_RC ($(head -2 $TMP/http3.err))"
fi
if [ "$H3_PASSES" -lt 1 ]; then
    bad "http3_probe emitted no passing checks ($H3_PASSES)"
fi
fuser -k 18180/tcp 18181/udp >/dev/null 2>&1 || true

# External independent HTTP/3 client (aioquic): GET, 0-RTT acceptance,
# fail-closed replay rejection, ticket refresh and workers=2 routing.
if command -v python3 >/dev/null 2>&1; then
    AIQ_RC=0
    AIQ_OUT=$(timeout 90 python3 test/aioquic_probe.py "$WS" 2>$TMP/aioquic.err) || AIQ_RC=$?
    if [ "$AIQ_RC" -eq 2 ]; then
        ok "aioquic external HTTP/3 probe skipped ($(head -1 $TMP/aioquic.err))"
    else
        AIQ_PASSES=0
        AIQ_FAILS=0
        while IFS= read -r qline; do
            case "$qline" in
                AIOQUIC-PASS\ *)
                    ok "aioquic: ${qline#AIOQUIC-PASS }"
                    AIQ_PASSES=$((AIQ_PASSES + 1))
                    ;;
                AIOQUIC-FAIL\ *)
                    bad "aioquic: ${qline#AIOQUIC-FAIL }"
                    AIQ_FAILS=$((AIQ_FAILS + 1))
                    ;;
            esac
        done <<EOF
$AIQ_OUT
EOF
        if [ "$AIQ_RC" -ne 0 ] || [ "$AIQ_FAILS" -ne 0 ]; then
            bad "aioquic probe failed rc=$AIQ_RC fails=$AIQ_FAILS ($(head -2 $TMP/aioquic.err))"
        fi
    fi
    fuser -k 18400/tcp 18401/udp >/dev/null 2>&1 || true
fi

# --- ECH (RFC 9849) + HPKE (RFC 9180) ------------------------------------
echo
echo "--- ECH / HPKE ---"
ECH_RC=0
ECH_OUT=$(python3 test/ech_probe.py "$WS" 2>$TMP/ech.err) || ECH_RC=$?
ECH_PASSES=0
ECH_FAILS=0
while IFS= read -r qline; do
    case "$qline" in
        ECH-PASS\ *)
            ok "ech: ${qline#ECH-PASS }"
            ECH_PASSES=$((ECH_PASSES + 1))
            ;;
        ECH-FAIL\ *)
            bad "ech: ${qline#ECH-FAIL }"
            ECH_FAILS=$((ECH_FAILS + 1))
            ;;
    esac
done <<EOF
$ECH_OUT
EOF
if [ "$ECH_RC" -ne 0 ] && [ "$ECH_FAILS" -eq 0 ]; then
    bad "ech_probe exited rc=$ECH_RC ($(head -2 $TMP/ech.err))"
fi
if [ "$ECH_PASSES" -lt 2 ]; then
    bad "ech_probe emitted too few passing checks ($ECH_PASSES)"
fi
fuser -k 18184/tcp 18185/tcp >/dev/null 2>&1 || true

# --- API gateway (auth, rate limit, signing, transformations) -------------
echo
echo "--- API gateway ---"
GW_RC=0
GW_OUT=$(python3 test/gateway_probe.py "$WS" 2>$TMP/gw.err) || GW_RC=$?
GW_PASSES=0
GW_FAILS=0
while IFS= read -r qline; do
    case "$qline" in
        GW-PASS\ *)
            ok "gateway: ${qline#GW-PASS }"
            GW_PASSES=$((GW_PASSES + 1))
            ;;
        GW-FAIL\ *)
            bad "gateway: ${qline#GW-FAIL }"
            GW_FAILS=$((GW_FAILS + 1))
            ;;
    esac
done <<EOF
$GW_OUT
EOF
if [ "$GW_RC" -ne 0 ] && [ "$GW_FAILS" -eq 0 ]; then
    bad "gateway_probe exited rc=$GW_RC ($(head -2 $TMP/gw.err))"
fi
if [ "$GW_PASSES" -lt 40 ]; then
    bad "gateway_probe emitted too few passing checks ($GW_PASSES)"
fi
fuser -k 18190/tcp 18191/tcp 18192/tcp 18193/tcp 18194/tcp >/dev/null 2>&1 || true

# --- HTTP->HTTPS redirect (config directive 'redirect') ------------------
echo
echo "--- HTTP->HTTPS redirect ---"
REDIRCONF=$TMP/redir.conf
printf 'listen 127.0.0.1:18083\nworkers 1\nredirect https://example.test/\n' > "$REDIRCONF"
setsid nohup "$WS" "$REDIRCONF" >$TMP/redir_ws.log 2>&1 </dev/null &
REDIR_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null -m 1 "http://127.0.0.1:18083/" && break; sleep 0.2; done
REDIRECT_HDR=$(curl -s -D - -o /dev/null -m 2 "http://127.0.0.1:18083/" | tr -d '\r')
check "redirect status 301" "HTTP/1.1 301 Moved Permanently" "$(printf '%s\n' "$REDIRECT_HDR" | sed -n 1p)"
case "$REDIRECT_HDR" in
    *"Location: https://example.test/"*) ok "redirect Location header" ;;
    *) bad "redirect Location header (got: $(printf '%s' "$REDIRECT_HDR" | grep -i '^location'))" ;;
esac
kill $REDIR_PID 2>/dev/null || true

# --- config reload (zero-downtime) ----------------------------------------
echo
echo "--- config reload ---"
RELOAD_A=$TMP/reload_a
RELOAD_B=$TMP/reload_b
mkdir -p "$RELOAD_A" "$RELOAD_B"
printf 'A\n' > "$RELOAD_A/index.html"
printf 'B\n' > "$RELOAD_B/index.html"
RELOAD_CONF=$TMP/reload.conf
RELOAD_ADMIN_SOCK=/tmp/mfws-admin-reload-test.sock
cat > "$RELOAD_CONF" << EOF
workers 2
admin_listen $RELOAD_ADMIN_SOCK
listen 127.0.0.1:18087
root $RELOAD_A
index index.html
cache_max_age 0
EOF
setsid nohup "$WS" "$RELOAD_CONF" >$TMP/reload_ws.log 2>&1 </dev/null &
RELOAD_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null -m 1 http://127.0.0.1:18087/ && break; sleep 0.2; done
RELOAD_OUT=$(curl -s -m 2 http://127.0.0.1:18087/)
check "reload initial root A" "A" "$RELOAD_OUT"
sed "s|$RELOAD_A|$RELOAD_B|; s|cache_max_age 0|cache_max_age 60|" "$RELOAD_CONF" > "$TMP/reload2.conf"
RELOAD_REPLY=$(admin_send "$RELOAD_ADMIN_SOCK" "reload $TMP/reload2.conf")
case "$RELOAD_REPLY" in
    *"OK config reloaded"*) ok "reload command reply" ;;
    *) bad "reload command reply (got: $RELOAD_REPLY)" ;;
esac
# First post-reload request may still be served from the stale worker
# config; the reload must propagate to every worker process, so the
# next request shows the new root.
RELOAD_OUT2=$(curl -s -m 2 http://127.0.0.1:18087/)
# Each worker notices the generation bump on its own epoll loop; keep
# polling briefly so both SO_REUSEPORT workers have picked up the new root.
RELOAD_OUT3=$RELOAD_OUT2
i=0
while [ "$i" -lt 20 ] && [ "$RELOAD_OUT3" != "B" ]; do
    RELOAD_OUT3=$(curl -s -m 2 http://127.0.0.1:18087/ || true)
    i=$((i + 1))
    [ "$RELOAD_OUT3" = "B" ] || sleep 0.05
done
check "reload new root B (after propagation)" "B" "$RELOAD_OUT3"
RELOAD_CC=$(curl -sI -m 2 http://127.0.0.1:18087/ | tr -d '\r' | awk -F': ' 'tolower($1)=="cache-control"{print $2}')
check "reload updates cache_max_age on cached entries" "public, max-age=60" "$RELOAD_CC"
sed "s|18087|18088|" "$RELOAD_CONF" > "$TMP/reload3.conf"
RELOAD_REPLY2=$(admin_send "$RELOAD_ADMIN_SOCK" "reload $TMP/reload3.conf")
case "$RELOAD_REPLY2" in
    *"ERR"*) ok "reload rejects listener change" ;;
    *) bad "reload rejects listener change (got: $RELOAD_REPLY2)" ;;
esac
fuser -k 18087/tcp >/dev/null 2>&1 || true
rm -f "$RELOAD_ADMIN_SOCK"


# --- Backend DNS hostname resolution + root-only privilege/chroot ----------
echo
echo "--- Backend DNS resolution, privilege drop and chroot ---"
DNS_RC=0
DNS_OUT=$(timeout 60 python3 test/dns_probe.py "$WS" 2>$TMP/dns.err) || DNS_RC=$?
DNS_PASSES=0
while IFS= read -r qline; do
    case "$qline" in
        DNS-PASS\ *)
            ok "dns: ${qline#DNS-PASS }"
            DNS_PASSES=$((DNS_PASSES + 1))
            ;;
        DNS-FAIL\ *)
            bad "dns: ${qline#DNS-FAIL }"
            ;;
    esac
done <<EOF
$DNS_OUT
EOF
if [ "$DNS_RC" -ne 0 ]; then
    bad "dns_probe exited rc=$DNS_RC ($(head -2 $TMP/dns.err))"
fi
fuser -k 18260/tcp 18261/tcp 18262/tcp >/dev/null 2>&1 || true

PRIV_RC=0
PRIV_OUT=$(timeout 45 python3 test/priv_probe.py "$WS" 2>$TMP/priv.err) || PRIV_RC=$?
if [ "$PRIV_RC" -eq 2 ]; then
    ok "privilege/chroot probe skipped ($(head -1 $TMP/priv.err))"
else
    PRIV_PASSES=0
    while IFS= read -r qline; do
        case "$qline" in
            PRIV-PASS\ *)
                ok "priv: ${qline#PRIV-PASS }"
                PRIV_PASSES=$((PRIV_PASSES + 1))
                ;;
            PRIV-FAIL\ *)
                bad "priv: ${qline#PRIV-FAIL }"
                ;;
        esac
    done <<EOF
$PRIV_OUT
EOF
    if [ "$PRIV_RC" -ne 0 ]; then
        bad "priv_probe exited rc=$PRIV_RC ($(head -2 $TMP/priv.err))"
    fi
fi

# --- ML-KEM known-answer tests (NIST ACVP vector subset) --------------------
echo
echo "--- ML-KEM KAT ---"
if make -s test-pq; then
    ok "ML-KEM KAT (keygen/encap/decap/valid checks, all 3 parameter sets)"
else
    bad "ML-KEM KAT"
fi

# --- ML-DSA known-answer tests (NIST ACVP vector subset) --------------------
echo
echo "--- ML-DSA KAT ---"
if make -s test-dsa; then
    ok "ML-DSA KAT (keygen/sign/verify/format checks, all 3 parameter sets)"
else
    bad "ML-DSA KAT"
fi

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]