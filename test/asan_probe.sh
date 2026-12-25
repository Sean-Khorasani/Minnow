#!/bin/sh
# AddressSanitizer + UndefinedBehaviorSanitizer live-server probe.
# Builds a temporary ASan/UBSan server from the current tree, exercises static
# and API gateway request paths, then checks stderr for sanitizer reports.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 2
CC=${CC:-gcc}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/minnow-asan-XXXXXX")
BIN="$TMP/webserver-asan"
PORT=18200
PASS=0
FAIL=0
ok() { PASS=$((PASS+1)); echo "ASAN-PASS $1"; }
bad() { FAIL=$((FAIL+1)); echo "ASAN-FAIL $1"; }

INC="-Isrc -Isrc/tls -Isrc/crypto"
LIBS="-lssl -lcrypto -lpthread"
if [ -n "${OPENSSL_PREFIX:-}" ]; then
    INC="$INC -I$OPENSSL_PREFIX/include"
    LIBS="-L$OPENSSL_PREFIX/lib -Wl,-rpath,$OPENSSL_PREFIX/lib $LIBS"
fi
SRCS=$(ls src/*.c src/crypto/*.c src/tls/tls_openssl.c src/tls/quic_tls_openssl.c 2>/dev/null)
# shellcheck disable=SC2086
if $CC -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Wall -Wextra $INC -o "$BIN" $SRCS src/header_end_x86_64.S $LIBS \
    >"$TMP/build.log" 2>&1; then
    ok "asan-build"
else
    bad "asan-build ($(head -3 "$TMP/build.log" | tr '\n' ' '))"
    rm -rf "$TMP"
    echo "asan probe: $PASS passed, $FAIL failed"
    exit 1
fi
mkdir -p "$TMP/root"
printf 'hello asan gateway\n' > "$TMP/root/index.html"
cat > "$TMP/asan.conf" <<CONF
workers 1
admin_listen none
server {
    listen 127.0.0.1:$PORT
    root $TMP/root
    http2 1
    http2_prior_knowledge 1
    api_auth 1
    api_key asan-key asan-secret
    rate_limit 100 60 api_key
    request_header_set X-ASAN-Key \$api_key_id
    response_header_set X-ASAN-Resp \$api_key_id
    response_body_replace hello HI
}
CONF
ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:abort_on_error=0:print_stats=0" \
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
setsid nohup "$BIN" "$TMP/asan.conf" >"$TMP/out.log" 2>"$TMP/err.log" </dev/null &
PID=$!
i=0
UP=0
while [ "$i" -lt 80 ]; do
    if curl -s -o /dev/null -m 1 -H 'X-API-Key: asan-secret' \
        "http://127.0.0.1:$PORT/"; then UP=1; break; fi
    sleep 0.05
    i=$((i+1))
done
if [ "$UP" -eq 1 ]; then
    ok "asan-server-start"
else
    bad "asan-server-start ($(tail -3 "$TMP/err.log" 2>/dev/null | tr '\n' ' '))"
fi
if [ "$UP" -eq 1 ]; then
    # static auth/missing/rate/transform/HEAD + malformed + h2c
    curl -s -o /dev/null -m 2 -H 'X-API-Key: asan-secret' "http://127.0.0.1:$PORT/"
    curl -s -o /dev/null -m 2 "http://127.0.0.1:$PORT/"
    curl -s -o /dev/null -m 2 -H 'X-API-Key: wrong' "http://127.0.0.1:$PORT/"
    curl -s -o /dev/null -m 2 -I -H 'X-API-Key: asan-secret' "http://127.0.0.1:$PORT/"
    curl -s --http2-prior-knowledge -o /dev/null -m 2 \
        -H 'X-API-Key: asan-secret' "http://127.0.0.1:$PORT/"
    printf 'BAD\r\n\r\n' | timeout 2 nc 127.0.0.1 "$PORT" >/dev/null 2>&1 || true
    sleep 0.2
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
    RC=$?
    if [ "$RC" -eq 0 ] || [ "$RC" -eq 143 ] || [ "$RC" -eq 130 ]; then
        ok "asan-server-clean-exit (rc=$RC)"
    else
        bad "asan-server-clean-exit (rc=$RC)"
    fi
    if grep -Eq "ERROR: AddressSanitizer|LeakSanitizer:|runtime error:|SUMMARY: AddressSanitizer|SUMMARY: UndefinedBehaviorSanitizer" "$TMP/err.log"; then
        bad "asan-no-reports ($(grep -E 'ERROR:|SUMMARY:|runtime error:' "$TMP/err.log" | head -2 | tr '\n' ' '))"
    else
        ok "asan-no-reports"
    fi
else
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
    bad "asan-no-reports (server failed to start)"
    bad "asan-server-clean-exit (server failed to start)"
fi
if ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:abort_on_error=0:print_stats=0" \
   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
   python3 test/stability_probe.py "$BIN" --seconds 2 --asan \
   >"$TMP/stability.log" 2>&1; then
    ok "asan-stability-soak"
else
    bad "asan-stability-soak ($(tail -3 "$TMP/stability.log" | tr '\n' ' '))"
fi
fuser -k "$PORT/tcp" >/dev/null 2>&1 || true
rm -rf "$TMP"
echo "asan probe: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
