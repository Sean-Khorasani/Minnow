#!/usr/bin/env bash
# Build, strip, smoke-test and package Minnow releases plus example bundles.
#
# Produces under release/ (override with RELEASE_DIR):
#   release/<platform>/<variant>/        stripped binary + minnow.conf + README
#   release/bundles/<bundle>/            self-contained example bundle
#   release/<name>.zip                   zip archive for each variant/bundle
#
# Usage: scripts/build_releases.sh
# Environment:
#   RELEASE_DIR=/path          output directory (default: <repo>/release)
#   JOBS=N                     parallel make jobs (default: CPU count)
#   EXTRA_OPENSSL_PREFIXES="/a /b"  additional OpenSSL prefixes to build
#   SKIP_BUNDLES=1             build only binaries (skip example bundles)
#   SKIP_SMOKE=1               skip live smoke tests (not recommended)
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
VERSION=$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' src/common.h | head -n1)
[ -n "$VERSION" ] || VERSION="0.0"
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
OUT="${RELEASE_DIR:-$ROOT/release}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"
SKIP_BUNDLES="${SKIP_BUNDLES:-0}"
SKIP_SMOKE="${SKIP_SMOKE:-0}"
# Smallest/fastest release profile: LTO + section garbage collection.
REL_CFLAGS="-O2 -Wall -Wextra -g0 -ffunction-sections -fdata-sections -flto"
REL_LDFLAGS="-Wl,--gc-sections -flto"

say()  { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

for tool in make gcc strip zip curl python3; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

# Kill any test servers/process groups if a smoke test fails mid-run.
CLEANUP_PIDS=()
CLEANUP_DIRS=()
cleanup() {
    local p d
    if [ "${#CLEANUP_PIDS[@]}" -gt 0 ]; then
        for p in "${CLEANUP_PIDS[@]}"; do
            [ -n "$p" ] || continue
            if kill -0 "$p" 2>/dev/null; then
                kill -TERM -- "-$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null || true
            fi
        done
        sleep 0.2
        for p in "${CLEANUP_PIDS[@]}"; do
            [ -n "$p" ] || continue
            if kill -0 "$p" 2>/dev/null; then
                kill -KILL -- "-$p" 2>/dev/null || kill -KILL "$p" 2>/dev/null || true
            fi
        done
    fi
    if [ "${#CLEANUP_DIRS[@]}" -gt 0 ]; then
        for d in "${CLEANUP_DIRS[@]}"; do
            [ -n "$d" ] && rm -rf "$d"
        done
    fi
}
trap cleanup EXIT INT TERM

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(('127.0.0.1', 0))
print(s.getsockname()[1])
s.close()
PY
}

wait_http() {
    local url="$1" pid="$2" i=0
    while [ "$i" -lt 100 ]; do
        if curl -fsS --max-time 1 "$url" >/dev/null 2>&1; then
            return 0
        fi
        if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
            return 1
        fi
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}

# --- binary variant smoke test ------------------------------------------------
smoke_test_binary() {
    local bin="$1" label="$2"
    local tmp; tmp=$(mktemp -d "${TMPDIR:-/tmp}/minnow-release-test-XXXXXX")
    CLEANUP_DIRS+=("$tmp")
    local hp tp pid=""
    hp=$(free_port)
    tp=$(free_port)
    mkdir -p "$tmp/root"
    python3 - "$tmp/root" <<'PY'
import sys
root = sys.argv[1]
body = (b'<p>minnow release smoke test payload line</p>\n' * 80)
open(root + '/index.html', 'wb').write(body)
open(root + '/big.bin', 'wb').write(bytes((i * 13 + 7) & 255 for i in range(262144)))
PY
    cat > "$tmp/smoke.conf" <<EOF
workers 2
max_connections 128
admin_listen $tmp/admin.sock
log_level silent
server {
    listen 127.0.0.1:$hp
    root $tmp/root
    index index.html
    gzip 1
    gzip_min_size 256
    http2 1
    http2_prior_knowledge 1
}
server {
    tls_listen 127.0.0.1:$tp
    server_name alpha.local
    root $tmp/root
    index index.html
    tls_cert $ROOT/test/tls/alpha.crt
    tls_key $ROOT/test/tls/alpha.key
}
EOF
    # CLI option checks on the stripped artifact.
    "$bin" -h >"$tmp/help.txt" 2>&1 || { echo "help failed for $label"; return 1; }
    grep -q '^Usage:' "$tmp/help.txt" || { echo "usage missing for $label"; return 1; }
    "$bin" --version >"$tmp/version.txt" 2>&1 || { echo "version failed for $label"; return 1; }
    grep -q '^minnow ' "$tmp/version.txt" || { echo "version output bad for $label"; return 1; }
    "$bin" --tls-features >"$tmp/features.txt" 2>&1 || { echo "tls-features failed for $label"; return 1; }
    if "$bin" --definitely-invalid-option >/dev/null 2>&1; then
        echo "unknown option unexpectedly succeeded for $label"; return 1
    fi

    setsid nohup "$bin" "$tmp/smoke.conf" >"$tmp/server.log" 2>&1 </dev/null &
    pid=$!
    CLEANUP_PIDS+=("$pid")

    if ! wait_http "http://127.0.0.1:$hp/" "$pid"; then
        echo "HTTP startup failed for $label"; tail -20 "$tmp/server.log" || true; return 1
    fi
    local i=0
    while [ "$i" -lt 60 ]; do
        if curl -skf --max-time 1 -H 'Host: alpha.local' \
            "https://127.0.0.1:$tp/" >/dev/null 2>&1; then break; fi
        kill -0 "$pid" 2>/dev/null || break
        i=$((i + 1)); sleep 0.1
    done

    curl -fsS "http://127.0.0.1:$hp/" -o "$tmp/got_index"
    cmp -s "$tmp/got_index" "$tmp/root/index.html" || { echo "index mismatch for $label"; return 1; }
    curl -fsS -H 'Range: bytes=0-63' "http://127.0.0.1:$hp/" -o "$tmp/got_range"
    [ "$(wc -c < "$tmp/got_range" | tr -d ' ')" = "64" ] || { echo "range mismatch for $label"; return 1; }
    curl -fsS --compressed "http://127.0.0.1:$hp/" -o "$tmp/got_gzip"
    cmp -s "$tmp/got_gzip" "$tmp/root/index.html" || { echo "gzip mismatch for $label"; return 1; }
    curl -fsS -D "$tmp/gzip.hdr" -o /dev/null -H 'Accept-Encoding: gzip' \
        "http://127.0.0.1:$hp/" || return 1
    grep -qi '^content-encoding: gzip' "$tmp/gzip.hdr" || { echo "gzip header missing for $label"; return 1; }
    curl -fsS "http://127.0.0.1:$hp/big.bin" -o "$tmp/got_big"
    cmp -s "$tmp/got_big" "$tmp/root/big.bin" || { echo "sendfile mismatch for $label"; return 1; }
    local etag code
    etag=$(curl -fsSI "http://127.0.0.1:$hp/index.html" | tr -d '\r' | \
        awk -F': ' 'tolower($1)=="etag"{print $2}' | head -n1)
    [ -n "$etag" ] || { echo "etag missing for $label"; return 1; }
    code=$(curl -sS -o /dev/null -w '%{http_code}' \
        -H "If-None-Match: $etag" "http://127.0.0.1:$hp/index.html")
    [ "$code" = "304" ] || { echo "conditional 304 failed for $label (got $code)"; return 1; }
    code=$(curl -sS --http2-prior-knowledge -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$hp/")
    [ "$code" = "200" ] || { echo "h2c check failed for $label (got $code)"; return 1; }
    curl -skf -H 'Host: alpha.local' "https://127.0.0.1:$tp/" -o "$tmp/got_tls" || {
        echo "HTTPS check failed for $label"; tail -20 "$tmp/server.log" || true; return 1; }
    cmp -s "$tmp/got_tls" "$tmp/root/index.html" || { echo "HTTPS body mismatch for $label"; return 1; }
    local stats
    stats=$("$bin" --admin "$tmp/admin.sock" stats 2>&1) || {
        echo "admin stats failed for $label: $stats"; return 1; }
    printf '%s' "$stats" | grep -q 'workers=2' || { echo "admin stats bad for $label"; return 1; }
    "$bin" --admin "$tmp/admin.sock" quit >/dev/null 2>&1 || true
    i=0
    while [ "$i" -lt 50 ] && kill -0 "$pid" 2>/dev/null; do i=$((i+1)); sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
        sleep 0.2
        kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
        echo "graceful quit failed for $label"; return 1
    fi
    return 0
}

# --- build + package one variant ---------------------------------------------
MBEDTLS_BIN=""
VARIANT_NAMES=()

finalize_variant() {
    local key="$1" link="$2" source_desc="$3" extra_note="${4:-}"
    local bin="$ROOT/minnow"
    [ -x "$bin" ] || die "build did not produce $bin"
    local version_line features backend ver="" zlib="" tag name dir size ldd_out
    version_line=$("$bin" --version)
    features=$("$bin" --tls-features)
    backend=$(printf '%s\n' "$features" | sed -n 's/^backend=\([^ ]*\).*/\1/p' | tr '[:upper:]' '[:lower:]')
    [ -n "$backend" ] || backend="unknown"
    if [[ "$version_line" =~ OpenSSL[[:space:]]+([0-9][0-9A-Za-z._-]*) ]]; then
        ver="${BASH_REMATCH[1]}"
    elif [[ "$version_line" =~ mbedTLS[[:space:]]+([0-9][0-9A-Za-z._-]*) ]]; then
        ver="${BASH_REMATCH[1]}"
    elif [[ "$version_line" =~ ([0-9]+\.[0-9]+(\.[0-9]+)*) ]]; then
        ver="${BASH_REMATCH[1]}"
    fi
    [ -n "$ver" ] || ver="unknown"
    if [[ "$features" == *"cert_compression_zlib=1"* ]]; then zlib="-zlib"; fi
    tag="${backend}-${ver}${zlib}-${link}"
    name="minnow-${VERSION}-${PLATFORM}-${tag}"
    local n=2
    while [ -e "$OUT/$PLATFORM/$name" ]; do
        name="minnow-${VERSION}-${PLATFORM}-${tag}-${n}"
        n=$((n + 1))
    done
    dir="$OUT/$PLATFORM/$name"
    mkdir -p "$dir"
    cp "$bin" "$dir/minnow"
    strip --strip-all "$dir/minnow" || die "strip failed for $name"
    cp "$ROOT/minnow.conf" "$dir/minnow.conf"
    cp "$ROOT/LICENSE" "$dir/LICENSE"
    size=$(wc -c < "$dir/minnow" | tr -d ' ')
    ldd_out=$(ldd "$dir/minnow" 2>&1 || true)
    cat > "$dir/README.md" <<EOF
# Minnow ${VERSION} — ${name}

Prebuilt, stripped Minnow binary for ${PLATFORM}.

## Build

- Configuration: ${source_desc}
- TLS backend: $(printf '%s\n' "$version_line" | sed 's/^minnow [^ ]* (TLS: //; s/)$//')
- Capabilities: \`${features}\`
- Binary size: ${size} bytes (stripped)

## Run

\`\`\`sh
./minnow --help
./minnow --version
./minnow --tls-features
./minnow minnow.conf
\`\`\`

Send \`SIGTERM\` or run \`./minnow --admin /tmp/minnow-admin-$(id -u).sock quit\`
to stop gracefully. The bundled \`minnow.conf\` is the annotated default
configuration; edit it for your document root and listeners.

## Runtime notes

${extra_note:-This binary links dynamically against the standard C runtime.}

Shared library resolution on the build host:

\`\`\`
${ldd_out}
\`\`\`
EOF
    (cd "$dir" && sha256sum minnow minnow.conf README.md LICENSE > SHA256SUMS)
    VARIANT_NAMES+=("$name")
    if [ "$backend" = "mbedtls" ] && [ -z "$MBEDTLS_BIN" ]; then
        MBEDTLS_BIN="$dir/minnow"
    fi
    say "Built ${name} (${size} bytes stripped)"
    if [ "$SKIP_SMOKE" != "1" ]; then
        smoke_test_binary "$dir/minnow" "$name" || die "smoke test failed for $name"
        say "Smoke-tested ${name}: CLI, HTTP, gzip, range, 304, h2c, HTTPS, admin, quit"
    fi
}

build_and_package() {
    local key="$1" link="$2" source_desc="$3" extra_note="$4"
    shift 4
    say "Building ${key}: make $*"
    make clean >/dev/null 2>&1 || true
    mkdir -p "$OUT/.build-logs"
    local log="$OUT/.build-logs/${key}.log"
    if ! make -j"$JOBS" "$@" >"$log" 2>&1; then
        printf 'ERROR: build failed for %s (see %s)\n' "$key" "$log" >&2
        tail -40 "$log" >&2 || true
        exit 1
    fi
    if grep -E "(^| )(error|warning):" "$log" >/dev/null 2>&1; then
        note "compiler diagnostics in $log (review if unexpected)"
    fi
    finalize_variant "$key" "$link" "$source_desc" "$extra_note"
}

# --- clean output and build all variants available on this host --------------
rm -rf "$OUT"
mkdir -p "$OUT/$PLATFORM" "$OUT/bundles"

say "Minnow ${VERSION} — ${PLATFORM} release build"
say "Output: ${OUT}"

# 1. Vendored mbedTLS (fully static executable: no dynamic libraries at all)
build_and_package "mbedtls" "static" \
    "vendored mbedTLS 3.6.5 linked statically into a fully static executable" \
    "Fully static ELF executable: no shared libraries or dynamic loader are required. User and group names resolve from /etc/passwd and /etc/group." \
    TLS_BACKEND=mbedtls CFLAGS="$REL_CFLAGS -DMF_STATIC_NSS=1 -I$ROOT/third-party/mbedTLS/include" \
    LDFLAGS="-static $REL_LDFLAGS"

# 2. System OpenSSL (dynamically linked)
build_and_package "system-openssl" "dynamic" \
    "system OpenSSL shared libraries" \
    "Uses the system OpenSSL shared libraries (libssl/libcrypto)." \
    TLS_BACKEND=openssl CFLAGS="$REL_CFLAGS" LDFLAGS="$REL_LDFLAGS"

# 3. Every installed OpenSSL prefix available on this host
declare -a OPENSSL_PREFIXES=()
if [ -n "${EXTRA_OPENSSL_PREFIXES:-}" ]; then
    for p in $EXTRA_OPENSSL_PREFIXES; do
        OPENSSL_PREFIXES+=("$p")
    done
fi
for p in "$HOME"/.local/openssl-* /opt/openssl* /usr/local/openssl*; do
    [ -d "$p" ] || continue
    [ -f "$p/include/openssl/opensslv.h" ] || continue
    [ -e "$p/lib/libssl.so" ] || continue
    dup=0
    if [ "${#OPENSSL_PREFIXES[@]}" -gt 0 ]; then
        for q in "${OPENSSL_PREFIXES[@]}"; do
            if [ "$(readlink -f "$p")" = "$(readlink -f "$q")" ]; then dup=1; break; fi
        done
    fi
    [ "$dup" -eq 1 ] || OPENSSL_PREFIXES+=("$p")
done

idx=0
for p in "${OPENSSL_PREFIXES[@]}"; do
    idx=$((idx + 1))
    if [ ! -f "$p/include/openssl/opensslv.h" ] || [ ! -e "$p/lib/libssl.so" ]; then
        note "Skipping incomplete OpenSSL prefix: $p"
        continue
    fi
    pshown="${p/#$HOME/~}"
    build_and_package "openssl-prefix-${idx}" "dynamic" \
        "OpenSSL from ${pshown} (dynamically linked, RUNPATH baked)" \
        "Requires the OpenSSL runtime at \`${p}/lib\` (the binary carries a RUNPATH to it)." \
        TLS_BACKEND=openssl OPENSSL_PREFIX="$p" CFLAGS="$REL_CFLAGS" \
        LDFLAGS="$REL_LDFLAGS"
done

# --- example bundles ---------------------------------------------------------
BUNDLE_NAMES=()
CLEANUP_BUNDLES=()

# Extend cleanup() to stop any bundle left running after a failed test.
cleanup() {
    local p d
    if [ "${#CLEANUP_BUNDLES[@]}" -gt 0 ]; then
        for d in "${CLEANUP_BUNDLES[@]}"; do
            [ -d "$d" ] && sh "$d/stop.sh" >/dev/null 2>&1 || true
        done
    fi
    if [ "${#CLEANUP_PIDS[@]}" -gt 0 ]; then
        for p in "${CLEANUP_PIDS[@]}"; do
            [ -n "$p" ] || continue
            if kill -0 "$p" 2>/dev/null; then
                kill -TERM -- "-$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null || true
            fi
        done
        sleep 0.2
        for p in "${CLEANUP_PIDS[@]}"; do
            [ -n "$p" ] || continue
            if kill -0 "$p" 2>/dev/null; then
                kill -KILL -- "-$p" 2>/dev/null || kill -KILL "$p" 2>/dev/null || true
            fi
        done
    fi
    if [ "${#CLEANUP_DIRS[@]}" -gt 0 ]; then
        for d in "${CLEANUP_DIRS[@]}"; do
            [ -n "$d" ] && rm -rf "$d"
        done
    fi
}

STOP_TEMPLATE=$(cat <<'EOF'
#!/bin/sh
# Stop the Minnow @BUNDLE_NAME@ bundle.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SLUG="@SLUG@"
ADMIN="/tmp/minnow-bundle-${SLUG}-admin.sock"
if [ -x "$HERE/minnow" ] && [ -S "$ADMIN" ]; then
    MFWS_ADMIN="$ADMIN" "$HERE/minnow" quit >/dev/null 2>&1 || true
fi
if [ -f "/tmp/minnow-bundle-${SLUG}-minnow.pid" ]; then
    pid=$(cat "/tmp/minnow-bundle-${SLUG}-minnow.pid" 2>/dev/null || true)
    if [ -n "$pid" ]; then
        i=0
        while [ "$i" -lt 50 ] && kill -0 "$pid" 2>/dev/null; do
            sleep 0.1
            i=$((i + 1))
        done
    fi
fi
for pidfile in /tmp/minnow-bundle-${SLUG}-*.pid; do
    [ -f "$pidfile" ] || continue
    pid=$(cat "$pidfile" 2>/dev/null || true)
    [ -n "$pid" ] || continue
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
    fi
done
sleep 0.2
for pidfile in /tmp/minnow-bundle-${SLUG}-*.pid; do
    [ -f "$pidfile" ] || continue
    pid=$(cat "$pidfile" 2>/dev/null || true)
    rm -f "$pidfile"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
    fi
done
rm -f "$ADMIN" /tmp/minnow-bundle-${SLUG}-*.pid
exit 0
EOF
)

START_TEMPLATE=$(cat <<'EOF'
#!/bin/sh
# Start the Minnow @BUNDLE_NAME@ bundle.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SLUG="@SLUG@"
BIN="$HERE/minnow"
CONF="$HERE/minnow.conf"
ADMIN="/tmp/minnow-bundle-${SLUG}-admin.sock"
PIDFILE="/tmp/minnow-bundle-${SLUG}-minnow.pid"
LOGFILE="/tmp/minnow-bundle-${SLUG}.log"
if [ ! -x "$BIN" ]; then
    echo "missing executable: $BIN" >&2
    exit 1
fi
if [ -f "$PIDFILE" ]; then
    oldpid=$(cat "$PIDFILE" 2>/dev/null || true)
    if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
        echo "Minnow @BUNDLE_NAME@ bundle already running (pid $oldpid)"
        exit 0
    fi
    rm -f "$PIDFILE"
fi
if [ -f "$HERE/start-backend.sh" ]; then
    if ! sh "$HERE/start-backend.sh"; then
        echo "backend startup failed for @BUNDLE_NAME@ bundle" >&2
        sh "$HERE/stop.sh" >/dev/null 2>&1 || true
        exit 1
    fi
fi
rm -f "$ADMIN"
setsid nohup "$BIN" "$CONF" >"$LOGFILE" 2>&1 </dev/null &
pid=$!
echo "$pid" >"$PIDFILE"
i=0
while [ "$i" -lt 80 ]; do
    if curl -fsS --max-time 1 @CURL_FLAGS@ "@READY_URL@" >/dev/null 2>&1; then
        echo "Minnow @BUNDLE_NAME@ bundle is up:"
        echo "  URL:   @PUBLIC_URL@"
        echo "  PID:   $pid"
        echo "  Admin: $ADMIN"
        echo "  Log:   $LOGFILE"
        @EXTRA_INFO@
        exit 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        break
    fi
    i=$((i + 1))
    sleep 0.1
done
echo "Minnow @BUNDLE_NAME@ bundle failed to start (see $LOGFILE)" >&2
tail -20 "$LOGFILE" >&2 || true
if [ -S "$ADMIN" ]; then
    MFWS_ADMIN="$ADMIN" "$BIN" quit >/dev/null 2>&1 || true
fi
kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
rm -f "$PIDFILE" "$ADMIN"
sh "$HERE/stop.sh" >/dev/null 2>&1 || true
exit 1
EOF
)

write_bundle_scripts() {
    local dir="$1" slug="$2" bundle_name="$3" ready_url="$4" curl_flags="$5"
    local public_url="$6" extra_info="$7"
    local stop start
    stop=${STOP_TEMPLATE//@SLUG@/$slug}
    stop=${stop//@BUNDLE_NAME@/$bundle_name}
    printf '%s\n' "$stop" > "$dir/stop.sh"
    start=${START_TEMPLATE//@SLUG@/$slug}
    start=${start//@BUNDLE_NAME@/$bundle_name}
    start=${start//@READY_URL@/$ready_url}
    start=${start//@CURL_FLAGS@/$curl_flags}
    start=${start//@PUBLIC_URL@/$public_url}
    start=${start//@EXTRA_INFO@/$extra_info}
    printf '%s\n' "$start" > "$dir/start.sh"
    chmod +x "$dir/stop.sh" "$dir/start.sh"
}

init_bundle_dir() {
    local slug="$1"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir="$OUT/bundles/$name"
    [ -n "$MBEDTLS_BIN" ] || die "default mbedTLS release binary missing"
    mkdir -p "$dir"
    cp "$MBEDTLS_BIN" "$dir/minnow"
    chmod +x "$dir/minnow"
    cp "$ROOT/LICENSE" "$dir/LICENSE"
    printf '%s\n' "$dir"
}

finalize_bundle() {
    local dir="$1" name="$2"
    (cd "$dir" && find . -type f ! -name SHA256SUMS -print0 | sort -z | \
        xargs -0 sha256sum > SHA256SUMS)
    BUNDLE_NAMES+=("$name")
    say "Created bundle ${name}"
}

# --- 1. static website bundle ------------------------------------------------
make_static_site_bundle() {
    local slug="static-site"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir; dir=$(init_bundle_dir "$slug")
    cp -a "$ROOT/examples/static-gallery/public" "$dir/public"
    cat > "$dir/minnow.conf" <<EOF
# Minnow — standalone static website bundle.
# Serves the bundled public/ directory with in-memory caching, ETags and
# Cache-Control. Change listen to 0.0.0.0:8080 to expose it on the network.
workers 1
max_connections 1024
admin_listen /tmp/minnow-bundle-${slug}-admin.sock
log_level info
listen 127.0.0.1:8080
root public
index index.html
cache_size 16m
cache_file_max 512k
cache_entries 128
cache_revalidate 1
cache_max_age 300
max_header 16k
max_body 1m
EOF
    write_bundle_scripts "$dir" "$slug" "static-site" \
        "http://127.0.0.1:8080/" "" "http://127.0.0.1:8080/" \
        'echo "  Pages: /, /canvas-game.html, /webgl.html, /wasm-lab.html, /pwa-vault.html"'
    cat > "$dir/README.md" <<EOF
# Minnow ${VERSION} — Static Website Bundle

A self-contained static website served by the bundled \`minnow\` binary.
The example gallery contains seven dependency-free pages (Canvas game, WebGL
shader, Web Audio synth, Wasm, SVG animation, offline PWA vault and retro
homepage) with ETag revalidation and cache headers.

## Run

Requires only a Linux x86_64 system with a POSIX shell and \`curl\` for the
readiness check (the binary is self-contained apart from the C runtime).

\`\`\`sh
sh start.sh          # starts Minnow on http://127.0.0.1:8080/
sh stop.sh           # graceful shutdown
\`\`\`

## Files

| Path | Purpose |
|---|---|
| \`minnow\` | Stripped, fully static Minnow binary (vendored mbedTLS 3.6.5) |
| \`minnow.conf\` | Preconfigured static site (root \`public/\`, port 8080) |
| \`public/\` | Website assets (replace with your own files) |
| \`start.sh\` / \`stop.sh\` | Foreground/background lifecycle helpers |
| \`SHA256SUMS\` | Checksums for release files |

Runtime log: \`/tmp/minnow-bundle-static-site.log\`. Stop uses the admin socket
\`/tmp/minnow-bundle-static-site-admin.sock\` for a graceful shutdown.
Edit \`minnow.conf\` to change the port, bind address, cache or logging.
EOF
    finalize_bundle "$dir" "$name"
}

# --- 2. web application bundle (webui + Node backend + SSE proxy) ------------
make_web_app_bundle() {
    local slug="web-app"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir; dir=$(init_bundle_dir "$slug")
    mkdir -p "$dir/frontend" "$dir/server"
    cp -a "$ROOT/examples/webui/frontend/dist" "$dir/frontend/dist"
    cp "$ROOT/examples/webui/server/server.js" "$dir/server/server.js"
    cat > "$dir/minnow.conf" <<EOF
# Minnow — standalone web application bundle (React UI + Node backend).
workers 1
max_connections 1024
admin_listen /tmp/minnow-bundle-${slug}-admin.sock
log_level info
listen 127.0.0.1:8081
root frontend/dist
index index.html
cache_size 8m
cache_file_max 128k
cache_entries 512
cache_revalidate 1
cache_max_age 0
header_timeout 15
backend_timeout 60
max_header 16k
max_body 8m
proxy /api 127.0.0.1:3999
EOF
    cat > "$dir/start-backend.sh" <<EOF
#!/bin/sh
set -eu
HERE=\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)
PIDFILE="/tmp/minnow-bundle-${slug}-backend.pid"
LOG="/tmp/minnow-bundle-${slug}-backend.log"
if [ -f "\$PIDFILE" ]; then
    old=\$(cat "\$PIDFILE" 2>/dev/null || true)
    if [ -n "\$old" ] && kill -0 "\$old" 2>/dev/null; then
        exit 0
    fi
    rm -f "\$PIDFILE"
fi
if ! command -v node >/dev/null 2>&1; then
    echo "node not found on PATH (Node.js 18+ required)" >&2
    exit 1
fi
setsid nohup node "\$HERE/server/server.js" 3999 >"\$LOG" 2>&1 </dev/null &
pid=\$!
echo "\$pid" >"\$PIDFILE"
i=0
while [ "\$i" -lt 80 ]; do
    if curl -fsS --max-time 1 "http://127.0.0.1:3999/api/health" >/dev/null 2>&1; then
        exit 0
    fi
    if ! kill -0 "\$pid" 2>/dev/null; then break; fi
    i=\$((i + 1))
    sleep 0.1
done
echo "web-app backend failed to start (see \$LOG)" >&2
tail -20 "\$LOG" >&2 || true
kill -TERM -- "-\$pid" 2>/dev/null || kill -TERM "\$pid" 2>/dev/null || true
rm -f "\$PIDFILE"
exit 1
EOF
    chmod +x "$dir/start-backend.sh"
    write_bundle_scripts "$dir" "$slug" "web-app" \
        "http://127.0.0.1:8081/" "" "http://127.0.0.1:8081/" \
        'echo "  API:   http://127.0.0.1:8081/api/health (Node backend on :3999)"'
    cat > "$dir/README.md" <<EOF
# Minnow ${VERSION} — Web Application Bundle

A complete single-page web application: Minnow serves the prebuilt React
frontend, reverse-proxies \`/api\` to the bundled zero-dependency Node.js
backend, and streams Server-Sent Events (SSE) responses without buffering.

## Requirements

- Linux x86_64 (bundled \`minnow\` binary)
- Node.js 18+ on \`PATH\`
- \`curl\` for readiness checks

The chat backend expects an OpenCode/LLM provider configuration at
\`~/.config/opencode/opencode.json\` (override with \`OPENCODE_CONFIG\` or
\`server.js\`'s third argument). The UI and \`/api/health\` work without it.

## Run

\`\`\`sh
sh start.sh          # starts Node backend :3999 + Minnow :8081
# open http://127.0.0.1:8081/
sh stop.sh           # stops Minnow and the backend
\`\`\`

## Files

| Path | Purpose |
|---|---|
| \`minnow\` | Stripped, fully static Minnow binary (vendored mbedTLS 3.6.5) |
| \`minnow.conf\` | Static root \`frontend/dist\` + \`proxy /api 127.0.0.1:3999\` |
| \`frontend/dist/\` | Prebuilt production UI assets |
| \`server/server.js\` | Zero-dependency Node.js API + SSE streaming backend |
| \`start-backend.sh\` | Backend helper invoked by \`start.sh\` |
| \`start.sh\` / \`stop.sh\` | Bundle lifecycle scripts |

Logs live under \`/tmp/minnow-bundle-web-app*.log\`.
EOF
    finalize_bundle "$dir" "$name"
}

# --- 3. API gateway bundle (TLS SNI gateway + auth/rate/transform) -----------
make_api_gateway_bundle() {
    local slug="api-gateway"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir; dir=$(init_bundle_dir "$slug")
    cp "$ROOT/examples/microservices_gateway/service.py" "$dir/service.py"
    cp -a "$ROOT/examples/microservices_gateway/stable" "$dir/stable"
    cp -a "$ROOT/examples/microservices_gateway/canary" "$dir/canary"
    cp -a "$ROOT/examples/microservices_gateway/certs" "$dir/certs"
    cat > "$dir/minnow.conf" <<EOF
# Minnow — standalone TLS API gateway bundle.
# HTTP :8082 redirects to HTTPS :8443. Two SNI virtual hosts proxy to two
# dependency-free JSON microservices and enforce API-key auth, rate limits and
# response header transforms. Use X-API-Key: demo-secret for stable.local and
# X-API-Key: canary-secret for canary.local.
workers 1
max_connections 512
admin_listen /tmp/minnow-bundle-${slug}-admin.sock
header_timeout 15
backend_timeout 30
max_header 16k
max_body 1m
cache_size 8m
cache_file_max 128k
cache_entries 512
cache_revalidate 1
log_level info
log_format common

server {
    listen 127.0.0.1:8082
    redirect https://127.0.0.1:8443
}

server {
    tls_listen 127.0.0.1:8443
    server_name stable.local
    default_server
    root stable
    index index.html
    tls_cert certs/alpha.crt
    tls_key certs/alpha.key
    api_auth 1
    api_key demo demo-secret
    rate_limit 1000 60 ip
    request_header_set X-Gateway-Site stable
    response_header_set X-Gateway-Key \$api_key_id
    proxy /api 127.0.0.1:9101
}

server {
    tls_listen 127.0.0.1:8443
    server_name canary.local
    root canary
    index index.html
    tls_cert certs/alpha.crt
    tls_key certs/alpha.key
    api_auth 1
    api_key canary canary-secret
    rate_limit 1000 60 ip
    log_format json
    response_header_set X-Gateway-Key \$api_key_id
    proxy /api 127.0.0.1:9102
}
EOF
    cat > "$dir/start-backend.sh" <<EOF
#!/bin/sh
set -eu
HERE=\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)
if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 not found on PATH" >&2
    exit 1
fi
start_service() {
    name=\$1; port=\$2; ver=\$3
    pidfile="/tmp/minnow-bundle-${slug}-\${name}.pid"
    log="/tmp/minnow-bundle-${slug}-\${name}.log"
    if [ -f "\$pidfile" ]; then
        old=\$(cat "\$pidfile" 2>/dev/null || true)
        if [ -n "\$old" ] && kill -0 "\$old" 2>/dev/null; then
            return 0
        fi
        rm -f "\$pidfile"
    fi
    setsid nohup python3 "\$HERE/service.py" "\$name" "\$port" "\$ver" >"\$log" 2>&1 </dev/null &
    echo \$! >"\$pidfile"
}
start_service stable 9101 v1
start_service canary 9102 v2
i=0
while [ "\$i" -lt 80 ]; do
    if curl -fsS --max-time 1 "http://127.0.0.1:9101/api/health" >/dev/null 2>&1 && \\
       curl -fsS --max-time 1 "http://127.0.0.1:9102/api/health" >/dev/null 2>&1; then
        exit 0
    fi
    i=\$((i + 1))
    sleep 0.1
done
echo "api-gateway backends failed to start (see /tmp/minnow-bundle-${slug}-*.log)" >&2
exit 1
EOF
    chmod +x "$dir/start-backend.sh"
    write_bundle_scripts "$dir" "$slug" "api-gateway" \
        "https://stable.local:8443/api/health" \
        '-k --resolve stable.local:8443:127.0.0.1 -H "X-API-Key: demo-secret"' \
        "https://stable.local:8443/ (HTTPS; HTTP :8082 redirects)" \
        'echo "  API:   curl -sk --resolve stable.local:8443:127.0.0.1 -H \"X-API-Key: demo-secret\" https://stable.local:8443/api/health"'
    cat > "$dir/README.md" <<EOF
# Minnow ${VERSION} — API Gateway Bundle

A TLS API gateway with SNI virtual hosts, API-key authentication, per-IP
token-bucket rate limiting, response header transforms and a zero-dependency
Python JSON microservice pair (stable and canary).

## Run

Requires Linux x86_64, Python 3 and \`curl\`.

\`\`\`sh
sh start.sh          # starts two backends (:9101, :9102) + gateway
# HTTP :8082 redirects to HTTPS :8443
sh stop.sh           # stops Minnow and both backends
\`\`\`

Example requests:

\`\`\`sh
# HTTPS stable service (requires API key)
curl -sk --resolve stable.local:8443:127.0.0.1 \\
  -H 'X-API-Key: demo-secret' https://stable.local:8443/api/health

# HTTPS canary service (different key + JSON logging)
curl -sk --resolve canary.local:8443:127.0.0.1 \\
  -H 'X-API-Key: canary-secret' https://canary.local:8443/api/health

# Missing API key -> 401 JSON
curl -sk --resolve stable.local:8443:127.0.0.1 https://stable.local:8443/api/health
\`\`\`

Responses include \`X-Gateway-Key\` (the matched API key identity). Edit
\`minnow.conf\` to change keys, rate limits, transform rules, SNI vhosts or
listeners; the bundled certificate is self-signed for local testing.
EOF
    finalize_bundle "$dir" "$name"
}

# --- 4. reverse proxy bundle (HTTP proxy + SSE streaming) --------------------
make_reverse_proxy_bundle() {
    local slug="reverse-proxy"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir; dir=$(init_bundle_dir "$slug")
    cp -a "$ROOT/examples/sse-dashboard/public" "$dir/public"
    cp "$ROOT/examples/sse-dashboard/server.js" "$dir/server.js"
    cat > "$dir/minnow.conf" <<EOF
# Minnow — standalone reverse proxy bundle with live SSE streaming.
# Serves the bundled dashboard UI and proxies /api and /events to the
# bundled Node.js backend on 127.0.0.1:4001.
workers 1
max_connections 1024
admin_listen /tmp/minnow-bundle-${slug}-admin.sock
log_level info
listen 127.0.0.1:8083
root public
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
proxy /api 127.0.0.1:4001
proxy /events 127.0.0.1:4001
EOF
    cat > "$dir/start-backend.sh" <<EOF
#!/bin/sh
set -eu
HERE=\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)
PIDFILE="/tmp/minnow-bundle-${slug}-backend.pid"
LOG="/tmp/minnow-bundle-${slug}-backend.log"
if [ -f "\$PIDFILE" ]; then
    old=\$(cat "\$PIDFILE" 2>/dev/null || true)
    if [ -n "\$old" ] && kill -0 "\$old" 2>/dev/null; then
        exit 0
    fi
    rm -f "\$PIDFILE"
fi
if ! command -v node >/dev/null 2>&1; then
    echo "node not found on PATH (Node.js 18+ required)" >&2
    exit 1
fi
setsid nohup node "\$HERE/server.js" 4001 >"\$LOG" 2>&1 </dev/null &
pid=\$!
echo "\$pid" >"\$PIDFILE"
i=0
while [ "\$i" -lt 80 ]; do
    if curl -fsS --max-time 1 "http://127.0.0.1:4001/api/health" >/dev/null 2>&1; then
        exit 0
    fi
    if ! kill -0 "\$pid" 2>/dev/null; then break; fi
    i=\$((i + 1))
    sleep 0.1
done
echo "reverse-proxy backend failed to start (see \$LOG)" >&2
tail -20 "\$LOG" >&2 || true
kill -TERM -- "-\$pid" 2>/dev/null || kill -TERM "\$pid" 2>/dev/null || true
rm -f "\$PIDFILE"
exit 1
EOF
    chmod +x "$dir/start-backend.sh"
    write_bundle_scripts "$dir" "$slug" "reverse-proxy" \
        "http://127.0.0.1:8083/" "" "http://127.0.0.1:8083/" \
        'echo "  Proxy: /api/* and /events -> Node backend on 127.0.0.1:4001 (SSE streams live)"'
    cat > "$dir/README.md" <<EOF
# Minnow ${VERSION} — Reverse Proxy Bundle

A self-contained reverse-proxy deployment: Minnow serves the bundled dashboard
UI and proxies \`/api\` and \`/events\` to a zero-dependency Node.js backend.
Server-Sent Events are streamed live with backpressure and idle deadlines.

## Requirements

- Linux x86_64 (bundled \`minnow\` binary)
- Node.js 18+ on \`PATH\`
- \`curl\` for readiness checks

## Run

\`\`\`sh
sh start.sh          # starts Node backend :4001 + Minnow :8083
# open http://127.0.0.1:8083/
sh stop.sh           # stops Minnow and the backend
\`\`\`

\`\`\`sh
curl -s http://127.0.0.1:8083/api/health
curl -s http://127.0.0.1:8083/api/state
curl -sN --max-time 2 http://127.0.0.1:8083/events   # live SSE stream
\`\`\`

## Files

| Path | Purpose |
|---|---|
| \`minnow\` | Stripped, fully static Minnow binary (vendored mbedTLS 3.6.5) |
| \`minnow.conf\` | Static UI + reverse-proxy routes for \`/api\` and \`/events\` |
| \`public/\` | Dashboard frontend assets |
| \`server.js\` | Node.js JSON/SSE backend |
| \`start-backend.sh\` | Backend helper invoked by \`start.sh\` |
| \`start.sh\` / \`stop.sh\` | Bundle lifecycle scripts |

Logs live under \`/tmp/minnow-bundle-reverse-proxy*.log\`.
EOF
    finalize_bundle "$dir" "$name"
}

# --- smoke-test a bundle's start/stop lifecycle ------------------------------
assert_port_closed() {
    local port="$1" i=0
    while [ "$i" -lt 30 ]; do
        if ! python3 - "$port" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(0.2)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
        then
            return 0
        fi
        i=$((i + 1)); sleep 0.1
    done
    return 1
}

bundle_was_stopped() {
    local slug="$1"
    if ls /tmp/minnow-bundle-${slug}-*.pid >/dev/null 2>&1; then
        return 1
    fi
    return 0
}

test_static_site_bundle() {
    local slug="static-site"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir="$OUT/bundles/$name"
    CLEANUP_BUNDLES+=("$dir")
    sh "$dir/stop.sh" >/dev/null 2>&1 || true
    sh "$dir/start.sh" >/dev/null
    curl -fsS "http://127.0.0.1:8080/" -o /dev/null
    curl -fsS "http://127.0.0.1:8080/wasm-lab.html" -o /dev/null
    curl -fsS "http://127.0.0.1:8080/assets/mandel.wasm" -o /dev/null
    sh "$dir/stop.sh" >/dev/null
    bundle_was_stopped "$slug" || { echo "static-site left pidfiles"; return 1; }
    assert_port_closed 8080 || { echo "static-site port still open"; return 1; }
    sh "$dir/stop.sh" >/dev/null
    say "Tested bundle static-site: start, static pages, wasm asset, graceful stop"
}

test_web_app_bundle() {
    local slug="web-app"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir="$OUT/bundles/$name"
    CLEANUP_BUNDLES+=("$dir")
    sh "$dir/stop.sh" >/dev/null 2>&1 || true
    sh "$dir/start.sh" >/dev/null
    curl -fsS "http://127.0.0.1:8081/" -o /dev/null
    curl -fsS "http://127.0.0.1:8081/api/health" -o /dev/null
    local body
    body=$(curl -fsS "http://127.0.0.1:8081/api/health")
    printf '%s' "$body" | grep -q 'ok' || { echo "web-app health bad: $body"; return 1; }
    sh "$dir/stop.sh" >/dev/null
    bundle_was_stopped "$slug" || { echo "web-app left pidfiles"; return 1; }
    assert_port_closed 8081 || { echo "web-app port still open"; return 1; }
    assert_port_closed 3999 || { echo "web-app backend still open"; return 1; }
    sh "$dir/stop.sh" >/dev/null
    say "Tested bundle web-app: UI, proxied /api/health, backend lifecycle"
}

test_api_gateway_bundle() {
    local slug="api-gateway"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir="$OUT/bundles/$name"
    CLEANUP_BUNDLES+=("$dir")
    sh "$dir/stop.sh" >/dev/null 2>&1 || true
    sh "$dir/start.sh" >/dev/null
    local code body
    code=$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:8082/")
    [ "$code" = "301" ] || { echo "api-gateway redirect expected 301 got $code"; return 1; }
    body=$(curl -skf --resolve stable.local:8443:127.0.0.1 \
        -H 'X-API-Key: demo-secret' https://stable.local:8443/api/health)
    printf '%s' "$body" | grep -q '"service": "stable"' || {
        echo "api-gateway stable response bad: $body"; return 1; }
    curl -skf --resolve stable.local:8443:127.0.0.1 \
        -D /tmp/minnow-bundle-api-gateway-hdr \
        -H 'X-API-Key: demo-secret' https://stable.local:8443/api/health -o /dev/null
    grep -qi '^X-Gateway-Key: demo' /tmp/minnow-bundle-api-gateway-hdr || {
        echo "api-gateway response header transform missing"; rm -f /tmp/minnow-bundle-api-gateway-hdr; return 1; }
    rm -f /tmp/minnow-bundle-api-gateway-hdr
    body=$(curl -skf --resolve canary.local:8443:127.0.0.1 \
        -H 'X-API-Key: canary-secret' https://canary.local:8443/api/health)
    printf '%s' "$body" | grep -q '"service": "canary"' || {
        echo "api-gateway canary response bad: $body"; return 1; }
    code=$(curl -sk -o /dev/null -w '%{http_code}' \
        --resolve stable.local:8443:127.0.0.1 https://stable.local:8443/api/health)
    [ "$code" = "401" ] || { echo "api-gateway missing key expected 401 got $code"; return 1; }
    sh "$dir/stop.sh" >/dev/null
    bundle_was_stopped "$slug" || { echo "api-gateway left pidfiles"; return 1; }
    assert_port_closed 8443 || { echo "api-gateway TLS port still open"; return 1; }
    assert_port_closed 9101 || { echo "api-gateway stable backend still open"; return 1; }
    assert_port_closed 9102 || { echo "api-gateway canary backend still open"; return 1; }
    sh "$dir/stop.sh" >/dev/null
    say "Tested bundle api-gateway: redirect, SNI vhosts, auth 401, headers, backends"
}

test_reverse_proxy_bundle() {
    local slug="reverse-proxy"
    local name="minnow-${VERSION}-${slug}-${PLATFORM}"
    local dir="$OUT/bundles/$name"
    CLEANUP_BUNDLES+=("$dir")
    sh "$dir/stop.sh" >/dev/null 2>&1 || true
    sh "$dir/start.sh" >/dev/null
    curl -fsS "http://127.0.0.1:8083/" -o /dev/null
    curl -fsS "http://127.0.0.1:8083/api/health" -o /dev/null
    curl -fsS "http://127.0.0.1:8083/api/state" -o /dev/null
    local sse
    sse=$(curl -sN --max-time 2 "http://127.0.0.1:8083/events" 2>/dev/null || true)
    printf '%s' "$sse" | grep -q 'event:' || { echo "reverse-proxy SSE stream missing"; return 1; }
    sh "$dir/stop.sh" >/dev/null
    bundle_was_stopped "$slug" || { echo "reverse-proxy left pidfiles"; return 1; }
    assert_port_closed 8083 || { echo "reverse-proxy port still open"; return 1; }
    assert_port_closed 4001 || { echo "reverse-proxy backend still open"; return 1; }
    sh "$dir/stop.sh" >/dev/null
    say "Tested bundle reverse-proxy: UI, API proxy, live SSE stream, lifecycle"
}

if [ "$SKIP_BUNDLES" != "1" ]; then
    say "Creating example bundles (binary: $MBEDTLS_BIN)"
    make_static_site_bundle
    make_web_app_bundle
    make_api_gateway_bundle
    make_reverse_proxy_bundle
    if [ "$SKIP_SMOKE" != "1" ]; then
        test_static_site_bundle || die "bundle test failed: static-site"
        test_web_app_bundle || die "bundle test failed: web-app"
        test_api_gateway_bundle || die "bundle test failed: api-gateway"
        test_reverse_proxy_bundle || die "bundle test failed: reverse-proxy"
    fi
fi

# --- zip every release subfolder and write release index ---------------------
say "Creating archives"
for name in "${VARIANT_NAMES[@]}"; do
    (cd "$OUT/$PLATFORM" && zip -qr "$OUT/${name}.zip" "$name")
    zip -T "$OUT/${name}.zip" >/dev/null || die "zip check failed: ${name}.zip"
done
if [ "${#BUNDLE_NAMES[@]}" -gt 0 ]; then
    for name in "${BUNDLE_NAMES[@]}"; do
        (cd "$OUT/bundles" && zip -qr "$OUT/${name}.zip" "$name")
        zip -T "$OUT/${name}.zip" >/dev/null || die "zip check failed: ${name}.zip"
    done
fi
(cd "$OUT" && sha256sum *.zip > SHA256SUMS)

{
    echo "# Minnow ${VERSION} releases (${PLATFORM})"
    echo
    echo "Built on $(date -u '+%Y-%m-%d %H:%M UTC') from git $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)."
    echo
    echo "## Binary releases"
    echo
    echo "Each variant folder contains the stripped \`minnow\` binary, \`minnow.conf\` and a variant README:"
    echo
    for name in "${VARIANT_NAMES[@]}"; do echo "- \`$PLATFORM/$name/\`"; done
    echo
    if [ "${#BUNDLE_NAMES[@]}" -gt 0 ]; then
        echo "## Example bundles"
        echo
        echo "Each bundle is self-contained with a README, preconfigured \`minnow.conf\`, bundled \`minnow\`, and \`start.sh\`/\`stop.sh\`:"
        echo
        for name in "${BUNDLE_NAMES[@]}"; do echo "- \`bundles/$name/\`"; done
        echo
    fi
    echo "## Archives"
    echo
    for z in "$OUT"/*.zip; do [ -f "$z" ] && echo "- \`$(basename "$z")\`"; done
    echo
    echo "Verify archive integrity with \`unzip -t <archive>.zip\`; checksums are in \`SHA256SUMS\`."
} > "$OUT/README.md"

say "Release artifacts written to ${OUT}"
ls -1 "$OUT"/*.zip
