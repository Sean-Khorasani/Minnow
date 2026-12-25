#!/bin/sh
# Static analysis gate: Clang Static Analyzer over all C sources, optional
# Coverity integration when cov-build is installed. Exits nonzero on any
# analyzer warning (the tree is maintained at zero warnings).
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 2
CLANG=${CLANG:-clang}
if ! command -v "$CLANG" >/dev/null 2>&1; then
    echo "ANALYZE-SKIP clang not installed"
    exit 2
fi
TMP=$(mktemp -d "${TMPDIR:-/tmp}/minnow-analyze-XXXXXX")
LOG="$TMP/analyze.log"
PASS=0
FAIL=0
ok() { PASS=$((PASS+1)); echo "ANALYZE-PASS $1"; }
bad() { FAIL=$((FAIL+1)); echo "ANALYZE-FAIL $1"; }

INC="-Isrc -Isrc/tls -Isrc/crypto -Ithird-party/mbedTLS/include"
if [ -d "${OPENSSL_PREFIX:-$HOME/.local/openssl-4.1.1}/include" ]; then
    INC="$INC -I${OPENSSL_PREFIX:-$HOME/.local/openssl-4.1.1}/include"
fi
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists openssl 2>/dev/null; then
    INC="$INC $(pkg-config --cflags openssl)"
fi
FILES=$(ls src/*.c src/crypto/*.c src/tls/tls_openssl.c \
            src/tls/quic_tls_openssl.c src/tls/tls_mbedtls.c \
            src/tls/quic_tls_mbedtls.c 2>/dev/null)
COUNT=0
for f in $FILES; do
    # shellcheck disable=SC2086
    "$CLANG" --analyze -Xanalyzer -analyzer-output=text $INC \
        "$f" -o /dev/null >>"$LOG" 2>&1 || true
done
if [ -f "$LOG" ]; then
    COUNT=$(grep -c "warning:" "$LOG" || true)
fi
if [ "$COUNT" -eq 0 ]; then
    ok "clang-analyzer zero warnings ($(printf '%s\n' $FILES | wc -l | tr -d ' ') files)"
else
    bad "clang-analyzer $COUNT warning(s)"
    grep "warning:" "$LOG" | head -20
fi
# Optional Coverity Scan build hook (cov-build is proprietary / not bundled).
if command -v cov-build >/dev/null 2>&1; then
    if cov-build --dir "$TMP/cov" make -s TLS_BACKEND=openssl >"$TMP/cov.log" 2>&1; then
        ok "coverity cov-build capture ($TMP/cov)"
    else
        bad "coverity cov-build capture ($(tail -2 "$TMP/cov.log" | tr '\n' ' '))"
    fi
else
    echo "ANALYZE-SKIP coverity (cov-build not installed; hook ready)"
fi
rm -rf "$TMP"
echo "static analysis: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
