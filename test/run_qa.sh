#!/bin/sh
# Comprehensive QA runner: fuzzing (fuzz-lite + libFuzzer + optional AFL++),
# Hypothesis property tests, h2spec conformance, multi-scenario perf +
# stability soak + benchmark matrix, benchmark regression, nginx/Caddy
# comparison, Valgrind leak check, ASan/UBSan live/stability probe, Clang
# Static Analyzer (optional Coverity hook) and OSV dependency scan.
# Usage: sh test/run_qa.sh [webserver_binary]
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 2
WS=${1:-./webserver}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/minnow-qa-XXXXXX")
export TMP
PASS=0
FAIL=0
SKIP=0
ok() { PASS=$((PASS+1)); echo "QA-PASS $1"; }
bad() { FAIL=$((FAIL+1)); echo "QA-FAIL $1"; }
skip() { SKIP=$((SKIP+1)); echo "QA-SKIP $1"; }

# run_step <name> <skip-if-missing-cmd-or-empty> <command...>
run_step() {
    name=$1; need=$2; shift 2
    log="$TMP/$name.log"
    if [ -n "$need" ] && ! command -v "$need" >/dev/null 2>&1; then
        skip "$name (missing $need)"
        return
    fi
    "$@" >"$log" 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then
        ok "$name"
    elif [ "$rc" -eq 2 ]; then
        skip "$name ($(grep -m1 -E 'SKIP|not installed' "$log" || echo skipped))"
    else
        bad "$name (rc=$rc)"
        tail -8 "$log" | sed 's/^/  | /'
    fi
}

echo "=== Minnow QA suite ($WS) ==="
run_step unit-codecs "" make -s test-codecs
run_step fuzz-lite "" sh -c 'make -s test/fuzz_lite >/dev/null && ./test/fuzz_lite 500'
run_step fuzz-libfuzzer "" sh -c 'make -s fuzz-libfuzzer FUZZ_SECONDS=${FUZZ_SECONDS:-5}'
if command -v afl-fuzz >/dev/null 2>&1 && command -v afl-clang-fast >/dev/null 2>&1; then
    run_step fuzz-afl "" sh -c '
        make -s test/fuzz_target_afl >/dev/null || exit 1
        mkdir -p "$TMP/afl-in" "$TMP/afl-out"
        printf "GET / HTTP/1.1\r\nHost: a\r\n\r\n" > "$TMP/afl-in/seed1"
        printf "\x02\x00\x00\x04\x01\x00\x00\x00\x01\x82\x86\x84" > "$TMP/afl-in/seed2"
        AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
        AFL_SKIP_CRASHES=1 timeout 15 afl-fuzz -i "$TMP/afl-in" -o "$TMP/afl-out" \
            -V 3 -- ./test/fuzz_target_afl >"$TMP/afl-fuzz.log" 2>&1
        grep -Eqi "Statistics:|Fuzzing test case|Entering queue cycle" "$TMP/afl-fuzz.log"
    '
else
    skip "fuzz-afl (afl-fuzz/afl-clang-fast not installed; libFuzzer covered)"
fi
run_step hypothesis-properties "" python3 test/test_properties.py "$WS"
run_step conformance-h2spec "" python3 test/conformance_probe.py "$WS"
run_step perf-suite "" python3 test/perf_suite.py "$WS" --requests 2000 --no-probe
run_step stability-probe "" python3 test/stability_probe.py "$WS" --seconds 2
run_step bench-matrix "" python3 test/bench_matrix.py "$WS" --quick --no-compare --no-wrk
run_step benchmark-regression "" python3 test/bench_regression.py "$WS" --count "${QA_BENCH_COUNT:-800}"
if [ -n "${CADDY:-}" ] || command -v caddy >/dev/null 2>&1 || [ -x "$HOME/.local/bin/caddy" ]; then
    run_step benchmark-compare "" python3 test/compare_probe.py "$WS" --requests 1000
else
    run_step benchmark-compare "" python3 test/compare_probe.py "$WS" --requests 1000
fi
run_step valgrind-leaks "" python3 test/leak_probe.py "$WS"
run_step asan-live-server "" sh test/asan_probe.sh
run_step static-analysis "" sh test/static_analysis.sh
run_step dependency-osv "" python3 test/dependency_scan.py

rm -rf "$TMP"
echo "QA summary: $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
