# Minnow QA & Security Verification

This document records the QA tooling added for the API gateway and the latest
local verification run (WSL2 x86_64, gcc 13, clang 18, valgrind 3.22,
OpenSSL 4.1.1, nginx 1.24.0, Caddy 2.11.9). Commands are reproducible from the
repository root; optional tools are explicitly skipped when absent.

## One-command QA

    make test-qa                 # test/run_qa.sh: all gates below except strict extras
    make test                    # backend-aware integration suite (HTTP/1, H2, H2C, H3, gateway)
    make test-codecs             # standalone unit/codec/gateway suites
    make analyze                 # Clang Static Analyzer + Coverity cov-build hook
    make fuzz                    # deterministic ASan/UBSan fuzz-lite harness
    make fuzz-libfuzzer          # clang libFuzzer target (FUZZ_SECONDS=10)
    make fuzz-afl                # AFL++ target (requires afl-clang-fast)
    make bench                   # size, idle RSS, HTTP/1.1/TLS/QUIC probe
    make perf                    # multi-scenario perf + syscall/CPU profile
    make stability               # abuse/soak/reload/fd/RSS stability probe
    make bench-matrix            # broad scenario matrix, wrk tails, comparison
    make compare                 # Minnow vs nginx vs Caddy via ab
    sh test/install_qa_tools.sh  # install Hypothesis + h2spec into user paths

Latest `TLS_BACKEND=openssl OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1
PATH=/tmp/opencode/AFLplusplus:$PATH sh test/run_qa.sh ./webserver` result
(AFL++ built from source into /tmp; on hosts without AFL++ the runner prints
`QA-SKIP fuzz-afl` and continues):

    QA-PASS unit-codecs
    QA-PASS fuzz-lite
    QA-PASS fuzz-libfuzzer
    QA-PASS fuzz-afl
    QA-PASS hypothesis-properties
    QA-PASS conformance-h2spec
    QA-PASS perf-suite
    QA-PASS stability-probe
    QA-PASS bench-matrix
    QA-PASS benchmark-regression
    QA-PASS benchmark-compare
    QA-PASS valgrind-leaks
    QA-PASS asan-live-server
    QA-PASS static-analysis
    QA-PASS dependency-osv
    QA summary: 15 passed, 0 failed, 0 skipped

## Fuzz testing

- **Fuzz-lite** (`make fuzz` -> `test/fuzz_lite.c`, ASan/UBSan): deterministic
  random + seed mutation over HTTP/1 parser, HPACK, HTTP/2 frames, QPACK,
  HTTP/3, QUIC codecs, QUIC recovery and gateway header/auth/sign/transform
  paths. 8 `FUZZ-PASS` groups:
  `http1-parser`, `hpack`, `http2-frame`, `qpack`, `http3`, `quic`,
  `quic-recovery`, `gateway`.
- **libFuzzer** (`make fuzz-libfuzzer` -> `test/fuzz_target.c`, clang
  `-fsanitize=fuzzer,address,undefined`): persistent target selecting one of
  8 parser/gateway targets per input. Local smoke run:
  `Done 460355 runs in 6 second(s)` / `average_exec_per_sec: 76725`, no crash
  or sanitizer report.
- **AFL++**: `make fuzz-afl` builds `test/fuzz_target_afl` with
  `AFL_USE_ASAN=1 afl-clang-fast -DMF_AFL_DRIVER` (persistent `__AFL_LOOP` +
  stdin driver). `run_qa.sh` runs a 3-second `afl-fuzz` smoke test when
  `afl-fuzz`/`afl-clang-fast` are installed and otherwise emits an explicit
  `QA-SKIP` (no false pass). With AFL++ 4.x built from source locally:
  `QA-PASS fuzz-afl`, 3-second run found 887 corpus items, **27.76% coverage,
  0 crashes, 0 timeouts** (`test/fuzz_target_afl` executed ~5-8 us/input).

## Property-based testing (Hypothesis)

`python3 test/test_properties.py ./webserver` starts a live server and runs
Hypothesis strategies (`MF_PROP_EXAMPLES` overrides examples, default 50):

- percent-encoded filename round-trip serving (`200`, exact body,
  Content-Length, gateway header);
- traversal patterns (`..`, `%2e%2e`, `%2f`, `%5c`, mixed segments) never
  return 5xx or the sentinel file outside docroot;
- random methods/headers/paths produce well-formed HTTP/1 responses with
  matching Content-Length (HEAD has no body);
- HMAC-SHA256 request signing: generated valid signatures pass, target
  tampering and body tampering are rejected with `401 invalid_signature`
  (gateway auth/signing runs before path-error responses so a tampered
  dot-segment target still returns `401` rather than `403`).

Local result: `property probe: 5 passed, 0 failed`.

## HTTP/2 conformance (h2spec)

`python3 test/conformance_probe.py ./webserver` starts an h2c prior-knowledge
listener and runs `h2spec 2.0.0` (`h2spec -h 127.0.0.1 -p 18220 -o 2`):

    CONF-PASS h2spec-http2 145/145 passed (0 skipped, 0 failed)

`MF_H2SPEC_STRICT=1` adds `-S` for strict cases (opt-in; not part of the
reported default run). Conformance fixes from this pass: TE header validation
(only exact `trailers`, no OOB read), closed/half-closed DATA/HEADERS return
`STREAM_CLOSED`, peer GOAWAY keeps the connection alive for in-flight PING
ACKs, and invalid HTTP/2 connection preface on prior-knowledge listeners
terminates the TCP connection without an HTTP/1 response.

## Benchmarking & regression detection

See `BENCHMARKS.md` for the research basis, scenario definitions, matrix
results, worker scaling, wrk tail-latency observations and caveats.

`python3 test/bench_regression.py ./webserver --count 800` runs
`test/bench_probe.py` and compares against `test/bench_baseline.json`:
throughput floor, latency ceiling, binary-size/RSS ceilings, QUIC handshake
success and server liveness. Local result: passing (baseline refreshed for
the final OpenSSL 4.1.1 build).

Latest probe (`make bench` -> `bench_probe.py ./webserver 800`, OpenSSL 4.1.1,
1 worker, 4 Python client threads, 1 KiB file):
binary 422,960 B unstripped / 383,136 B stripped; idle RSS 9,284 KiB (full
TLS/QUIC probe config; plain perf suite 5,592 KiB); HTTP/1.1 17,447 req/s
(18.4 MiB/s); TLS 1.3 17,062 req/s (18.0 MiB/s); QUIC 84.8 ms avg 10/10 OK.

Comprehensive performance suite (`make perf` -> `perf_suite.py ./webserver
--requests 5000`):

| scenario | result |
|---|---:|
| static 1 KiB keep-alive c=1 | 34,045 req/s (0.029 ms) |
| static 1 KiB keep-alive c=20 | 376,563 req/s |
| static 1 KiB keep-alive c=100 / c=200 | 339,132 / 270,927 req/s |
| connection churn c=20 (no keep-alive) | 48,311 req/s |
| medium 64 KiB cached (writev), c=20 | 135,405 req/s (8,462.8 MiB/s) |
| large 1 MiB direct sendfile, c=8 | 10,113 req/s (10,113 MiB/s) |
| 404 / 304 / 206 range, c=20 | 246,678 / 256,168 / 287,562 req/s |
| dynamic gzip, c=20 | 198,629 req/s |
| API gateway auth + response header transform, c=20 | 322,580 req/s |
| API gateway HMAC signing, c=20 | 154,547 req/s |
| server CPU (c20) | ~2-4 us/request (host-noisy) |
| syscalls per 1,000 requests | 1,029 read, 1,000 write, 45 epoll_ctl, 11 openat, 9 fstat, 3 newfstatat, 33 close, 53 epoll_wait (earlier pass: 2,029 read, 2,044 epoll_ctl, 1,011 openat, 2,009 fstat, 382 newfstatat) |
| plain-suite idle / active RSS (1 worker) | 5,592 / 7,340 KiB |

Broad benchmark matrix (`WRK=/path/to/wrk python3 test/bench_matrix.py
./webserver --workers-sweep 1,2,4`, full results in `BENCHMARKS.md`):

| scenario | result |
|---|---:|
| static 1 KiB c=1 / c=20 / c=100 / c=200 | 34,142 / 384,192 / 361,899 / 308,214 req/s |
| churn c=20 | 47,423 req/s |
| 64 KiB cached / 1 MiB sendfile c=20 / c=8 | 129,060 / 8,845 req/s |
| 404 / 304 / 206 range c=20 | 252,186 / 243,191 / 277,829 req/s |
| dynamic gzip / sidecar gzip c=20 | 200,481 / 271,199 req/s |
| gateway auth+xform / signing c=20 | 336,097 / 155,183 req/s |
| TLS 1.3 keep-alive c=20 (`ab` OpenSSL) | 109,497 req/s |
| wrk static / mixed c=20 | 283,402 req/s p99 188 us / 38,165 req/s p99 1,260 us |
| Minnow vs nginx vs Caddy (1 KiB c=20) | 364,940 vs 187,979 (1.94x) vs 118,121 (3.09x) req/s |
| Minnow vs nginx vs Caddy (1 MiB c=8) | 9,353 vs 10,163 (0.92x) vs 8,130 (1.15x) req/s |
| Minnow vs nginx vs Caddy (64 KiB c=20) | 130,730 vs 118,526 (1.10x) vs 65,678 (1.99x) req/s |

Caddy is optional (`CADDY=/path/to/caddy`); if absent the probes print
`COMPARE-SKIP caddy`/`MATRIX-SKIP compare-caddy` and continue.

Stability (`make stability` -> `test/stability_probe.py ./webserver`):
multi-worker live server exercising static/gzip/range/304/HEAD/404, proxy
fast path and timeout, gateway auth/signing/template key changes, slowloris
header timeout, idle keep-alive timeout, slow-body timeout, malformed
requests, abrupt resets during 2 MiB streaming, large range/HEAD, HTTP/1.1
pipelining, admin pause/resume/drain, valid/invalid reload, reload under
active keep-alive (template invalidation), max-connections pressure and a
mixed concurrent soak with mid-soak reload and admin stats/conns. Checks
RSS/fd/PID/thread-free bounds, connection-table cleanup (`conns=0 active=0`),
and sanitizer markers in the server log. Latest normal build: **51 passed,
0 failed**; ASan/UBSan build (`--asan`): **51 passed, 0 failed**.

Performance/stability highlights (one-file-per-commit):
- Fixed `cache_revalidate` seconds-vs-milliseconds bug and trailing-slash
  directory index fast path; eager writes/epoll dedup; parse-before-read;
  O(1) deadline list; hint cache lookup; static template cache; parser
  classifier/bitmask; gateway in-place transforms.
- Pass 3: direct nonblocking `sendfile()` loop for large files (removed
  serialized 16 KiB splice/io_uring chunks): 1 MiB ~916 MiB/s -> ~9-10 GiB/s;
  gateway response template baking for eligible header-set transforms:
  gateway auth+xform 263k -> ~322-336k req/s; one-pass signature header
  extraction + stack canonical buffer: signing ~135k -> ~155k req/s.
- Stability/memory: fixed SHM connection free-list pop/init (was returning
  wrong next slot and leaking counters/slots), process-shared spinlocks for
  connection rows and config publish, worker-thread reload swap with
  template invalidation, active-sites-only Config init/copy (~6.8 MiB saved
  per worker; reload temp via anonymous mmap); Valgrind/ASan soak coverage.

## Memory leak & dynamic analysis

- **Valgrind**: `python3 test/leak_probe.py ./webserver` runs the live server
  under `valgrind --leak-check=full --show-leak-kinds=definite,indirect
  --errors-for-leak-kinds=definite,indirect --error-exitcode=99` with static,
  auth, rate-limit, transform, signed, HEAD, 256 KiB direct-sendfile,
  admin config reload and malformed requests, then checks all per-process
  logs: `7 passed, 0 failed`, `valgrind-no-memory-errors (errors=0)`,
  `valgrind-no-definite-leaks (definite+indirect=0 bytes)`,
  `valgrind-exit-status rc=0`.
- **AddressSanitizer/UBSan**: `sh test/asan_probe.sh` compiles a temporary
  ASan+UBSan server (OpenSSL backend), exercises static/gateway/HEAD/H2C/
  malformed paths with `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`, then
  runs the 2-second ASan stability soak (`--asan`):
  `asan-build`, `asan-server-start`, `asan-server-clean-exit`,
  `asan-no-reports`, `asan-stability-soak` (**5 passed, 0 failed**).

## Static analysis & dependency scanning

- `sh test/static_analysis.sh` runs `clang --analyze
  -Xanalyzer -analyzer-output=text` over 32 source files (including both TLS
  backends and crypto primitives):
  `ANALYZE-PASS clang-analyzer zero warnings (32 files)`.
  Analyzer findings fixed while integrating this gate: mbedTLS
  `cert_compression` check after null validation + dead store; H2 session
  destroy null-slot guard; FastCGI null request guard; admin input `memchr`
  null/zero guard; cache ETag padding removed from hash input; DEFLATE
  `build_huffman` `n < 2` guard; initialized sockaddr storage; H2 stream/TE
  fixes above.
- Coverity: `test/static_analysis.sh` checks for `cov-build` and runs a
  capture when present; not installed locally (`ANALYZE-SKIP coverity`), so
  this is an integration hook rather than a local claim.
- `python3 test/dependency_scan.py` reports vendored mbedTLS 3.6.5, OpenSSL
  4.1.1 and pinned example Python deps, and queries OSV:
  `DEPS-PASS osv-mbedtls ... 0 known advisories`,
  `osv-openssl ... 0 known advisories`,
  `osv-py:fastapi 0.168.3: 0 known advisories`,
  `osv-py:uvicorn 0.58.0: 0 known advisories`,
  `dependency scan: 7 passed, 0 failed`. `--offline` performs local version
  reporting without network access.

## API gateway coverage

- Unit (`test/test_gateway.c`, 6 groups, part of `make test-codecs`):
  SHA-256 + RFC 4231 HMAC vectors, API key auth (header/Bearer/ApiKey/custom
  header/duplicates/invalid), token-bucket rate limiting (burst/refill/backwards
  clock/per-API-key/per-client/site isolation/table eviction), request signing
  (valid/tamper method-target-body/stale/malformed/unknown/duplicates),
  request transforms (set/remove/vars/injection rejection), response transforms
  (set/remove/body replace + Content-Length update/chunked skip/malformed
  header safety).
- End-to-end (`test/gateway_probe.py`, 46 checks, run in `make test`):
  HTTP/1.1 and HTTP/2 prior-knowledge auth, missing/invalid/duplicate keys,
  response body/header transforms, proxy request header set/remove/preserve,
  body preservation, per-API-key/per-IP `429` + Retry-After/rate headers,
  signing missing/valid GET/valid signed POST/tampered body/target/stale/
  unknown/wrong secret/malformed, combined auth+signing+rate, and fail-closed
  config validation (auth/signing key requirement, duplicate key, bad scope,
  bad header name).

## Full backend regression suites

`make test` on all three required backends after the gateway/QA changes:

| backend | result |
|---|---|
| mbedTLS 3.6.5 (default vendored) | `passed: 492  failed: 0` |
| OpenSSL 3.0.13 (system) | `passed: 481  failed: 0` |
| OpenSSL 4.1.1 (non-zlib) | `passed: 548  failed: 0` |
| OpenSSL 4.1.1 (zlib build, earlier pass) | `passed: 558  failed: 0` |

`make test-codecs`: 99 `UNIT-PASS`. `test/gateway_probe.py`: 46/0.
`test/http3_probe.py`: 30/0. `test/ech_probe.py`: 14/0.
Final verification run on this tree: mbedTLS 492/0, OpenSSL 3.0.13 481/0,
OpenSSL 4.1.1 548/0; QA 15/0/0; stability 51/0; Valgrind 7/0; ASan 5/0;
fuzz-lite/gateway/h2spec/static analyzer/OSV all green.
