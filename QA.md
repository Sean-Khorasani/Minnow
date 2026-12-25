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
    make compare                 # Minnow vs nginx vs Caddy via ab
    sh test/install_qa_tools.sh  # install Hypothesis + h2spec into user paths

Latest `PATH=/tmp/opencode/AFLplusplus:$PATH sh test/run_qa.sh ./webserver`
result (AFL++ built from source into /tmp for this run; on hosts without
AFL++ the runner prints `QA-SKIP fuzz-afl` and continues):

    QA-PASS unit-codecs
    QA-PASS fuzz-lite
    QA-PASS fuzz-libfuzzer
    QA-PASS fuzz-afl
    QA-PASS hypothesis-properties
    QA-PASS conformance-h2spec
    QA-PASS benchmark-regression
    QA-PASS benchmark-compare
    QA-PASS valgrind-leaks
    QA-PASS asan-live-server
    QA-PASS static-analysis
    QA-PASS dependency-osv
    QA summary: 12 passed, 0 failed, 0 skipped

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

`python3 test/bench_regression.py ./webserver --count 800` runs
`test/bench_probe.py` and compares against `test/bench_baseline.json`:
throughput floor, latency ceiling, binary-size/RSS ceilings, QUIC handshake
success and server liveness. Local result: 7 passed, 0 failed.

Latest probe (OpenSSL 4.1.1, 1 worker, 4 Python client threads, 1 KiB file):

| metric | value |
|---|---|
| binary bytes (unstripped / stripped) | 413,992 / 374,944 |
| single-worker idle RSS | 15,512 KiB |
| HTTP/1.1 keep-alive | 18,995 req/s (20.0 MiB/s) |
| TLS 1.3 keep-alive | 16,384 req/s (17.2 MiB/s) |
| QUIC handshake via openssl s_client | 86.2 ms avg, 10/10 OK |

Comparison (`python3 test/compare_probe.py ./webserver --requests 1000
--concurrency 20`, same 1 KiB file, `ab -k`):

| server | req/s | mean ms | ratio |
|---|---:|---:|---:|
| Minnow | 104,888 | 0.19 | 1.000x |
| nginx 1.24.0 | 129,668 | 0.15 | Minnow 0.809x |
| Caddy 2.11.9 | 52,826 | 0.38 | Minnow 1.986x |

Caddy is optional (`CADDY=/path/to/caddy`); if absent `compare_probe.py`
prints `COMPARE-SKIP caddy` and still compares against nginx.

## Memory leak & dynamic analysis

- **Valgrind**: `python3 test/leak_probe.py ./webserver` runs the live server
  under `valgrind --leak-check=full --show-leak-kinds=definite,indirect
  --errors-for-leak-kinds=definite,indirect --error-exitcode=99` with static,
  auth, rate-limit, transform, signed, HEAD and malformed requests, then
  checks all per-process logs:
  `LEAK-PASS valgrind-no-memory-errors (errors=0)`,
  `LEAK-PASS valgrind-no-definite-leaks (definite+indirect=0 bytes)`,
  `LEAK-PASS valgrind-exit-status rc=0`.
- **AddressSanitizer/UBSan**: `sh test/asan_probe.sh` compiles a temporary
  ASan+UBSan server (OpenSSL backend) and exercises static/gateway/HEAD/H2C/
  malformed paths with `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`:
  `ASAN-PASS asan-build`, `asan-server-start`, `asan-server-clean-exit`,
  `asan-no-reports` (4 passed, 0 failed).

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
| OpenSSL 4.1.1 (zlib build) | `passed: 558  failed: 0` |

`make test-codecs`: 99 `UNIT-PASS`. `test/gateway_probe.py`: 46/0.
`test/http3_probe.py`: 30/0. `test/ech_probe.py`: 14/0.
