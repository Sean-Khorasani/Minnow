# Minnow Security Audit Checklist (Phase 7)

This checklist records the threat-oriented review completed for the current
tree (Phases 1-7). Re-run the verification commands after changes to parsers,
TLS/QUIC, config handling or request dispatch.

## 1. Input Parsing & Resource Bounds

- [x] HTTP/1.1 request parser bounds header/body sizes (`max_header`,
      `max_body`), rejects malformed request lines/chunk sizes, controls
      duplicate/conflicting framing (`Content-Length` + `Transfer-Encoding`).
- [x] Header list and field validation reject CR/LF/NUL, pseudo-header order
      violations, uppercase HTTP/3 field names, connection-specific fields and
      invalid `TE` values.
- [x] HPACK (`src/hpack.c`) and QPACK (`src/qpack.c`) integer decoders reject
      overflow/truncated varints; Huffman decoder forbids EOS and validates
      padding; dynamic table capacity/entry counts are bounded by settings;
      encoder instructions exceeding advertised capacity fail closed.
- [x] HTTP/2 frame parser enforces frame sizes, stream IDs, padding lengths,
      CONTINUATION state and SETTINGS rules; unit tests cover malformed frames.
- [x] HTTP/3 framing validates QUIC varints, payload lengths, frame placement
      per stream type (control/QPACK/request), SETTINGS duplicates/reserved
      identifiers, stream creation rules and message framing errors.
- [x] QUIC codecs (`src/quic.c`) validate transport parameter duplicates and
      ranges, frame encoding/decoding bounds, stream flow-control limits,
      CONNECTION_CLOSE/ACK range underflow, header CID lengths and Retry token
      integrity; `max_datagram_frame_size` limits DATAGRAM frames.
- [x] All per-connection/stream buffers have explicit caps: QUIC connection
      table 64/worker, H3 streams 64/conn, reassembly/out-of-order/body caps,
      request body 1 MiB, field section 64 KiB, QoS/header limits.
- [x] Fuzz-lite harness (`test/fuzz_lite.c`, `make fuzz`) runs random and
      seed-mutated inputs through HTTP/1, HPACK, HTTP/2, QPACK, HTTP/3, QUIC
      codecs and recovery under ASan/UBSan.
- [x] Performance fast paths keep safety boundaries: cache hinted lookup
      validates cache non-null, hint within the cache entry array, `!orphan`,
      exact path and revalidation deadline; response templates only hit when
      entry/data/path-hash/etag match, keep-alive plaintext GET, no early
      hints, and patch only the 16-byte request ID; eligible gateway
      header-set-only transforms (no remove/body-replace, no rule using
      `$request_id` or rewriting `X-Request-Id`) are baked into the template
      keyed by `api_key_id`; `fake` H3 Conn is excluded from template/mem_body
      paths; write pump has a reentrancy guard and fast-send offset path;
      gateway in-place response rewrite recomputes body source after
      `buffer_reserve` (fuzz-lite caught/fixed a realloc UAF).
- [x] Performance code carries no new unbounded allocation: slab/pool
      allocators validate sizes/alignment and overflow, aligned calloc
      rejects non-power-of-two alignments, standalone io_uring wrapper rings
      are bounded (64 SQEs; unit tested though no longer used in the server
      data plane), large static files stream through a direct nonblocking
      `sendfile()` loop with file offsets bounded by cached stat size, and
      SIMD header/URL scanners are runtime CPUID+XCR0 gated with scalar/SSE2
      fallbacks. `test_memory`, `test_uring`, `test_simd` and fuzz-lite cover
      these paths.
- [x] Runtime control-plane stability: SHM connection table uses a validated
      spinlock-protected LIFO free list (fixed pop returning the head slot;
      initializer covers all 4096 rows) and locked row add/delete/update/
      snapshot paths so multi-worker churn cannot leak counters or alias live
      connections; per-site active/request stats use atomics; connection
      table rows are bounded (4096) and connection cleanup is verified by the
      stability probe (`conns=0 active=0`).
- [x] Config reload safety: reload validates the full file and unchanged
      site/listener/worker/admin policy under a per-worker recursive config
      lock before publishing; admin command thread reads config under the
      lock; the config path/generation pair is published under a SHM spinlock
      and snapshotted atomically by workers; each worker swaps its own config
      in its data thread, re-points live connections to the same site index,
      invalidates response templates, resets per-worker gateway rate tables,
      and copies only the populated `Site` slots. Reload temp Config is an
      anonymous-mmap buffer freed immediately after the swap (no stack
      overflow risk and no retained 6.8 MiB page set); invalid/mutating
      configs fail closed and leave the running config intact.

## 2. TLS / QUIC Transport Security

- [x] TLS backend details confined to `src/tls/`; backend-neutral API in
      `src/tls_api.h`; no OpenSSL structs leak into protocol code.
- [x] TLS 1.2/1.3 floors, cipher list, ALPN, SNI site selection and strict host
      checks enforced; unknown/mismatched SNI fails closed.
- [x] QUIC TLS local transport parameters are owned by the TLS connection
      object for the full handshake lifetime (OpenSSL retains the pointer);
      stack-buffer lifetime bugs and ORIG_DCID mismatches are fixed and
      covered by the QUIC TLS probe.
- [x] RFC 8879 cert compression and ML-KEM/ML-DSA capabilities are probed at
      startup; unsupported directives fail closed (`--tls-features` reports
      capability flags).
- [x] RFC 9001 QUIC TLS 1.3 enforced on QUIC SSL objects; ALPN restricted to
      `h3`; Retry tokens are stateless HMAC-style digests bound to server SCID,
      peer address and timestamp; Retry integrity tag uses RFC 9001 §5.8 keys.
- [x] Initial datagrams <1200 bytes dropped; 3x anti-amplification budget
      enforced; duplicate/off-path packets cannot hijack validated addresses.
- [x] QUIC 1-RTT/Handshake/Initial packet protection uses RFC 9001 nonce/HP
      sampling with unit vectors (A.1-A.5).
- [x] ECH (RFC 9849) loads server key configs only via OpenSSL >=4 APIs; ECH
      configs without private keys or malformed PEM/ECHConfigList fail startup;
      non-ECH clients still work. HPKE roundtrip tests cover X25519/P-256,
      AES-GCM and ChaCha20-Poly1305.
- [x] `tls_early_data 1` requires `quic_listen` and a backend with early-data
      support; unsupported backends fail startup. QUIC 0-RTT read keys are only
      installed after TLS early-secret yield; app data is held until the
      server-side handshake has both app read/write secrets.

## 2b. API Gateway (auth, rate limits, signing, transforms)

- [x] API key validation compares presented secret in constant time against
      every configured key, rejects duplicate/oversized credential headers,
      supports configured header plus `Authorization: Bearer/ApiKey`, returns
      `401` JSON with `WWW-Authenticate: ApiKey`, and fails config startup when
      `api_auth 1` has no keys or duplicate ids/secrets.
- [x] Rate limiting uses bounded (256-entry) per-worker integer milli-token
      buckets with overflow-safe refill/clamping and per-site isolation; scopes
      ip/api_key/client; `429` includes JSON body plus `Retry-After` and
      `X-RateLimit-*`; duplicate scopes rejected. Per-worker (not distributed)
      state is documented as a limitation.
- [x] Request signing (`v1`) validates `X-MF-Key-Id`, decimal
      `X-MF-Timestamp` skew, `v1=<hex>` signature length/hex, canonical
      `METHOD\nTARGET\nTIMESTAMP\nSHA256(body)\nKEY_ID` string and
      HMAC-SHA256 in constant time; duplicate/oversized headers fail closed;
      unknown/stale/tampered requests return 401 JSON. No replay cache within
      skew is documented.
- [x] Request/response transformations validate header names (token subset)
      and control-character-free values at config load and runtime; runtime
      variable expansion rejects CR/LF/NUL injection; set/remove conflicts and
      `response_body_replace` + removing Content-Length are rejected at config
      load; response parser safely ignores malformed upstream header lines;
      body replacement only runs on buffered Content-Length non-chunked
      responses, updates Content-Length and caps growth at 32 MiB.
- [x] Gateway auth/rate/signing runs before path-decoding error responses
      (invalid/tampered targets receive 401/429 rather than probing 403/400).
- [x] Gateway applies consistently to HTTP/1.1, HTTP/2 synthesized requests and
      the HTTP/3 static bridge (auth/rate/sign/transforms; static-only H3
      limitation documented). Gateway errors suppress bodies for HEAD requests.
- [x] Dedicated unit (`test/test_gateway.c`, 6 groups incl. SHA-256/HMAC RFC
      vectors), end-to-end (`test/gateway_probe.py`, 46 checks), fuzz-lite and
      libFuzzer targets cover gateway parsing/decision/transform paths.
- [x] Hardening fixes from static/dynamic analysis: H2 TE validation no longer
      accepts extra codings/OOB reads; closed/half-closed stream errors;
      GOAWAY/PING handling; invalid H2 preface closes without HTTP/1 response;
      null-slot/null-request/admin-input guards; cache ETag no longer hashes
      uninitialized padding; DEFLATE n<2 guard; mbedTLS cert_compression check
      placed after null validation.

## 3. HTTP/3 & WebTransport

- [x] HTTP/3 requires TLS 1.3, sends SETTINGS first on control stream, rejects
      missing/duplicate SETTINGS, duplicate critical uni streams, closed
      critical streams, DATA/HEADERS on control, invalid request pseudo-headers,
      uppercase field names and content-length mismatches.
- [x] QPACK dynamic-table decode handles Required Insert Count/Base validation;
      server advertises table capacity 0 and blocked streams 0, so dynamic
      blocking references fail as decompression errors.
- [x] WebTransport extended CONNECT requires `:protocol webtransport-h3`,
      HTTPS scheme, authority/path and peer `SETTINGS_H3_DATAGRAM=1`; session
      streams require valid client-bidi session IDs; data after
      `WT_CLOSE_SESSION` is rejected; capsule lengths are capped and classic
      binary overflows rejected.
- [x] HTTP Datagram quarter-stream-id parsing rejects truncated/oversized IDs
      and datagrams for ordinary requests; unknown/closed sessions are dropped.
- [x] Fuzz-lite and unit tests cover malformed frames, invalid static indexes,
      out-of-order stream reassembly, blocked/invalid QPACK input and
      malformed HTTP/3 requests causing connection close without crash.

## 4. Request Dispatch, Backends & Process Model

- [x] Path decoding rejects traversal/overlong paths; static file cache is
      bounded and per-site (no cross-vhost cache bleed).
- [x] HTTP/3 static bridge reuses `serve_static`/`send_error` with a fake Conn
      flagged `fake=1` so epoll/deadline structures are untouched; proxy/WS
      routes reply 501 rather than bypassing backend isolation.
- [x] FastCGI/proxy/WebSocket timeouts, connection caps and shutdown cleanup
      covered by existing suite; admin control socket permissions/usage fail
      closed.
- [x] Logs avoid request bodies/secrets; TLS tickets use per-process random
      keys and worker reseed after fork.

## 5. Known Limitations (documented fail-closed / pending)

- [ ] mbedTLS 3.6.5 and OpenSSL <3.5 backends do not support QUIC TLS,
      HTTP/3, 0-RTT or ECH; capability probes report `quic_tls=0`,
      `early_data=0`, `ech=0` and configuration fails closed where applicable.
- [ ] 0-RTT lacks an external anti-replay cache/ticket-age policy; replay
      protection relies on short ticket lifetime and idempotent static
      handling. Do not enable `tls_early_data 1` for non-idempotent routes.
- [ ] WebTransport flow-control capsules are parsed/validated but session
      stream/data caps are not fully enforced; server-initiated WT streams are
      not exposed. Native QUIC DATAGRAM wire interop could not be tested with
      OpenSSL's client (no datagram API); codec/session logic is unit-tested.
- [ ] HTTP/3 does not bridge proxy/FastCGI/WebSocket routes (returns 501).
- [ ] Fuzz-lite is deterministic parser stress, not a coverage-guided fuzzer;
      TLS/HPKE/EVP internals remain the backend's responsibility.
- [ ] mbedTLS QUIC TLS secret-export/record hooks remain unimplemented.

## 5b. QA / Analysis Tooling

- [x] Clang Static Analyzer gate (`test/static_analysis.sh`, `make analyze`):
      zero warnings across 32 C files; `cov-build` Coverity capture hook ready
      when installed (Coverity itself not installed locally).
- [x] Dynamic analysis: Valgrind live-server leak/error probe
      (`test/leak_probe.py`: 0 errors, 0 definite+indirect bytes) and
      ASan/UBSan live-server probe (`test/asan_probe.sh`: 0 reports).
- [x] Fuzzing: deterministic ASan/UBSan fuzz-lite (`make fuzz`, 8 groups),
      clang libFuzzer (`make fuzz-libfuzzer`), AFL++ persistent target
      (`make fuzz-afl`; locally verified with AFL++ 4.x, 3s smoke run 0
      crashes/timeouts, auto-skipped explicitly if AFL++ absent).
- [x] Property-based testing with Hypothesis (`test/test_properties.py`).
- [x] HTTP/2 conformance via h2spec (`test/conformance_probe.py`:
      145/145 passed, 0 failed).
- [x] Final QA run after stability/performance changes: 15 passed, 0 failed,
      0 skipped (OpenSSL 4.1.1, AFL++ on PATH), including perf-suite,
      stability-probe, bench-matrix, fuzz-lite/libFuzzer/AFL++, Hypothesis,
      h2spec, Valgrind, ASan/UBSan live+soak, zero-warning Clang analyzer and
      OSV dependency scan.
- [x] Memory leak / benchmark regression gates: `test/bench_regression.py`
      against `test/bench_baseline.json`; comparison script against nginx and
      optional Caddy (`test/compare_probe.py`); stability probe
      (`test/stability_probe.py`: 51/0 normal and ASan, RSS/fd/PID/conn-table
      bounds, reload under load); Valgrind probe includes large sendfile and
      admin reload (7/0); ASan probe includes the stability soak (5/0); broad
      matrix and multi-server comparison in `test/bench_matrix.py` /
      `BENCHMARKS.md`.
- [x] Dependency vulnerability scanning against OSV
      (`test/dependency_scan.py`: mbedTLS 3.6.5, OpenSSL 4.1.1, pinned example
      Python deps reported 0 known advisories; `--offline` supported).

## 6. Verification Commands

```sh
make clean && make && sh test/run_tests.sh ./minnow ./minnow.conf
make clean && make TLS_BACKEND=openssl && sh test/run_tests.sh ./minnow ./minnow.conf
make clean && make TLS_BACKEND=openssl OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1 \
    && sh test/run_tests.sh ./minnow ./minnow.conf
make test-codecs
make fuzz
make fuzz-libfuzzer
make stability
make bench-matrix
make test-qa
python3 test/bench_probe.py ./minnow
```
