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
- [x] Performance code carries no new unbounded allocation: slab/pool
      allocators validate sizes/alignment and overflow, aligned calloc
      rejects non-power-of-two alignments, io_uring rings are bounded
      (64 SQEs), async splice completions are reaped by owner pointer with
      deferred connection free and epoll tag isolation (tag 3), and SIMD
      header/URL scanners are runtime CPUID+XCR0 gated with scalar/SSE2
      fallbacks. `test_memory`, `test_uring`, `test_simd` and fuzz-lite cover
      these paths.

## 2. TLS / QUIC Transport Security

- [x] TLS backend details confined to `src/tls/`; backend-neutral API in
      `src/tls_api.h`; no OpenSSL structs leak into protocol code.
- [x] TLS 1.2/1.3 floors, cipher list, ALPN, SNI site selection and strict host
      checks enforced; unknown/mismatched SNI fails closed.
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

## 6. Verification Commands

```sh
make clean && make && sh test/run_tests.sh ./webserver ./webserver.conf
make clean && make TLS_BACKEND=openssl && sh test/run_tests.sh ./webserver ./webserver.conf
make clean && make TLS_BACKEND=openssl OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1 \
    && sh test/run_tests.sh ./webserver ./webserver.conf
make test-codecs
make fuzz
python3 test/bench_probe.py ./webserver
```
