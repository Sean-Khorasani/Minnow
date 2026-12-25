# Minnow

**A fast, compact web server for modern protocols and edge workloads.**

Minnow is an event-driven web server written in C11. It combines low-overhead
static file serving with TLS 1.2/1.3, HTTP/2, HTTP/3/QUIC, reverse proxy,
FastCGI, WebSocket and SSE offloading, response compression, an API gateway,
runtime control and zero-downtime configuration reloads — all in a small
single binary with no application framework or runtime dependencies beyond
the C library and the selected TLS implementation.

[Highlights](#highlights) · [Quick Start](#quick-start) · [Configuration](#configuration) · [Operations](#operations) · [Benchmarks](#benchmarks) · [Testing & Quality](#testing-and-quality) · [Examples](#examples) · [Limitations](#limitations-and-scope) · [Documentation](#documentation)

## Highlights

| | |
|---|---|
| **Modern protocols** | HTTP/1.1, HTTP/2 (h2 and h2c), HTTP/3 over QUIC v1, TLS 1.2/1.3, WebSocket (HTTP/1.1 and RFC 8441), SSE streaming, WebTransport |
| **Fast static delivery** | Bounded in-memory cache, direct `sendfile()` streaming, keep-alive response templates, byte ranges, conditional requests, 100-continue and chunked uploads |
| **Compression** | Built-in gzip/DEFLATE with `Accept-Encoding` negotiation, `.br`/`.zst`/`.gz` precompressed sidecars and RFC 9842 dictionary transport (`.dcb`/`.dcz`) |
| **Application offload** | HTTP reverse proxy, FastCGI (PHP-FPM, CGI wrappers), WebSocket frame tunnels and live SSE passthrough |
| **API gateway** | API keys, per-IP/API-key/client token-bucket rate limits, HMAC-SHA256 request signing and request/response transformations |
| **TLS & post-quantum** | mbedTLS 3.6.5 or OpenSSL backends, SNI virtual hosts, ALPN, session tickets, OCSP stapling, ML-KEM groups, ML-DSA dual certificates, ECH and TLS certificate compression |
| **Operations** | Multi-site virtual hosting, runtime stats/connections, pause/drain, live log-level changes, zero-downtime config reloads and graceful shutdown |
| **Built for verification** | Bounded parser, fail-closed configuration, conformance/fuzz/Valgrind/ASan test suites and documented benchmark and security reviews |

## Quick Start

### Requirements

- Linux (epoll, nonblocking sockets, `sendfile`)
- A C11 compiler (`gcc` or `clang`) and `make`
- Optional for tests and demos: Python 3, Node.js, OpenSSL CLI

### Build

```sh
# Default: statically linked, vendored mbedTLS 3.6.5
make

# OpenSSL backend (system libssl/libcrypto)
make TLS_BACKEND=openssl

# OpenSSL from a custom prefix (adds include/library paths and RUNPATH)
make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl
```

`./minnow --tls-features` prints the selected backend and capability flags:

```text
backend=OpenSSL cert_compression_zlib=0 mldsa=1 quic_tls=1 early_data=1 ech=1
```

### Run

`./minnow` reads `./minnow.conf` when present, or accepts a config path:

```sh
./minnow
./minnow /etc/minnow/minnow.conf
```

Command-line options:

| Option | Description |
|---|---|
| `-h`, `--help` | Show the full command-line and control-command reference |
| `-V`, `-v`, `--version` | Print the Minnow version and selected TLS library |
| `-c`, `--config <file>` | Use an explicit configuration file |
| `-a`, `--admin <socket>` | Target a specific admin socket for control commands |
| `--tls-features` | Print TLS backend capability flags and exit |
| `--` | End option processing |

A minimal configuration:

```nginx
workers 2
listen 0.0.0.0:8080
root /var/www/site
index index.html
```

Startup output goes to stderr and reports the listeners and admin socket:

```text
listening on 0.0.0.0:8080 (tls=0)
admin control socket: /tmp/mfws-admin-1000.sock
```

### Common Make Targets

| Target | Description |
|---|---|
| `make` | Build `./minnow` with the vendored mbedTLS backend |
| `make test` | Full integration test suite |
| `make test-codecs` | Standalone codec, allocator, SIMD and gateway unit tests |
| `make test-pq` / `make test-dsa` | ML-KEM / ML-DSA known-answer tests |
| `make fuzz`, `make fuzz-libfuzzer` | Sanitizer fuzz harnesses |
| `make analyze` | Clang Static Analyzer (and optional Coverity hook) |
| `make stability` | Abuse, soak, reload and resource-stability probe |
| `make bench` | Size, idle RSS, HTTP/1.1, TLS and QUIC handshake probe |
| `make perf` | Multi-scenario performance suite with syscall profile |
| `make bench-matrix` | Broad benchmark matrix with wrk tails and nginx/Caddy comparison |
| `make compare` | Quick nginx/Caddy static comparison |
| `make release` | Build, strip, smoke-test and zip release variants and example bundles |
| `make test-qa` | Full QA gate suite |
| `make clean` | Remove build and test artifacts |

> When testing an OpenSSL build, pass the same `TLS_BACKEND` (and
> `OPENSSL_PREFIX`, if used) to `make test` so the target is tested against
> the selected backend.

## Configuration

Configuration is a line-oriented text file. `#` starts a comment. Global
directives set defaults; `server { }` blocks are independent virtual hosts
inheriting those defaults:

```nginx
workers 2
max_connections 1024
admin_listen /run/minnow-admin.sock

server {
    listen 0.0.0.0:8080
    server_name example.com
    root /var/www/example
    index index.html
}
```

Rules and conventions:

- One level of `server { }` blocks is supported (no nesting). A flat file
  without blocks is one implicit site.
- Relative paths in `root`, `tls_*`, `tls_crl`, `tls_ocsp_staple` and `tls_ech_*`
  resolve against the config file’s directory.
- Invalid configs and conflicting directives fail closed at startup with
  `path:line` errors.
- `max_connections` is per worker. Each worker process has its own static cache
  and gateway rate-limit table.

### Listeners and virtual hosts

| Directive | Description |
|---|---|
| `workers <n>` | Worker processes to fork (default `1`) |
| `max_connections <n>` | Per-worker connection limit (default `1024`) |
| `admin_listen <path>\|none` | Runtime control Unix socket; enabled by default at `/tmp/mfws-admin-<uid>.sock` |
| `listen <addr:port>` | Plaintext HTTP listener (repeatable per site) |
| `tls_listen <addr:port>` | HTTPS listener; requires `tls_cert` and `tls_key` in the same scope |
| `quic_listen <addr:port>` | HTTP/3 over UDP listener; requires TLS material and a QUIC-capable backend |
| `server_name <name>` | Exact or `*.example` wildcard virtual-host name (repeatable) |
| `default_server` | Marks the default site for a listener |
| `strict_host 1` | Return `421 Misdirected Request` when `Host` matches no site name |
| `root <dir>`, `index <file>` | Document root and directory index |
| `header_timeout <s>`, `backend_timeout <s>` | Header and backend deadlines |
| `max_header <size>`, `max_body <size>` | Request limits (defaults `16k` / `1m`; `k`/`m` suffixes accepted) |

Multi-site routing prefers an exact `server_name`, then a single-label
wildcard, then `default_server`, then the first site on the listener.

### Static files, caching and request handling

| Directive | Description |
|---|---|
| `cache_size <size>` | Per-worker cache byte budget (default `8m`) |
| `cache_file_max <size>` | Largest file cached in memory; larger files stream via `sendfile()` (default `128k`) |
| `cache_entries <n>` | Maximum cached entries (default `512`) |
| `cache_revalidate <seconds>` | Entry freshness interval in seconds (default `1`; `0` serves cached entries until eviction unless a client requests revalidation) |
| `cache_max_age <seconds>` | Emits `Cache-Control: public, max-age=...` when non-zero |

Static responses include strong `ETag` and `Last-Modified` validators. Minnow
supports:

- `HEAD`, RFC 9110 conditional requests (`If-Match`, `If-None-Match`,
  `If-Modified-Since`, `If-Unmodified-Since`), `412`/`304`, strong/weak
  validator rules and `If-Range`;
- single, suffix, open-ended and multipart byte ranges with `206`/`416` and
  `Content-Range`, streaming large-file slices without buffering the file;
- `Expect: 100-continue`, chunked request bodies with trailer validation,
  request-smuggling rejection (`Transfer-Encoding` + `Content-Length`,
  malformed chunk framing, forbidden trailers);
- client cache overrides: `Cache-Control: no-cache`, `max-age=0`, `no-store`
  and `Pragma: no-cache` force disk revalidation even when `cache_revalidate 0`;
- `early-hints 1` (global or per site), repeatable `early_hint "<Link header>"`
  values and `redirect <url>` for `301` HTTP→HTTPS moves.

```nginx
early-hints 1
early_hint "</style.css>; rel=preload; as=style"
redirect https://example.com/
```

### Compression and precompressed assets

| Directive | Description |
|---|---|
| `gzip <0\|1>` | Enable dynamic gzip for eligible responses (default `1`) |
| `gzip_level <1..9>` | Deflate effort (default `6`) |
| `gzip_min_size <size>`, `gzip_max_size <size>` | Compression size window (defaults `256` / `4m`) |
| `gzip_types <mime ...>` | Space-separated MIME types eligible for gzip |
| `precompressed <0\|1>` (alias `gzip_static`) | Serve `.br`, `.zst` and `.gz` sidecars (default `1`) |
| `prefer_precompressed <0\|1>` | Prefer a `.gz` sidecar over dynamic gzip (default `1`) |
| `use_as_dictionary <url> <glob> [id]` | RFC 9842 dictionary rule (up to 4 per site) |

- Minnow includes its own DEFLATE/zlib/gzip implementation; no external
  compression library is linked for gzip.
- `Accept-Encoding` is negotiated with `q` weights, wildcard/`identity`
  handling and `406` when no acceptable representation exists.
- Encoded responses get distinct variant ETags and `Vary: Accept-Encoding`;
  byte ranges always apply to identity bytes.
- Sidecars are optional files placed next to the original (for example
  `app.js.gz`, `app.js.br`, `app.js.zst`) and served with the original MIME
  type; large sidecars stream from disk. Generate them ahead of time with
  standard tools (`gzip`, `brotli`, `zstd`).
- Fully buffered proxy and FastCGI responses are compressed under the same
  rules; streaming SSE and WebSocket traffic is never buffered or compressed.
- RFC 9842 Compression Dictionary Transport is supported with precomputed
  `.dcb` and `.dcz` sidecars, `Use-As-Dictionary`, `Link`/`Vary`, strict
  `Available-Dictionary`/`Dictionary-ID` validation and dictionary-qualified
  variant ETags. A delta is served only when the rule matches, the client
  accepts the coding, and the advertised dictionary hash (and optional ID)
  matches the sidecar header. See `examples/dict_delta_demo/make_sidecars.py`.

### TLS, HTTP/2, HTTP/3 and ECH

| Directive | Description |
|---|---|
| `tls_cert <file>`, `tls_key <file>` | Certificate chain and private key (PEM or DER) |
| `tls_min_version <1.2\|1.3>` | Minimum protocol version |
| `tls_alpn <list>` | ALPN protocols: `http/1.1` or `h2,http/1.1` |
| `tls_tickets <0\|1>` | Session tickets/resumption (default `1`) |
| `tls_crl <file>` | CRL loaded into the verify store |
| `tls_ocsp_staple <der>` | Static DER OCSP response (OpenSSL backend) |
| `tls_cert_compression <0\|1>` | RFC 8879 zlib certificate compression (OpenSSL ≥ 4.0 built with zlib) |
| `tls_cert_pq`, `tls_key_pq` | Optional ML-DSA dual-certificate pair (OpenSSL ≥ 3.5) |
| `tls_ech_config`, `tls_ech_key` | Server-side ECH config and private key (OpenSSL ≥ 4.0) |
| `http2 <0\|1>` | Enable HTTP/2 on the site (default `0`) |
| `http2_max_streams <1..8192>` | Peer concurrent stream limit |
| `http2_max_header_list <size>` | Decoded header-list limit |
| `http2_prior_knowledge <0\|1>` | Cleartext h2c prior-knowledge preface (requires `http2 1`) |
| `quic_listen`, `quic_idle_timeout <1..600>` | HTTP/3 listener and idle timeout (default `30` s) |
| `tls_early_data <0\|1>` | QUIC 0-RTT early data (requires `quic_listen`; no anti-replay cache) |

Example TLS + HTTP/2 + HTTP/3 site:

```nginx
server {
    listen 127.0.0.1:8080
    tls_listen 127.0.0.1:8443
    quic_listen 127.0.0.1:8443
    server_name example.local
    root /var/www/example
    tls_cert certs/server.crt
    tls_key certs/server.key
    http2 1
    tls_alpn h2,http/1.1
}
```

**TLS profile:** TLS 1.3 uses AES-256-GCM-SHA384, AES-128-GCM-SHA256 and
ChaCha20-Poly1305-SHA256. TLS 1.2 uses ECDHE-ECDSA/RSA with those AEAD suites
(no CBC, static RSA or DHE). Supported groups include `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`/`512`/`1024` where the
backend supports them, plus classical `X25519`, `P-256` and `P-384`.

| Backend | ML-KEM groups | ML-DSA auth | OCSP stapling | QUIC/HTTP/3 | ECH |
|---|---|---|---|---|---|
| mbedTLS 3.6.5 (vendored) | yes | no | no | no | no |
| OpenSSL 3.0.13 | no | no | yes | no | no |
| OpenSSL ≥ 3.5 (tested 4.1.1) | yes | yes | yes | yes | OpenSSL ≥ 4 |

Unsupported directives fail closed with line-numbered configuration errors.

**HTTP/2** is available over TLS ALPN `h2` and cleartext h2c (prior knowledge
or `Upgrade: h2c`). It supports HPACK, multiplexed streams with flow control,
RFC 8441 WebSocket Extended CONNECT, RFC 9218 urgency ordering, Rapid Reset
protection and static/proxy/FastCGI/SSE dispatch. Server push is intentionally
not implemented.

**HTTP/3** provides QUIC v1 with Retry, anti-amplification, loss recovery and
CUBIC, QPACK, HTTP/3 static responses (GET/HEAD/Range/conditional/errors),
QUIC DATAGRAM and WebTransport draft-17 sessions. Proxy/FastCGI/WebSocket
routes return `501` over HTTP/3.

**Post-quantum and ECH:** ML-KEM hybrid/raw key exchange and ML-DSA dual
certificates are enabled by backend capability. ECH uses both
`tls_ech_config` and `tls_ech_key` (malformed material fails startup);
non-ECH clients continue normally. Inspect the linked build with
`./minnow --tls-features`.

### Reverse proxy, FastCGI, SSE and WebSockets

Routes use longest-prefix matching:

```nginx
proxy   /node 127.0.0.1:3000
fastcgi /php  127.0.0.1:9000 /srv/app/index.php
ws      /ws   127.0.0.1:4000
```

- **`proxy`** forwards HTTP/1.1 requests (including POST bodies and trailers)
  with `X-Forwarded-For`, `X-Forwarded-For-Server`, `X-Real-IP` and rewritten
  `Host`/`X-Forwarded-Host`.
- **`fastcgi`** emits standard CGI-style parameters (`REQUEST_METHOD`,
  `REQUEST_URI`, `QUERY_STRING`, `SCRIPT_NAME`, `SCRIPT_FILENAME`,
  `CONTENT_TYPE`, `CONTENT_LENGTH`, `REMOTE_ADDR`, `SERVER_PORT`).
- **SSE** responses (`Content-Type: text/event-stream`) are de-chunked and
  streamed live with backpressure; the backend timeout is an idle deadline so
  long-lived generations are not cut off.
- **`ws`** validates RFC 6455 upgrades, computes `Sec-WebSocket-Accept`, sends
  `MFWS/1 <target> <client-ip>\n` to the backend and tunnels raw frames after
  the backend confirms. Established tunnels have no idle deadline; the backend
  owns framing, ping/pong and subprotocols.

Backend addresses are literal IPs (no DNS resolution).

### API gateway

Gateway directives are configured per `server { }` block:

```nginx
api_auth 1
api_key client-one secret-one
api_key_header X-API-Key          # default; Authorization: Bearer/ApiKey also accepted
rate_limit 100 60 ip              # up to 3 rules: ip | api_key | client
rate_limit 1000 60 api_key
request_signing 1
signing_key signer1 sign-secret
signing_max_skew 300
request_header_remove X-API-Key
request_header_set X-Gateway-Key $api_key_id
response_header_set X-Gateway-Key $api_key_id
response_body_replace hello world
```

Processing order: API key auth → rate limits → request signature validation →
request header transforms → route/static dispatch → response transforms.

- **API keys:** constant-time secret comparison across all keys; missing,
  invalid, duplicate or oversized credentials return `401` JSON with
  `WWW-Authenticate: ApiKey`. The matched identity is `$api_key_id`.
- **Rate limits:** integer milli-token buckets per worker process (capacity
  `limit`, refill `limit` per `window` seconds, 256-entry bounded table).
  Denials return `429` JSON with `Retry-After`, `X-RateLimit-Limit` and
  `X-RateLimit-Remaining: 0`.
- **Request signing (v1):** requires `X-MF-Key-Id`, `X-MF-Timestamp` (Unix
  seconds) and `X-MF-Signature: v1=<64 lowercase hex>`. Canonical string:

  ```text
  METHOD + "\n" + TARGET + "\n" + TIMESTAMP + "\n" +
  lowercase_hex(SHA-256(body)) + "\n" + KEY_ID
  ```

  Signature = `HMAC-SHA256(signing_key.secret, canonical_string)`.
  Timestamps outside `signing_max_skew` fail with `stale_timestamp`.
- **Transform variables:** `$api_key_id`, `$client_ip`, `$request_id`,
  `$method`, `$path` (and `${...}` forms). CR/LF/NUL injection is rejected.
  `response_body_replace` updates `Content-Length` on buffered responses
  (bounded at 32 MiB; chunked/SSE streams are not body-rewritten).

### Logging

`log_level` (`silent|error|warn|info|debug`) and `log_format`
(`common|json`) can be set globally or per `server { }` block. Request logging
emits one line per completed request unless suppressed by `log_level`; request
IDs are 16 hex characters (a client `X-Request-Id` up to 16 characters is
echoed).

```text
127.0.0.1 [24/Dec/2026:12:00:00 -0700] "GET / HTTP/1.1" 200 4375 "https://example.test/" "curl/8.5.0" req_id=3f2a9c01
{"ts":"[24/Dec/2026:12:00:00 -0700]","level":"info","req_id":"3f2a9c01","client":"127.0.0.1","method":"GET","target":"/","proto":"HTTP/1.1","status":200,"bytes":4375,"referer":"https://example.test/","ua":"curl/8.5.0"}
```

The `common` layout is
`client [local-time offset] "METHOD target proto" status bytes "referer" "user-agent" req_id=<id>`.
Absent headers are logged as `""`; quoted fields are escaped and bounded so
headers cannot forge log lines.

## Operations

### Runtime control

Runtime control is enabled by default through a mode-0600 Unix socket
(`/tmp/mfws-admin-<uid>.sock`) and a shared-memory control block. Configure it
globally:

```nginx
admin_listen /run/minnow-admin.sock   # custom path
admin_listen none                     # disable runtime control
```

The server binary is also the CLI client:

```sh
./minnow ping
./minnow list
./minnow status example.com
./minnow stats
./minnow conns
./minnow pause example.com     # new requests get 503 + Retry-After
./minnow resume example.com    # alias: enable
./minnow drain example.com     # drain state (new requests get 503)
./minnow undrain example.com
./minnow log_level debug       # silent|error|warn|info|debug
./minnow log_format json       # common|json
./minnow reload [path]
./minnow quit                  # graceful shutdown
```

Socket selection: `--admin <path>` (or `-a`) overrides `MFWS_ADMIN`, which
overrides the default socket path. When `admin_listen` is customized, pass the
same path to CLI commands.

Pause/drain affects new requests while established keep-alive connections,
cached responses and WebSocket tunnels survive. Runtime `log_level` and
`log_format` overrides take precedence over config (including reloaded config)
until restart.

### Zero-downtime configuration reload

```sh
./minnow reload
./minnow --admin /run/minnow-admin.sock reload /etc/minnow/minnow.conf
```

Each worker validates and applies the new config in its event loop without
dropping connections. Response templates are invalidated and gateway rate
tables are reset so new policy takes effect immediately on existing keep-alive
connections.

Reload keeps the site count, listener set, TLS/cache policy, timing limits and
global worker/connection limits unchanged; these require a restart. Other
per-site settings (`root`, `index`, `server_name`, `strict_host`, routes,
HTTP/2 settings, early hints, redirects and logging) can be changed live.

### Production notes

- Each worker owns its own cache and gateway rate-limit state; choose `workers`
  for available CPU cores and capacity, and use a shared cache/rate-limit layer
  externally if strict cross-worker limits are required.
- Keep `log_level` at `info` or lower in hot paths; use a reverse proxy or log
  collector for long-term retention.
- `admin_listen` should point to a protected runtime directory owned by the
  service account.
- Send `SIGTERM` or use `./minnow quit` for graceful shutdown.

## Benchmarks

Representative results from a WSL2 x86_64 loopback host (Intel Core i9-12900K
class, 16 logical CPUs, OpenSSL 4.1.1 build, one worker unless noted,
logging disabled on all compared servers). Full methodology, scenario matrix,
worker-scaling data and limitations are in [`BENCHMARKS.md`](BENCHMARKS.md).

| Scenario | Minnow | nginx 1.24.0 | Caddy 2.11.9 |
|---|---:|---:|---:|
| Static 1 KiB keep-alive, c=20 | 364,940 req/s | 187,979 req/s (Minnow 1.94x) | 118,121 req/s (Minnow 3.09x) |
| Static 1 KiB keep-alive, c=100 | 364,807 req/s | 221,383 req/s (1.65x) | 148,723 req/s (2.45x) |
| 64 KiB cached, c=20 | 130,730 req/s | 118,526 req/s (1.10x) | 65,678 req/s (1.99x) |
| 1 MiB streamed, c=8 | 9,353 req/s | 10,163 req/s (0.92x) | 8,130 req/s (1.15x) |
| Connection churn, c=20 | 48,583 req/s | 48,984 req/s (0.99x) | 43,975 req/s (1.10x) |

Additional Minnow measurements:

| Scenario | Result |
|---|---:|
| API gateway auth + response transform, c=20 | 336,097 req/s |
| API gateway HMAC signing, c=20 | 155,183 req/s |
| TLS 1.3 keep-alive, c=20 (`ab` OpenSSL client) | 109,497 req/s |
| 404 / 304 / 206 range, c=20 | 252,186 / 243,191 / 277,829 req/s |
| Dynamic gzip / gzip sidecar, c=20 | 200,481 / 271,199 req/s |
| wrk closed-loop, static 1 KiB c=20 | 283,402 req/s; p50 36 µs, p99 188 µs |
| Binary size (unstripped / stripped) | 431,360 B / 391,328 B |
| Idle RSS (full TLS/QUIC probe config) | 9,268 KiB |

`wrk` and `ab` are closed-loop load generators; tail numbers are observed
percentiles, not coordinated-omission-corrected latency. Results vary with
host load, kernel and client tooling.

## Releases and Example Bundles

`make release` (or `scripts/build_releases.sh`) builds every release available
on the current host, strips each binary, runs a live HTTP/HTTPS/HTTP2/admin
smoke test, creates self-contained example bundles and writes zip archives:

```text
release/
├── linux-x86_64/
│   ├── minnow-0.1-linux-x86_64-mbedtls-3.6.5-static/
│   │   ├── minnow        # stripped, fully static executable
│   │   ├── minnow.conf
│   │   ├── README.md
│   │   └── SHA256SUMS
│   ├── minnow-0.1-linux-x86_64-openssl-3.0.13-dynamic/
│   ├── minnow-0.1-linux-x86_64-openssl-4.1.1-dynamic/
│   └── minnow-0.1-linux-x86_64-openssl-4.1.1-zlib-dynamic/
├── bundles/
│   ├── minnow-0.1-static-site-linux-x86_64/
│   ├── minnow-0.1-web-app-linux-x86_64/
│   ├── minnow-0.1-api-gateway-linux-x86_64/
│   └── minnow-0.1-reverse-proxy-linux-x86_64/
├── *.zip                  # one archive per variant and per bundle
├── SHA256SUMS
└── README.md
```

- The mbedTLS variant is a fully static ELF executable with no shared-library
  dependencies; OpenSSL variants use the system or installed OpenSSL shared
  libraries discovered on the host.
- Each example bundle includes its own `minnow` binary, preconfigured
  `minnow.conf`, `start.sh`, `stop.sh`, README and required application files.
- The example bundles cover a **static website**, a **web app** (React UI +
  Node.js backend), an **API gateway** (TLS SNI + API keys/rate limits/header
  transforms) and a **reverse proxy** with live SSE streaming.
- Set `RELEASE_DIR=/path`, `EXTRA_OPENSSL_PREFIXES="/opt/ssl ..."`, `JOBS=N`,
  `SKIP_BUNDLES=1` or `SKIP_SMOKE=1` to customize a release build.

## Testing and Quality

```sh
make test                 # integration suite (HTTP/1, H2, H2C, H3, gateway, TLS)
make test-codecs          # codec, allocator, SIMD and gateway unit suites
make test-qa              # full QA gate suite
make stability            # soak/abuse/reload/resource-stability probe
make fuzz                 # ASan/UBSan fuzz-lite harness
make fuzz-libfuzzer       # clang libFuzzer target
make analyze              # Clang Static Analyzer
```

Latest local verification summary:

| Check | Result |
|---|---|
| Integration suite, mbedTLS 3.6.5 | 498 passed, 0 failed |
| Integration suite, OpenSSL 3.0.13 | 487 passed, 0 failed |
| Integration suite, OpenSSL 4.1.1 | 554 passed, 0 failed |
| `make test-codecs` | 99 unit checks passed |
| HTTP/2 conformance (`h2spec`) | 145/145 passed |
| Full QA suite (`make test-qa`) | 15 passed, 0 failed, 0 skipped |
| Stability probe (`make stability`) | 51 passed, 0 failed |
| Valgrind leak/error probe | 7 passed, 0 failed |
| ASan/UBSan live + soak probe | 5 passed, 0 failed |
| Clang Static Analyzer | 0 warnings across 32 files |

The QA suite covers fuzz-lite, libFuzzer, optional AFL++, Hypothesis property
tests, h2spec conformance, performance and stability probes, benchmark
regression and comparison, Valgrind, ASan/UBSan, Clang Static Analyzer and
OSV dependency checks. See [`QA.md`](QA.md) and
[`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) for details and reproduction steps.

## Architecture

- One level-triggered `epoll` loop per worker process; each worker binds its
  own listener with `SO_REUSEPORT` (with `EPOLLEXCLUSIVE` where available).
- Request parsing is incremental with bounded header/body buffers; pipelined
  requests are served on the same connection.
- Static responses use a bounded LRU cache per worker: small files stay in
  memory, large files stream directly with nonblocking `sendfile()`.
- Backends are nonblocking state machines driven by the same event loop;
  connection deadlines use a sorted timer list as the `epoll_wait` timeout.
- HTTP/2 (`src/http2.c`, `src/hpack.c`) and HTTP/3/QUIC
  (`src/quic.c`, `src/qpack.c`, `src/http3.c`) share the same dispatch,
  caching, compression and gateway layers.
- TLS backends live behind `src/tls_api.h` (`src/tls/`); protocol code does
  not depend on OpenSSL or mbedTLS types.
- Header-end and URL scanning use runtime-dispatched SIMD (`src/simd.c`):
  AVX-512 when CPUID/XCR0 allow, then AVX2, SSE2 and scalar fallbacks.

Source layout:

```text
src/            event loop, HTTP/1.1, HTTP/2, HTTP/3, QUIC, cache, gateway
src/tls/        mbedTLS and OpenSSL backend adapters
src/crypto/     ML-KEM, ML-DSA and Keccak primitives
static/         default document root
examples/       runnable demos and sample applications
test/           integration, conformance, fuzz, soak and benchmark suites
```

## Examples

Fourteen runnable examples live under [`examples/`](examples/README.md), each
with its own README and start scripts.

| Port | Example | Shows |
|---:|---|---|
| 8080 | `examples/webui/` | React UI + Node backend, SSE streaming chat |
| 8081 | `examples/php-guestbook/` | PHP-FPM over FastCGI |
| 8082 | `examples/cgi-retro/` | CGI/1.1 via `fcgiwrap` |
| 8083 | `examples/ws-chat/` | WebSocket frame tunnel with a raw backend |
| 8084 | `examples/sse-dashboard/` | Live SSE dashboard |
| 8085 | `examples/static-gallery/` | Static caching, Canvas/WebGL/Wasm/PWA showcase |
| 8086 | `examples/fastapi-inventory/` | FastAPI/Uvicorn + SQLite behind reverse proxy |
| 8087 | `examples/sinatra-linkloom/` | Ruby Sinatra + SQLite behind reverse proxy |
| 8092 | `examples/zero_downtime_reload/` | Live config reload without dropped requests |
| 8094, 8444 | `examples/tls_pq_demo/` | TLS/SNI, HTTP→HTTPS redirect, ML-KEM/ML-DSA showcase |
| 8095, 8445 | `examples/microservices_gateway/` | TLS API gateway with SNI vhosts and live reload |
| 8096, 8446 | `examples/http2_demo/` | h2c + TLS ALPN HTTP/2, gzip and precompressed assets |
| 8098 | `examples/dict_delta_demo/` | RFC 9842 dictionary-compressed JS bundle delta |
| — | `examples/all-in-one/` | All sample front doors in one config |

See [`examples/README.md`](examples/README.md) for setup details and the
`tls_pq_demo`, `tls_demo`, `dict_delta_demo` and `http2_demo` probe scripts.

## Limitations and Scope

- Linux is the primary platform; request bodies are bounded by `max_body` and
  buffered before dispatch (no streaming upload relay). One upstream connection
  is used per proxied request; backend addresses are literal IPs without DNS
  resolution.
- HTTP/3 serves static routes over the static bridge; proxy, FastCGI and
  WebSocket routes return `501`. QPACK encoding is literal-only while the
  decoder supports the full dynamic table. WebTransport follows draft-17;
  native QUIC DATAGRAM client interop is codec-tested. 0-RTT has no anti-replay
  cache and should be enabled only for idempotent/static traffic.
- HTTP/2 server push is not implemented. HTTP/2 priority uses dispatch-order
  urgency (RFC 9218).
- Dynamic compression is gzip only; Brotli/Zstandard/dictionary responses are
  served from precomputed `.br`/`.zst`/`.dcb`/`.dcz` sidecars. Dictionary
  transport validates the embedded dictionary hash and optional ID before
  serving a delta.
- API gateway rate limits are per worker process (256-entry bounded table) and
  reset on restart; request signing has no replay cache within the skew window.
  Secrets are plaintext in the config file and are never logged.
- TLS 1.2/1.3 suites and groups are fixed for predictable security. mbedTLS
  supports ML-KEM key exchange but not ML-DSA, OCSP stapling, QUIC/HTTP3,
  ECH or server certificate compression. ECH requires OpenSSL ≥ 4.0;
  certificate compression requires OpenSSL ≥ 4.0 built with zlib.
  `tls_crl` is parsed into the verify store, but client-certificate (mTLS)
  enforcement is not implemented yet. SLH-DSA is not implemented.
- `tls_early_data` requires `quic_listen`; `tls_sct` is rejected as
  unsupported.
- WebSocket support is an opaque frame tunnel: extensions, subprotocol
  negotiation and frame validation belong to the backend application.

## Documentation

- [`BENCHMARKS.md`](BENCHMARKS.md) — benchmarking methodology, scenario matrix,
  worker scaling, tail latency and comparison results
- [`QA.md`](QA.md) — QA and conformance verification evidence
- [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) — security review and verification
  checklist
- [`examples/README.md`](examples/README.md) — sample applications and demos
- [`minnow.conf`](minnow.conf) — annotated default configuration

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). The vendored Mbed TLS copy in
`third-party/mbedTLS/` is also Apache-2.0 (see
`third-party/mbedTLS/LICENSE`).
