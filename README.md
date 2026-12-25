# Minnow

A small, fast, event-driven web server: static file hosting (HTTP or HTTPS
with TLS 1.2/1.3, SNI, ALPN, session tickets and post-quantum ML-KEM groups;
built-in mbedTLS or OpenSSL backend) plus app-server offloading (PHP via
FastCGI, Node/apps via HTTP reverse proxy or WebSocket tunnel, SSE streaming
passthrough). Linux-first (epoll + sendfile), with `_WIN32` guards kept for a
future Windows build.

**Current Status**: Phases 1–7 complete plus API gateway and QA hardening.
HTTP/1.1, HTTP/2 (static, byte ranges, conditional requests, proxy, FastCGI,
SSE, large-file streaming, flow control, HPACK, RFC 8441 WebSocket tunnels),
compression/dictionaries (Phase 5), QUIC v1 + HTTP/3 + QPACK + QUIC DATAGRAM +
WebTransport draft-17 (Phase 6), ECH/HPKE, security audit and performance
optimizations (Phase 7), API gateway features (API key auth, per-IP/API-key/
client rate limiting, HMAC-SHA256 request signing, request/response
transformations) and a comprehensive QA suite (libFuzzer/AFL++ targets,
Hypothesis property tests, h2spec conformance, Valgrind/ASan, Clang Static
Analyzer/Coverity hook, OSV dependency scan, benchmark regression and
nginx/Caddy comparison) are implemented with TLS 1.2/1.3, post-quantum
cryptography and backend offloading. Capability-gated features require an
OpenSSL backend with the corresponding native support (see `--tls-features`
and the sections below).

## Build

    make                        # -> ./webserver (vendored mbedTLS 3.6.5, static)
    make TLS_BACKEND=openssl    # -> ./webserver linked against system libssl/libcrypto
    make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl
                                # -> link a non-system OpenSSL (adds -I/-L + RUNPATH)
    make test                   # full suite (needs node + python3 + openssl CLI)
    make test-pq                # ML-KEM known-answer tests (NIST ACVP subset)
    make test-dsa               # ML-DSA known-answer tests (NIST ACVP subset)
    make test-codecs            # codec/allocator/SIMD/gateway unit tests
    make fuzz                   # deterministic ASan/UBSan fuzz-lite harness
    make fuzz-libfuzzer         # clang libFuzzer target (FUZZ_SECONDS=10)
    make fuzz-afl               # AFL++ target (needs afl-clang-fast)
    make analyze                # Clang Static Analyzer (+ Coverity hook)
    make bench                  # bench_probe metrics (size/RSS/throughput)
    make perf                   # perf_suite: multi-scenario + syscall profile
    make stability              # abuse/soak/reload/fd/RSS stability probe
    make bench-matrix           # broad matrix, wrk tails, nginx/Caddy compare
    make compare                # nginx/Caddy comparison via ab
    make test-qa                # full QA suite (fuzz/property/h2spec/ASan/...)
    make run                    # build and run with ./webserver.conf
    make clean

The default build vendors mbedTLS with a minimal server-only profile (TLS 1.2
+ 1.3, AEAD suites, classical + patched ML-KEM groups) and links it statically
(992,560 B unstripped / 870,576 B stripped, no shared TLS libraries).
`TLS_BACKEND=openssl` drops the vendored archive and links OpenSSL
dynamically (measured with OpenSSL 4.1.1: 422,960 B unstripped / 383,136 B
stripped; single-worker idle RSS ~9.1 MiB / 9,284 KiB with the full TLS/QUIC
probe config, ~5.5 MiB / 5,592 KiB on the plain static/gateway perf suite)
plus
`libssl`/`libcrypto`; verified against system OpenSSL 3.0.13 and OpenSSL 4.1.1
via `OPENSSL_PREFIX`. Both builds implement the same `src/tls_api.h` contract
and pass the same test suite (capability-gated QUIC/ECH/0-RTT features fail
closed on older backends). `--tls-features` prints the backend capability
string, for example
`backend=OpenSSL cert_compression_zlib=0 mldsa=1 quic_tls=1 early_data=1 ech=1`.
Switching `TLS_BACKEND` (or `OPENSSL_PREFIX`) always rebuilds/relinks
(`make TLS_BACKEND=...`).

The transport-free post-quantum primitives (FIPS 203 ML-KEM, FIPS 204 ML-DSA,
Keccak/SHAKE) live under `src/crypto/`; they are KAT-tested independently and
only the objects a backend needs are linked (OpenSSL uses its native
implementations, including ML-DSA). OpenSSL ≥ 3.5 enables native PQ groups and
dual-certificate ML-DSA authentication; older OpenSSL builds and mbedTLS keep
classical TLS fully working and capability-gate PQ features fail-closed. See
[Post-quantum TLS](#post-quantum-tls) below.

Sources are plain C11 + one GAS assembly file (`src/header_end_x86_64.S`,
an SSE2 CRLFCRLF header scanner) plus runtime-dispatched AVX2/AVX-512 C
intrinsics in `src/simd.c`; all SIMD paths are verified against scalar
reference implementations in `test/test_simd.c` and the fuzz harness.

## Configuration

Everything is configured by `webserver.conf`, found beside the executable
(or passed as argv[1]). Relative paths resolve against the config file's
directory.

    listen 0.0.0.0:8080     # bind address (literal IPv4 or [::])
    workers 1                # forked workers; each binds its own
                             # SO_REUSEPORT socket, balanced by the kernel
    root static              # document root
    index index.html         # directory index file

    cache_size 8m            # total cache bytes
    cache_file_max 128k      # files <= this are cached fully in RAM;
                             # larger files are served fd-only via sendfile
    cache_entries 512         # bounded LRU entry count
    cache_revalidate 1        # restat freshness; 0 serves cached until evicted
                              # (request Cache-Control: no-cache still refreshes)
    cache_max_age 0           # Cache-Control max-age to emit (0 = none)

    gzip 1                    # dynamic gzip for compressible responses (0|1)
    gzip_level 6              # DEFLATE effort 1..9 (chain depth + lazy match)
    gzip_min_size 256         # min uncompressed size for dynamic gzip
    gzip_max_size 4m          # max uncompressed size for dynamic gzip
    gzip_types text/plain text/html application/json ...  # space-separated MIME types
                              # (alias: mime_gzip_types)
    precompressed 1           # serve .br/.zst/.gz sidecars via Accept-Encoding
                              # (alias: gzip_static)
    prefer_precompressed 1    # prefer .gz sidecar over dynamic gzip for coding gzip
    # RFC 9842 dictionary transport (repeatable, max 4 rules per site):
    # use_as_dictionary <dict_url_path> <match_glob> [id]
    use_as_dictionary /dict/app-v1.js /app/*.js bundle-v1-2026

    max_connections 1024      # per worker
    header_timeout 15         # seconds to receive a full request head
    backend_timeout 30        # seconds per backend request phase
    max_header 16k
    max_body 1m               # request bodies are bounded and buffered

    log_level info            # default verbosity: silent|error|warn|info|debug
    log_format common         # default format: common or json
                              # (both also allowed per server { } block)

### Logging

Startup output (stderr) always shows the server's identity and listener
addresses:

    minnow/0.1 starting: workers=1 max_connections=1024
    listening on 0.0.0.0:8080 (tls=0)
    admin control socket: /tmp/mfws-admin-1000.sock

Every completed request produces one log line unless filtered by the
site's `log_level`. Global `log_level` / `log_format` are defaults every
`server { }` block inherits; either directive may also appear inside a
block to override one vhost. `log_format common` (the default) emits one
compact request line; `log_format json` switches that site's lines to one
JSON object per line:

    127.0.0.1 [24/Dec/2026:12:00:00 -0700] "GET / HTTP/1.1" 200 4375 "https://example.test/" "curl/8.5.0" req_id=3f2a9c01
    {"ts":"[24/Dec/2026:12:00:00 -0700]","level":"info","req_id":"3f2a9c01","client":"127.0.0.1","method":"GET","target":"/","proto":"HTTP/1.1","status":200,"bytes":4375,"referer":"https://example.test/","ua":"curl/8.5.0"}

The `common` line layout is
`client [local-time offset] "METHOD target proto" status bytes "referer" "user-agent" req_id=<id>`.
There are **no `-` placeholder columns** (no legacy RFC 1413 ident/authuser
fields). `Referer` and `User-Agent` carry the actual request header values;
when a header is absent (for example a direct browser address-bar visit has
no `Referer`), both formats write `""` (an empty value) instead of `"-"`.
The only `-` left in timestamps like `-0700` is
the timezone's numeric UTC offset. Quoted header and request fields are
escaped and bounded so header bytes cannot forge log lines.

Request IDs are 16 hex characters. A client may supply its own via the
`X-Request-Id` request header (values longer than 16 characters are
ignored); the same ID is echoed back in the `X-Request-Id` response
header. Runtime logging commands (`log_level` and `log_format`) update
shared-memory state seen immediately by every worker; once set, a runtime
override takes precedence over per-site config (and over reloaded config)
until the server restarts. The CLI client talks to `MFWS_ADMIN` or, if
`--admin` (`-a`) is given, to that explicit admin socket; without either it
tries `/tmp/mfws-admin-<uid>.sock`, **not** a custom `admin_listen` path.
Always pass the server's admin socket when `admin_listen` is customized:

    ./webserver --admin /tmp/minnow-tls-pq-admin.sock log_level debug
    ./webserver --admin /tmp/minnow-tls-pq-admin.sock log_level
    ./webserver --admin /tmp/minnow-tls-pq-admin.sock log_format json
    MFWS_ADMIN=/tmp/minnow-tls-pq-admin.sock ./webserver status rsa3072.local

`./webserver log_level` / `./webserver log_format` report the current
runtime values; `./webserver status <site>` shows resolved per-site
config. On connect failure (e.g. `Connection refused` from a stale default
socket file), the CLI prints the socket path it tried and hints at
`--admin` / `MFWS_ADMIN`.

### 103 Early Hints and HTTP→HTTPS redirect

    early-hints 1               # emit 103 Early Hints before final responses
                                # (global default or per server { }; default 0)
    early_hint "</style.css>; rel=preload; as=style"
                                # repeatable per-site Link header values (up to 8);
                                # quote multi-word values. Requires early-hints 1
    redirect https://example.com/   # answer requests on this site with 301 + Location

`early-hints 1` stages an interim `103 Early Hints` response before the real
response without disturbing the final status code or byte count. With one or
more `early_hint` directives configured on the site, those `Link` values are
sent; otherwise `Link:` request headers (if the client sends them) are used.
If no link hints are available, no empty `103` is sent. A `server { }` block
can set `early-hints 0` to override an inherited `early-hints 1`. Both
directives apply on HTTP and HTTPS and survive config `reload`.

### Byte ranges and conditional requests (RFC 9110)

Static files support RFC 9110 conditional requests and byte ranges on both
HTTP/1.1 and HTTP/2 (and HTTPS):

    Range: bytes=10-99              # single closed range -> 206 Partial Content
    Range: bytes=500-               # open-ended range (500 .. end)
    Range: bytes=-1024              # suffix range (last 1024 bytes)
    Range: bytes=0-99,200-299       # multiple ranges -> multipart/byteranges
    If-Range: "<etag>"              # apply Range only if validator still matches

- `200` responses advertise `Accept-Ranges: bytes` alongside `ETag` and
  `Last-Modified`. Partial responses return `206`, exact `Content-Range`,
  `ETag`/`Last-Modified`, and stream only the selected byte slice (including
  large streamed files via bounded `pread`/`sendfile` offsets).
- Valid range sets with overlapping/adjacent ranges are coalesced. A valid
  `bytes` range set with no satisfiable member (or `start` past EOF) returns
  `416 Range Not Satisfiable` with `Content-Range: bytes */<size>`. Malformed
  `Range` syntax, `last-byte-pos < first-byte-pos`, or unknown range units are
  ignored per spec and serve full `200` content.
- Preconditions are evaluated in RFC 9110 §13.2.2 order:
  `If-Match` (strong ETag comparison; weak candidates fail) →
  `If-Unmodified-Since` (when `If-Match` absent) →
  `If-None-Match` (weak ETag comparison, `*`, or list → `304` for GET/HEAD) →
  `If-Modified-Since` (when `If-None-Match` absent). Failed `If-Match` or
  `If-Unmodified-Since` returns `412 Precondition Failed`. Invalid date
  validators are ignored per spec; IMF-fixdate plus legacy RFC 850 and
  asctime date formats are parsed with calendar round-trip validation.
- `If-Range` accepts a strong entity-tag exact match or an HTTP-date exactly
  matching `Last-Modified`; a mismatch or `W/` weak tag ignores `Range` and
  serves full `200` content (never `412`).

### Uploads: `Expect: 100-continue` and chunked `Transfer-Encoding`

- **`Expect: 100-continue`** (RFC 9110 §10.1.1): once complete valid headers
  are parsed and the body is still incomplete, Minnow immediately writes an
  interim `HTTP/1.1 100 Continue` without disturbing response state and keeps
  reading the request body. If the body already arrived with the headers no
  `100` is sent (final response directly). Over-limit `Content-Length`
  (`max_body`) answers `413` immediately without `100`. Expectations other
  than `100-continue` (or `Expect` on HTTP/1.0) answer `417 Expectation Failed`.
- **`Transfer-Encoding: chunked` decoding** (RFC 9112 §7.1): chunked request
  bodies are decoded in place with a read-only validation pass followed by a
  forward compaction pass, so partial reads across arbitrary TCP/TLS segments
  retry safely and pipelined keep-alive requests after the final chunk are
  preserved exactly (`wire_len` tracks raw wire octets consumed).
  - Chunk extensions (`chunk-ext` after `;`, BWS allowed) are accepted and
    ignored; chunk data CRLF and chunk-size hex syntax are strictly checked.
  - Trailer sections are parsed, and forbidden framing trailers
    (`Content-Length`, `Transfer-Encoding`, `Trailer`, `Host`, `Connection`)
    and `obs-fold` lines are rejected with `400`. Valid client trailers are
    forwarded by HTTP `proxy` routes to upstream HTTP/1.1 backends using
    chunked framing and a `Trailer:` header (FastCGI passes the decoded body
    with exact `CONTENT_LENGTH`).
  - Request-smuggling rules: `Transfer-Encoding` + `Content-Length` together
    → `400` (connection closed); duplicate `Transfer-Encoding` headers → `400`;
    comma-separated `Transfer-Encoding` lists → `400`; non-chunked single
    transfer codings (`gzip`) → `501`; invalid hex sizes, bad chunk CRLFs or
    numeric `Content-Length` overflow → `400`. Responses to header/TE parse
    errors close the connection so pipelined smuggled bytes are never served.

### Cache-Control request handling (`no-cache` / stale cache refresh)

When `cache_revalidate 0` is configured, static hits normally serve from
memory without stat-ing the file. Request cache-control directives still let
clients force freshness from disk:

- `Cache-Control: no-cache`, `Cache-Control: max-age=0` (also `max-age="0"`)
  or `Cache-Control: no-store` force `entry_refresh()` revalidation against
  the current file before serving (via `cache_lookup_ex`).
- `Pragma: no-cache` triggers the same revalidation **only** when no
  `Cache-Control` header is present (RFC 9111 §5.4: `Cache-Control` wins even
  if `Pragma` arrives earlier on the header line).
- Directive scanning is quote-aware (`Cache-Control: custom="no-cache"` is
  not mistaken for the `no-cache` directive).
- Refreshed entries update body bytes, `Content-Length`, `ETag`,
  `Last-Modified` and `304` validators; static cache is per worker process
  (each SO_REUSEPORT worker owns its own cache instance).

### Content compression and precompressed sidecars (Phase 5)

Minnow includes a self-contained DEFLATE / zlib / gzip compressor in
`src/deflate.c` (RFC 1950, RFC 1951, RFC 1952) with **no external compression
library linked into `webserver`**:

- Per-64 KiB-block choice among **stored (BTYPE=0)**, **fixed-Huffman (BTYPE=1)**
  and **dynamic-Huffman (BTYPE=2)** blocks by exact bit cost, so incompressible
  data uses stored blocks while HTML/JSON/text get Huffman coding within a few
  percent of `zlib -6` size.
- 32 KiB-window LZ77 hash-chain matcher with lazy matching (`level` 1..9 scales
  chain depth and nice-match length), length-limited canonical Huffman codes
  (≤15 bits for literal/length and distance alphabets, ≤7 bits for the code-length
  alphabet), RFC 1951 §3.2.7 RLE code lengths (symbols 16/17/18), Adler-32 and
  CRC-32/ISIZE trailers.

Configuration directives (`gzip`, `gzip_level`, `gzip_min_size`, `gzip_max_size`,
`gzip_types`, `precompressed`, `prefer_precompressed`) are per-site and inherit
from global defaults into `server { }` blocks.

**Dynamic `gzip` negotiation and HTTP semantics**

- `Accept-Encoding` is parsed per RFC 9110 §12.5.3: case-insensitive tokens,
  `;q=` weights (`0`..`1`, up to 3 decimals, quoted tolerated, malformed `q`
  treated as 0), `x-gzip` alias, `*` wildcard for unlisted codings, `identity`
  acceptable unless `identity;q=0` or `*;q=0` (without explicit `identity`).
  Absent `Accept-Encoding` serves identity; an **empty** `Accept-Encoding`
  field value serves identity only; `q=0` codings are never chosen. Candidate
  codings are ordered by client `q` descending (ties broken server order
  `zstd` → `br` → `gzip`); if the client forbids `identity` and accepts none of
  the available representations Minnow answers **`406 Not Acceptable`**.
- Dynamic gzip applies when `gzip 1` and the `Content-Type` base MIME (before
  `;charset=...`) is listed in `gzip_types` and the uncompressed size is in
  `[gzip_min_size, gzip_max_size]`. Compression that is not strictly smaller
  than identity is not used (and the negative decision is cached on the
  `CacheEntry` so incompressible `.txt` files are not re-compressed per hit).
- Cached gzip variants live in `CacheEntry` (`cache->bytes` accounts for both
  identity and compressed memory; `entry_refresh` invalidates and frees the
  cached gzip body whenever the identity file changes, so `Cache-Control:
  no-cache` revalidation also refreshes the compressed bytes). Cache and gzip
  variants are per worker process.
- **Variant `ETag` and preconditions**: encoded representations get a distinct
  strong ETag (`"<base>-gzip"`, `"<base>-br"`, `"<base>-zstd"`, inserted before
  the closing quote). `If-Match`, `If-Unmodified-Since`, `If-None-Match` and
  `If-Modified-Since` are evaluated against the **selected** representation;
  `304 Not Modified` includes the matching `ETag`, `Content-Encoding` (when
  encoded), `Vary: Accept-Encoding` and no body.
- **`Vary: Accept-Encoding`** is emitted on static `200`, `206`, `304` and `416`
  responses whenever compression or sidecars are enabled (even when identity
  is served) so shared caches never mix codings.
- **Byte ranges and HEAD**: requests carrying `Range` are served over the
  **identity** representation (`206` with `Content-Range` in identity octets,
  `If-Range` compared to the identity ETag) so byte offsets never refer to a
  compressed stream. `HEAD` with `Accept-Encoding: gzip` returns the exact
  `Content-Encoding` and compressed `Content-Length` headers of `GET` with no
  body bytes.
- Works identically on HTTP/1.1, HTTPS (HTTP/1.1), cleartext HTTP/2 (h2c prior
  knowledge and Upgrade) and HTTP/2 over TLS ALPN `h2`.

**Precompressed sidecars (`.br`, `.zst`, `.gz`)**

When `precompressed 1` (default), Minnow looks for `<file>.zst` (`Content-Encoding:
zstd`), `<file>.br` (`Content-Encoding: br`) and `<file>.gz` (`Content-Encoding:
gzip`) next to the requested file, choosing among sidecars/dynamic gzip using
the negotiated `Accept-Encoding` priority above. Serving sidecars is pure file
I/O — Minnow does **not** link Brotli or Zstandard libraries; operators create
sidecars ahead of time (`gzip -k file`, `brotli -k file`, `zstd -19 -k file`).

- `Content-Type` is always the **original file's MIME type** (never `application/gzip`
  or `application/octet-stream` from the `.gz`/`.br` extension), plus
  `Content-Encoding` and `Vary: Accept-Encoding`.
- Sidecar files are loaded through the bounded static `CacheEntry` machinery:
  sidecars `<= cache_file_max` serve from RAM and larger sidecars stream via
  `sendfile()` (plaintext HTTP/1), `pread()` (TLS HTTP/1) or the HTTP/2 DATA
  flow-controlled `pread()` pump, with full keep-alive and cache revalidation.
- `prefer_precompressed 1` (default) prefers `<file>.gz` over dynamic gzip when
  `gzip` coding is selected; `prefer_precompressed 0` tries dynamic gzip first
  and falls back to the `.gz` sidecar if dynamic gzip is ineligible or not smaller.
  `precompressed 0` (alias `gzip_static 0`) disables all sidecar lookup.

**Dynamic gzip on proxied and FastCGI responses**

Fully buffered (non-SSE) HTTP proxy and FastCGI responses are compressed on the
fly before entering the client write buffer (HTTP/1.1, TLS and HTTP/2 all share
this path). Only `200` responses with a `gzip_types` MIME type, body size in
`[gzip_min_size, gzip_max_size]`, client `gzip` `q > 0`, and no `Range` request
header are compressed. Upstream `Content-Encoding` (already encoded upstream),
`Transfer-Encoding`, upstream `Cache-Control: no-transform` and non-`200` statuses
are left untouched. When compressed, `Content-Length` is rewritten, `Content-Encoding:
gzip` and `Vary: Accept-Encoding` (merged with an existing `Vary` unless it already
covers `Accept-Encoding` or `*`) are added, and a strong `ETag` gets a `-gzip`
suffix. Streaming SSE (`text/event-stream`) and WebSocket tunnels are never
buffered or compressed.

### RFC 9842 Compression Dictionary Transport (`dcb` / `dcz`)

Minnow serves precomputed **Compression Dictionary Transport** sidecars per
[RFC 9842](https://www.rfc-editor.org/rfc/rfc9842.html) on static resources
without linking Brotli or Zstandard libraries into the server binary:

- **`use_as_dictionary <dict_url_path> <match_glob> [id]`** (up to 4 rules per
  site, optional `id` up to 1024 printable ASCII characters) configures one
  dictionary-to-target relationship:
  - On the dictionary resource itself (`<dict_url_path>`), Minnow emits
    `Use-As-Dictionary: match="<match_glob>"` (plus `, id="<id>"` when `id` is
    set) as a Structured Field Dictionary with RFC 8941 String escaping, and
    ensures a fresh caching header (`Cache-Control: public, max-age=31536000`
    when site `cache_max_age` is not set) per RFC 9842 §2.2.1 and §3.
  - On target resources whose URL pathname matches `<match_glob>` (URL pathname
    glob supporting `*` wildcards, same-origin `/<path>` only, **no regex** —
    regex/regexp-group metacharacters `()[]?:{}+` or backslashes fail startup
    with a `path:line:` error), Minnow emits
    `Link: <<dict_url_path>>; rel="compression-dictionary"` (RFC 9842 §3) and
    `Vary: Accept-Encoding, Available-Dictionary` (also `, Dictionary-ID` when
    `id` is configured) on `200`, `206` and `304` responses so shared caches
    never mix dictionary or non-dictionary variants.
- **Sidecar formats** (`<file>.dcb` and `<file>.dcz` next to the target file):
  each file stores the **exact RFC 9842 wire payload**, served byte-for-byte:
  - `.dcb` → `Content-Encoding: dcb`: 4-byte magic `ff 44 43 42` (`\xffDCB`) +
    32-byte SHA-256 of raw dictionary + Shared Brotli stream with prefix
    dictionary and window ≤ 16 MiB (RFC 9842 §4).
  - `.dcz` → `Content-Encoding: dcz`: 40-byte Zstandard skippable frame header
    (`5e 2a 4d 18 20 00 00 00` + 32-byte length) carrying the 32-byte SHA-256 of
    raw dictionary + Zstandard stream compressed with raw external dictionary
    (RFC 9842 §5).
  - Both are served with the **original resource `Content-Type`** and
    `Content-Encoding`, use cached/static `CacheEntry` streaming (`sendfile`,
    TLS `pread` and HTTP/2 `pread` for large sidecars), get dictionary-qualified
    variant `ETag`s (`"-<hash>-dcb-<hash8>"` style `-dcb-xxxxxxxx` / `-dcz-xxxxxxxx`
    suffixes so different dictionaries produce different validators), work on
    HTTP/1.1, TLS HTTP/1.1 and HTTP/2 (h2c and TLS ALPN `h2`), and answer `HEAD`
    and `304` with matching `Content-Encoding`/`Vary`.
- **Strict negotiation and anti-corruption checks** (all required before a
  `dcb`/`dcz` sidecar is ever sent):
  1. Target URL matches a `use_as_dictionary` rule's `match` glob (sites without
     rules never serve `dcb`/`dcz`, even if `.dcb`/`.dcz` files exist).
  2. Client's `Accept-Encoding` has `dcb` or `dcz` with `q > 0`; it competes in
     normal `Accept-Encoding` q-value ranking alongside `zstd`/`br`/`gzip`
     (equal `q` tie-break order: `dcb` → `dcz` → `zstd` → `br` → `gzip`).
  3. Client sent a valid single RFC 8941 Byte Sequence
     `Available-Dictionary: :<base64>:` decoding to **exactly 32 bytes**
     (canonical pad bits checked; malformed, multi-value, wrong-length or
     oversized values are safely ignored). The server compares those 32 raw
     bytes against the embedded hash inside the sidecar header — **SHA-256 hash
     match is authoritative**, never `Dictionary-ID` alone (RFC 9842 §2.1.3).
  4. If the matching rule has a non-empty `id`, client also sent `Dictionary-ID`
     as a valid RFC 8941 Structured Field String (strict `"`/`\\` escapes,
     printable ASCII, no trailing garbage, length ≤ 1024) decoding to exactly
     that `id`.
  - If any condition fails, Minnow falls back to another client-acceptable
    representation (`.zst`/`.br`/`.gz` sidecar, dynamic `gzip` or identity), or
    answers **`406 Not Acceptable`** if `identity` is forbidden and no
    acceptable coding is available. A mismatched `Dictionary-ID` also cannot
    trigger a `304` against another client's dictionary ETag.

**Generating sidecars offline**: use
`examples/dict_delta_demo/make_sidecars.py <dictionary_file> <target_file>`
(writes `.dcz` via system `libzstd` and `.dcb` via `libbrotlienc` when present)
or compress with `zstd --patch-from=<dict> <target>` and prepend the 40-byte
`dcz` header (`5e 2a 4d 18 20 00 00 00` + `SHA-256(dict)`). See
`examples/dict_delta_demo/` for a runnable versioned JS bundle delta demo.

### Multi-site hosting (`server { }` blocks)

A config file may contain any number of `server { }` blocks (one level, no
nesting). Each block is an independent virtual host with its own `listen`,
`server_name`, `default_server`, `strict_host`, `root`, `index`, cache and
timeout settings, and its own routes; global directives above the blocks are
the defaults every block inherits. A config with no blocks is exactly one
implicit site (the flat form above).

    server {
        listen 127.0.0.1:8090
        server_name a.local          # exact Host match; case-insensitive
        root ../vhosts/a
        index index.html
    }
    server {
        listen 127.0.0.1:8090
        server_name *.local          # wildcard: exactly one leading label
        root ../vhosts/wild
    }
    server {
        listen 127.0.0.1:8091
        server_name solo.local
        strict_host 1                # unknown Host -> 421 Misdirected Request
        root ../vhosts/a
    }

Request routing per listener: exact `server_name` wins, then a wildcard
match, then `default_server`, then the first site on the socket (Apache
order semantics). `strict_host` answers 421 only when the resolved site IS
strict and the request's Host matched none of its names. See
`examples/all-in-one/webserver.conf` for a ten-front-door demo in one file.

### HTTPS / TLS

TLS 1.2 and TLS 1.3 are built in. A listener is HTTPS when declared with
`tls_listen` instead of `listen` (they may coexist on different ports, never
on the same address). Directives work globally or inside any `server { }`
block, inherit/override per block, resolve relative paths against the config
file's directory, and are validated fail-closed with line-numbered errors:

    tls_listen 127.0.0.1:8443   # HTTPS listener (repeatable per site)
    tls_cert certs/server.crt   # PEM or DER certificate (chains allowed)
    tls_key certs/server.key    # PEM or DER private key (unencrypted)
    tls_min_version 1.2         # default 1.2; or 1.3; never below 1.2
    tls_alpn http/1.1           # default http/1.1; or h2,http/1.1 for HTTP/2
    tls_tickets 1               # default 1; 0 disables all resumption
    tls_crl crl.pem             # PEM/DER CRL loaded into the verify store
    tls_ocsp_staple ocsp.der    # static DER OCSP response (OpenSSL backend)
    tls_cert_pq certs/pq.crt    # optional ML-DSA dual cert (OpenSSL >= 3.5)
    tls_key_pq certs/pq.key     # required with tls_cert_pq; pair must match
    tls_cert_compression 1      # RFC 8879 TLS 1.3 zlib cert compression (default 0;
                                # OpenSSL >= 4.0 built with zlib only)
    quic_listen 127.0.0.1:8443  # HTTP/3 over UDP (requires tls_cert/key, TLS 1.3)
    quic_idle_timeout 30        # QUIC idle timeout 1..600 s (default 30)
    tls_early_data 1            # QUIC 0-RTT early data (requires quic_listen)
    tls_ech_config ech.pem      # ECHConfigList PEM (OpenSSL >= 4.0)
    tls_ech_key ech.key         # ECH server private key PEM (required with config)

`tls_listen` requires both `tls_cert` and `tls_key` in the same scope; cert
and key are loaded before fork and checked to match. `tls_cert_pq` and
`tls_key_pq` are optional and must be specified together with the classical
pair (dual-certificate mode); missing/malformed/encrypted/wrong-type
(non-ML-DSA) material, mismatched PQ cert/key and a lone PQ directive abort
startup. Config errors name the file and line, and relative paths resolve
against the config file's directory. Encrypted private keys, missing files,
malformed CRLs, and TLS directives without `tls_listen` abort startup.
`quic_listen` requires TLS 1.3 material and a backend with QUIC TLS support
(OpenSSL >= 3.5, tested with 4.1.1); `tls_early_data 1` requires `quic_listen`
and an early-data-capable backend; `tls_ech_config`/`tls_ech_key` require both
files and an ECH-capable backend (OpenSSL >= 4.0). Unsupported
`tls_cert_compression`/`tls_early_data`/ECH/quic combinations fail closed with
a line-numbered error. `tls_sct` (certificate transparency) is still rejected
as not implemented.

Protocol profile (fixed, explicit preference order, never library defaults):

- **TLS 1.3 suites**: AES-256-GCM-SHA384, AES-128-GCM-SHA256,
  ChaCha20-Poly1305-SHA256.
- **TLS 1.2 suites**: ECDHE-ECDSA/RSA with AES-256-GCM-SHA384,
  AES-128-GCM-SHA256, ChaCha20-Poly1305-SHA256. No CBC, static-RSA or DHE.
- **Groups (TLS 1.3, preference order)**: RFC 10024 hybrids
  `X25519MLKEM768` (0x11EC, preferred/default when the client offers it),
  `SecP256r1MLKEM768` (0x11EB), `SecP384r1MLKEM1024` (0x11ED); classical
  `X25519`, `P-256`, `P-384` (always retained); draft-ietf-tls-mlkem raw
  groups `MLKEM768` (0x0201), `MLKEM512` (0x0200), `MLKEM1024` (0x0202).
  P-521, FFDHE and unlisted groups are rejected. TLS 1.2 uses classical
  groups only.
- **ALPN**: server preference `http/1.1` or `h2,http/1.1`; a client offering no overlap gets a
  fatal `no_application_protocol` alert (RFC 7301).
- **SNI**: each `tls_listen` socket picks the site's certificate by exact
  `server_name`, then single-label wildcard, then `default_server`, then first
  site on the listener. No SNI or unknown SNI uses the default site's cert.
- **Resumption**: stateless session tickets, keys generated before fork and
  shared by all workers. TLS 1.2 session-ID cache and TLS 1.3 tickets are both
  active by default. `tls_tickets 0` disables tickets and the session cache
  context-wide (if any TLS site in the config sets 0, resumption is off for
  all sites on that backend context).
- **Per-site `tls_min_version`**: a TLS 1.2 client hitting a site configured
  with `tls_min_version 1.3` is refused before any HTTP request is served
  (connection closed; a global 1.3 config sends a protocol_version alert at
  handshake). TLS 1.1 and below are always refused.

### TLS certificate compression (RFC 8879)

`tls_cert_compression 1` (default `0`, per-site, requires `tls_listen` in the
same scope) enables **TLS 1.3 certificate compression with zlib** (RFC 8879
extension `compress_certificate` = 27, algorithm `zlib` = 1):

- On OpenSSL ≥ 4.0 **built with `zlib` or `zlib-dynamic`**, Minnow precompresses
  each site's certificate slots at startup using our hand-rolled `mf_zlib_compress`
  (`src/deflate.c`, level 9) over the exact TLS 1.3 `Certificate` message body
  (`0x00` certificate-request-context length + `uint24` `certificate_list`
  length + `[uint24 der_len + DER + uint16 extensions_len(0)]` entries), then
  attaches each result via `SSL_CTX_set1_compressed_cert` on a per-site carrier
  `SSL_CTX`. At handshake time SNI switches to that carrier via
  `SSL_set_SSL_CTX`, carrying precompressed `CERT_PKEY` entries while keeping
  ALPN `h2`/`http/1.1` selection, cipher lists, groups, minimum TLS version,
  OCSP callback, tickets and session context unchanged. This also handles
  provider-based ML-DSA key slots (`pkeys` indices ≥ `SSL_PKEY_NUM`) that
  OpenSSL 4.1's own `SSL_CTX_compress_certs()` loop skips.
- **Size-benefit rule**: a slot's compressed form is attached only when it is
  strictly smaller than the uncompressed `Certificate` body. Otherwise that
  slot's `comp_cert` stays unset and OpenSSL automatically sends ordinary
  `Certificate` (handshake type 11) for it. High-entropy bare self-signed ML-DSA
  certificates (~5.4 KB of random-looking signature bytes) often fail to shrink
  under zlib and transparently stay uncompressed, while ML-DSA certificates with
  compressible SAN sets compress (~9.0 KB → ~5.8 KB in tests) and classical
  ECDSA/RSA certificates compress readily (~412 B → ~354 B uncompressed payload).
- **Interoperability and opt-out**: Minnow sends `CompressedCertificate`
  (handshake message type **25**: `algorithm` uint16 = `1`, `uncompressed_length`
  uint24, `uint24` length + compressed bytes) only when the TLS 1.3 client
  advertised `compress_certificate` with zlib. Clients that do not advertise it
  (Python stdlib `ssl`, curl linked against OpenSSL 3.0, older clients) or
  disable receiving compressed certs get a normal uncompressed `Certificate`
  and full HTTP/1.1 or HTTP/2 service. TLS 1.2 handshakes are unaffected
  (OpenSSL negotiates `compress_certificate` only on TLS 1.3). Per-vhost
  `tls_cert_compression 0` neighbors on the same port are unaffected.
- **Fail-closed backend requirement**: OpenSSL's default build disables external
  compression BIOs (`no-zlib`), which makes `BIO_f_zlib()` return `NULL` and
  OpenSSL reject even precompressed certificates. Minnow probes the linked
  library at runtime (`SSL_CTX_set1_cert_comp_preference`); `tls_cert_compression 1`
  fails startup with a line-numbered `config line N` / `path:line:` error on
  mbedTLS (vendored 3.6.5 has no server cert-compression API), OpenSSL < 4.0
  (`SSL_CTX_set1_compressed_cert` added in OpenSSL 4.0), or OpenSSL ≥ 4.0 built
  without zlib. `tls_cert_compression` is immutable across config reload and
  rejected on plaintext-only server scopes.
- **Inspecting build capability**: `./webserver --tls-features` prints
  `backend=<name> cert_compression_zlib=<0|1> mldsa=<0|1>` (`cert_compression_zlib`
  is probed against the actually linked `libssl`, not compile-time headers).
  `test/run_tests.sh` uses this to run real wire compression checks when zlib
  is present and fail-closed startup checks otherwise.

To build a separate OpenSSL 4.1.1 with zlib support without disturbing an
existing install (for example at `$HOME/.local/openssl-4.1.1-zlib`):

```sh
tar -xzf openssl-4.1.1.tar.gz && cd openssl-4.1.1
./Configure --prefix=$HOME/.local/openssl-4.1.1-zlib --libdir=lib \
    zlib-dynamic no-docs no-tests shared
make -j$(nproc) build_sw && make install_sw
cd /path/to/minimal_fast_webserver
make clean && make -j4 TLS_BACKEND=openssl \
    OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1-zlib
```

The `tls_pq_demo` `start.sh` automatically enables `tls_cert_compression 1` on
its TLS vhosts (via a runtime config under `/tmp/minnow/`) when the linked
`webserver` reports `cert_compression_zlib=1`; its tracked `.conf` files stay
portable to every backend.

### Post-quantum TLS

PQ key exchange and authentication are capability-gated per backend and
reported in the startup line (`pq_kex=0|1, pq_auth=0|1`):

| Backend | PQ groups (hybrid + raw ML-KEM) | ML-DSA dual-cert auth | OCSP staple |
|---|---|---|---|
| mbedTLS 3.6.5 (vendored, patched) | yes — ML-KEM proven via `src/crypto/` | no — PQ cert/key config fails closed at startup | no — fails closed |
| OpenSSL < 3.5 (tested 3.0.13) | no — classical fallback; PQ-only clients rejected | no — PQ cert/key config fails closed at startup | yes |
| OpenSSL ≥ 3.5 (tested 4.1.1) | yes — native OpenSSL | yes — native ML-DSA dual-cert selection | yes |

- **ML-KEM groups**: the three RFC 10024 hybrids and three raw ML-KEM groups
  above are advertised by default on capable backends without dropping any
  classical group. Wire shares follow RFC 10024 (for X25519MLKEM768, ML-KEM
  ek/ciphertext precedes the X25519 share; secrets are ML-KEM ‖ X25519) and
  draft-ietf-tls-mlkem (raw ek/ciphertext only). Clients sending malformed
  share lengths, invalid ML-KEM encapsulation keys or unsupported-only groups
  are rejected (`illegal_parameter`/`handshake_failure`); HRR works for large
  hybrid/raw shares. The raw ML-KEM groups are still a working-group draft,
  so their wire values are isolated in `src/crypto/kem_ml.h`.
- **ML-DSA auth**: configure a classical cert/key pair plus an ML-DSA
  (44/65/87) cert/key pair via `tls_cert_pq`/`tls_key_pq`. The server offers
  both and selects the ML-DSA certificate when the client's
  `signature_algorithms` accept it, otherwise the classical certificate;
  TLS 1.2 and non-ML-DSA clients keep using the classical cert. Only the
  OpenSSL ≥ 3.5 backend implements this natively; mbedTLS has no ML-DSA
  support, so PQ auth fails closed at startup there (KEM groups still work).
- **mbedTLS patch**: vendored upstream files remain pristine. The small
  build-time patch in `third-party/mbedTLS/patches/` is applied to a staged
  copy under `third-party/mbedTLS/objs/src/` and drives ML-KEM key shares and
  TLS 1.3 secret derivation using the transport-free primitives in
  `src/crypto/` (shared with future QUIC work).
- **SLH-DSA deferred**: FIPS 205 SLH-DSA signatures are 7.8–49.9 KB (and
  CertificateVerify alone can exceed an entire TLS record budget), which
  would bloat every handshake/certificate chain and break naive large-cert
  paths; it is out of scope until certificate compression (Phase 5) exists.

Backend differences are capability-gated, not config-level:

- **mbedTLS 3.6.5 (default, vendored static)**: all of the above; no
  server-side OCSP stapling API in the vendored profile, so `tls_ocsp_staple`
  fails closed at startup. TLS 1.3 suite selection follows the client's order
  (mbedTLS library behavior); TLS 1.2 honors server preference.
- **OpenSSL (`make TLS_BACKEND=openssl`, shared libs; tested with 3.0.13 and
  4.1.1)**: all of the above plus real OCSP stapling from the configured DER
  file (sent on client request, TLS 1.2 and 1.3), server cipher preference for
  both TLS 1.2 and 1.3, and an 80-byte shared ticket key set before fork. CRL
  is added to the certificate store. OpenSSL 4.x requires the OCSP-stapled
  leaf to be CA-signed (it refuses to staple self-signed certs). Native
  ML-KEM/ML-DSA groups and signatures are wired under a compile-time
  OpenSSL ≥ 3.5 guard.

All client I/O — static files (via `pread()` chunks over TLS), proxied
bodies, SSE streams and WebSocket tunnels — goes through the same encrypted
`MfClient` path; `sendfile()` is used for cleartext connections only.
`tls_crl` parsing/serving is active, but enforcing client-certificate chains
(mTLS) is not implemented yet. See `examples/tls_demo/` for a runnable
two-vhost SNI HTTPS demo on `:8443`, `examples/tls_pq_demo/` for the
HTTP→HTTPS redirect + classical/ML-DSA SNI showcase on `:8094`/`:8444`
(with `probe.sh`, per-site logging and runtime logging control), and
`test/tls_probe.py` for the automated matrix.

### QUIC / HTTP/3 / WebTransport (Phase 6)

Add an HTTP/3 listener with `quic_listen <address:port>` in a `server { }`
block that also has `tls_cert`/`tls_key` and a TLS 1.3-capable backend:

- **QUIC v1 over UDP** (`src/quic.c`, `src/quic_recovery.c`, `src/server.c`):
  RFC 9000/9001 Initial/Handshake/1-RTT packet protection, version
  negotiation, variable-length connection IDs, Retry with stateless tokens and
  RFC 9001 Retry integrity tag, 3x anti-amplification limit, 0-RTT/1-RTT
  key phases, ACK range decoding, RFC 9002 loss detection (RTT/PTO/loss),
  persistent congestion and CUBIC congestion control. Lost CRYPTO/STREAM/
  HANDSHAKE_DONE data is retransmitted from the sent-packet table; timers are
  driven by the worker's epoll timeout.
- **TLS 1.3 over QUIC** (`src/tls_api.h`, `src/tls/tls_openssl.c`): OpenSSL's
  native QUIC TLS callbacks (`SSL_set_quic_tls_cbs`, OpenSSL >= 3.5, tested
  with 4.1.1) pin TLS 1.3 and negotiate ALPN `h3`. mbedTLS 3.6.5 and OpenSSL
  3.0.13 have no QUIC TLS hooks and fail closed (`quic_tls=0`).
- **HTTP/3** (`src/http3.c`, `src/qpack.c`): RFC 9114 control/QPACK/request
  streams, SETTINGS, unidirectional stream type validation, HEADERS/DATA
  framing, request reassembly, malformed-frame connection errors and the
  static file bridge (GET/HEAD/Range/conditional/error responses reuse the
  HTTP/1 serving code via a fake connection). QPACK implements the full
  decoder, dynamic table and encoder-stream instructions; the server encoder
  is literal-only and advertises `QPACK_MAX_TABLE_CAPACITY=0` with zero
  blocked streams. Proxy/FastCGI/WebSocket routes return `501` on HTTP/3.
- **HTTP Datagrams & WebTransport** (`draft-ietf-webtrans-http3-17`):
  extended CONNECT with `:protocol webtransport-h3`, QUIC DATAGRAM frames
  (0x30/0x31) gated by `max_datagram_frame_size`, HTTP/3 Datagrams (0x00
  quarter-stream-id prefix), WT settings (`WT_ENABLED`, initial
  max uni/bidi/data streams), session registry, bidi/uni streams, capsules
  (`WT_CLOSE_SESSION`, `WT_DRAIN_SESSION`, flow-control capsules) and echoed
  client bidi streams/datagrams. See `test/http3_probe.py` and
  `test/h3_client.c` for the real OpenSSL 4.1.1 HTTP/3/WebTransport checks.
- **Alt-Svc**: TCP/TLS sites sharing a config with an active `quic_listen`
  advertise the QUIC alternative (`h3=":port"`); sites without QUIC do not.
- **0-RTT**: `tls_early_data 1` (with `quic_listen`) enables OpenSSL early-data
  contexts; early packets use the early read keys and feed HTTP/3 early
  STREAM/DATAGRAM frames. No anti-replay cache is implemented yet — enable only
  for idempotent/static traffic.

### Encrypted Client Hello (ECH) / HPKE (Phase 7)

`tls_ech_config` and `tls_ech_key` configure server-side ECH using OpenSSL >= 4
native `OSSL_ECHSTORE`/HPKE APIs (`src/tls/tls_openssl.c`, `src/tls_api.h`).
Both directives must be present; the PEM ECHConfigList and private key are
validated before fork and malformed/unsupported material fails startup.
Clients that do not offer ECH continue to work normally, while ECH clients get
the inner `server_name` selected via the ECH config and SNI remains hidden
(`public.example` outer / inner vhost in `test/ech_probe.py`). `test/test_hpke.c`
exercises the OSSL_HPKE X25519/P-256 and AES-GCM/ChaCha20-Poly1305 suites
directly. ECH/HPKE is capability-gated (`ech=1` only on OpenSSL >= 4); mbedTLS
and OpenSSL 3.0.13 fail closed.

### Security hardening, fuzzing & performance (Phase 7)

- `SECURITY_AUDIT.md` tracks the threat-oriented review of parser bounds, TLS/
  QUIC boundaries, TLS 1.2/1.3/ECH, HTTP/3/WebTransport limits, request
  dispatch/backends and documented fail-closed limitations.
- `test/fuzz_lite.c` (`make fuzz`) is a deterministic seed-mutating harness
  covering the HTTP/1 parser, HPACK, HTTP/2 frames, QPACK, HTTP/3, QUIC codecs
  and QUIC recovery under ASan/UBSan. It is parser stress, not a
  coverage-guided fuzzer.
- `test/bench_probe.py` measures binary size, idle RSS, HTTP/1.1/TLS 1.3
  keep-alive throughput and (on QUIC-capable builds) OpenSSL QUIC handshakes.
- Performance optimizations implemented:
  - **Direct nonblocking `sendfile()`** streaming for large cleartext static
    files. Earlier splice-plus-io_uring async 16 KiB chunking capped 1 MiB
    throughput at ~916 MiB/s; removing the serialized pipe/uring round trips
    raised it to ~9-10 GiB/s (within ~8% of nginx). The standalone
    `src/uring.c` raw wrapper and `test_uring.c` codec tests remain available,
    but the server data plane no longer uses io_uring splice.
  - **`TCP_NOTSENT_LOWAT`** (16 KiB) on accepted TCP sockets to limit kernel
    send-queue bloat and improve responsiveness/congestion behavior.
  - **Slab allocator & pools** (`src/slab.c`, `src/pool.c`, `src/util.c`):
    64-byte-aligned slabs for `Conn` structures and zero-on-alloc pools for
    QUIC sent-packet records, TX frame items and datagram items; cache-line
    aligned `H3Conn`/`MfQuicTls` allocations.
  - **SIMD & CPU features** (`src/simd.c`, `src/header_end_x86_64.S`):
    SSE2 header-end scan, runtime-dispatched AVX2/AVX-512 gated scans for
    CRLFCRLF and URL plain-run parsing, plus `MF_LIKELY`/`MF_UNLIKELY` branch
    hints on parser hot paths. AVX2/AVX-512 code is compiled with GCC target
    attributes and only called when CPUID and OS XCR0 both allow it; the test
    host falls back to AVX2/SSE2 (AVX-512 execution is pending AVX-512
    hardware).
  - **Performance pass 2 (after profiling against nginx)**:
    - Fixed `cache_revalidate` units (milliseconds vs seconds), stopping a
      `stat()` on nearly every request; leading-slash directory URLs now
      append the index before cache lookup (eliminating per-request directory
      `openat`/`fstat`/`close`).
    - Eager nonblocking response writes from the same event plus epoll
      interest-mask dedup and write-reentrancy guard: `epoll_ctl` dropped from
      2,044 to 44 per 1,000 requests and `write` became `writev` only for
      larger cached bodies.
    - Parse-before-read steady state and single-read requests (`read` 2,029 ->
      1,030/1,000 req); reusable `buffer_clear` and stack-first `buffer_printf`;
      per-connection static response template cache patches only the 16-byte
      `X-Request-Id` for repeated plaintext keep-alive hits; O(1) doubly-linked
      deadline removal; hinted live-cache entry lookup avoids re-hashing paths.
    - HTTP parser: length/first-char header classifier (replacing ~20
      `slice_ieq` probes per line), inline ASCII fold, bitmask token/header
      value validation, single-pass `Connection` token scan, parsed
      `X-Request-Id` slice, and two-hex-digit request-ID table.
    - Gateway: in-place stack-first response transforms, fast header-append
      insertion when no conflict, and skip transform/auth calls on sites with
      no gateway rules; transform fast path made gateway-auth static requests
      263k req/s (from 142k during profiling).
    - **Performance pass 3** (broad matrix/soak driven): eligible static
      header-set-only gateway transforms are baked into the per-connection
      response template (keyed by `api_key_id`; rules using `$request_id` or
      rewriting `X-Request-Id` stay on the generic path), request signing
      extracts all three `X-MF-*` headers in one pass and uses a stack
      canonical buffer, and large files use the direct `sendfile()` loop.
      Result: gateway auth+transform ~322-336k req/s (from 263k), signing
      ~155k (from ~135k), large 1 MiB ~9-10 GiB/s (from ~916 MiB/s).
    - **Stability/memory pass**: fixed the SHM connection-table free-list pop
      (it returned the next slot instead of the head and could leak
      slots/counters), serialized free-list/row mutations and config publish
      with process-shared spinlocks, invalidated response templates on reload
      (including existing keep-alive connections), deferred reload swaps to
      worker data threads under a config lock, and stopped initializing/
      copying all 32 inline `Site` slots (Config is ~6.8 MiB). Reload temp
      configs are anonymous-mmap buffers only for the reload duration;
      idle/steady RSS dropped from ~15.5 MiB to ~9.3 MiB (probe) / ~5.6 MiB
      (plain perf suite).
    - Benchmark fairness/profiling: `test/compare_probe.py` and
      `test/bench_probe.py` use `log_level silent` matching nginx
      `access_log off`; `test/perf_suite.py` adds c=200, 404, 304, 206 range,
      gzip and signing scenarios; `test/bench_matrix.py` adds broad scenario,
      worker-scaling, wrk tail-latency, soak and multi-server comparisons;
      `test/stability_probe.py` monitors RSS/fd/PID/connection-table bounds
      under mixed load and reload. See `BENCHMARKS.md` for methodology,
      results and limitations.

### QA suite: fuzzing, conformance, property tests, leaks & comparison

`make test-qa` runs `test/run_qa.sh` (or invoke each target separately):

- **Unit/codec suite**: `make test-codecs` — 99 `UNIT-PASS` checks including
  gateway SHA-256/HMAC vectors, API auth, token-bucket rate limits, signature
  validation and request/response transforms (`test/test_gateway.c`).
- **Fuzzing**: `make fuzz` (deterministic seed-mutating fuzz-lite across HTTP/1,
  HPACK, HTTP/2, QPACK, HTTP/3, QUIC, recovery and gateway, ASan/UBSan),
  `make fuzz-libfuzzer` (real clang libFuzzer target `test/fuzz_target.c`),
  and `make fuzz-afl` (AFL++ `afl-clang-fast` target with persistent stdin
  loop; auto-skipped by `run_qa.sh` when AFL++ is not installed). Locally
  verified with both: libFuzzer did 460k+ executions without crashes and an
  AFL++ smoke run reached 27.76% map coverage with 0 crashes/timeouts; the
  full QA run with AFL++ on PATH reported `15 passed, 0 failed, 0 skipped`.
- **Property-based testing**: `test/test_properties.py` uses Hypothesis to
  generate percent-encoded paths/files, traversal patterns, HTTP methods/
  header combinations and HMAC-signing requests, asserting round-trip
  serving, path safety, response framing and signature tamper rejection.
- **Conformance**: `test/conformance_probe.py` runs `h2spec` against an h2c
  prior-knowledge listener (latest run: **145/145 passed, 0 skipped, 0
  failed**; `MF_H2SPEC_STRICT=1` enables strict cases).
- **Benchmark regression**: `test/bench_regression.py` compares
  `test/bench_probe.py` metrics against `test/bench_baseline.json`
  (`--update-baseline` refreshes it), failing on throughput drop, latency
  growth, binary size/RSS growth or QUIC handshake failure.
- **Performance suite**: `make perf` / `python3 test/perf_suite.py ./webserver`
  reports c=1/c=20/c=100/c=200 keep-alive, connection churn, 64 KiB cached
  (writev), 1 MiB sendfile, 404/304/206, gzip, gateway auth+transform,
  signing, server CPU, syscall counts and bench_probe size/RSS/TLS/QUIC
  metrics; supports `--json` snapshots and `--compare before.json`. Latest
  local run: **376,563 req/s** static 1 KiB c=20, **339,132** c=100,
  **48,311** churn, **8,462.8 MiB/s** medium cached, **10,113 MiB/s** large
  1 MiB, **322,580** gateway-auth, **198,629** gzip, **154,547** signing;
  1,000 requests issued 1,029 reads + 1,000 writes + 45 epoll_ctl (down from
  2,029 reads, 2,044 epoll_ctl and 1,011 openat before the earlier pass).
- **Stability & benchmark matrix**: `make stability` runs
  `test/stability_probe.py` (soak, reload under keep-alive, admin lock,
  slowloris/idle/body timeouts, malformed requests, abrupt resets, large-file
  range/HEAD, max-connections, fd/RSS/PID/connection-table bounds; latest
  normal build **51 passed, 0 failed**), and `make bench-matrix` runs
  `test/bench_matrix.py` (15 Minnow scenarios, wrk p50/p99 tails, worker
  scaling, nginx/Caddy comparison; see `BENCHMARKS.md`).
- **Server comparison**: `test/compare_probe.py` benchmarks Minnow, nginx and
  Caddy (when installed) with the same 1 KiB static file and `ab -k`; the
  latest matrix run measured **Minnow 364,940 rps vs nginx 187,979 rps
  (1.94x) vs Caddy 118,121 rps (3.09x)** at c=20 (WSL2 loopback, 1 worker,
  `access_log off`/`log_level silent`; numbers vary by host/tool versions;
  full multi-scenario comparison in `BENCHMARKS.md`).
- **Memory checks**: `test/leak_probe.py` runs the live server under Valgrind
  with gateway/static/signing/large-sendfile/config-reload/malformed traffic
  and checks for definite/indirect leaks and memory errors (**7 passed,
  0 errors, 0 definite+indirect bytes** locally); `test/asan_probe.sh`
  compiles an ASan+UBSan server, checks live requests and runs the 2-second
  ASan stability soak (**5 passed, 0 reports** locally).
- **Static analysis**: `test/static_analysis.sh` (`make analyze`) runs Clang
  Static Analyzer over all C sources (**0 warnings across 32 files** locally;
  this work also fixed analyzer-found null/dead-store/padding/TE-validation
  issues) and includes a `cov-build` hook for Coverity when installed
  (Coverity not installed locally — skipped automatically).
- **Dependency scanning**: `test/dependency_scan.py` reports vendored mbedTLS
  3.6.5, detected OpenSSL, and pinned example Python requirements, and queries
  the OSV API for advisories (**0 known advisories** for mbedTLS 3.6.5,
  OpenSSL 4.1.1, fastapi 0.168.3, uvicorn 0.58.0 in the latest run; `--offline`
  performs version reporting only).
- **Tool installation**: `test/install_qa_tools.sh` installs Hypothesis and
  h2spec; Caddy, AFL++ and Coverity are optional (scripts detect them and skip
  with an explicit `SKIP` line). See `QA.md` for the latest command evidence.

### API gateway (API keys, rate limiting, request signing, transformations)

Gateway directives are configured per `server { }` block (a flat config uses
the implicit site; block-local like routes). All limits/keys are validated
fail-closed at startup with line-numbered errors:

    api_auth 1                       # require an API key (default 0)
    api_key client-one secret-one    # repeatable, max 16; id + secret (no spaces)
    api_key_header X-API-Key         # default; Authorization: Bearer/ApiKey also accepted
    rate_limit 100 60 ip             # max 3 rules per site; scopes ip|api_key|client
    rate_limit 1000 60 api_key
    rate_limit 50 60 client
    request_signing 1                # require X-MF-* HMAC-SHA256 signature
    signing_key signer1 sign-secret  # repeatable, max 16
    signing_max_skew 300             # seconds (default 300)
    request_header_remove X-API-Key
    request_header_set X-Gateway-Key $api_key_id
    response_header_set X-Gateway-Key $api_key_id
    response_header_remove X-Request-Id
    response_body_replace hello world

Processing order on every request (HTTP/1.1, HTTP/2, and the HTTP/3 static
bridge): API key auth -> rate limits -> request signature validation ->
request header transformation -> route/static dispatch -> response
transformations.

- **API key auth**: `X-API-Key` (or configured header), `Authorization: Bearer
  <key>` and `Authorization: ApiKey <key>` are supported. Secrets are compared
  in constant time over all configured keys; duplicate/oversized credential
  headers are rejected. Failures return `401` JSON
  (`{"error":"missing_api_key"|"invalid_api_key",...}`) with
  `WWW-Authenticate: ApiKey`; matched identity is available as
  `$api_key_id`. `api_auth 1` without `api_key` is a config error.
- **Rate limiting**: in-memory integer milli-token buckets per worker process
  (capacity = `limit`, refill = `limit` tokens per `window` seconds; table of
  256 entries per worker with oldest-entry eviction). Scopes: `ip` (client
  address), `api_key` (matched key id, falling back to IP when unauthenticated)
  and `client` (IP + key id). Duplicate scope rules are rejected. Denials
  return `429` JSON (`rate_limited`) with `Retry-After`, `X-RateLimit-Limit`
  and `X-RateLimit-Remaining: 0`. State is per worker, resets on restart; the
  same limits apply separately per site index.
- **Request signing (`v1`)**: require `X-MF-Key-Id`, `X-MF-Timestamp` (Unix
  seconds, decimal) and `X-MF-Signature: v1=<64 hex>`. The canonical string
  (UTF-8/raw bytes, no trailing newline) is:

        METHOD + "\n" + TARGET + "\n" + TIMESTAMP + "\n" +
        lowercase_hex(SHA-256(body)) + "\n" + KEY_ID

  The signature is `HMAC-SHA256(signing_key.secret, canonical_string)` (the
  body is the decoded request body, so chunked requests sign the payload).
  Timestamps outside `signing_max_skew` are rejected (`stale_timestamp`);
  malformed/missing/duplicate headers, unknown key ids and HMAC mismatches
  return `401` JSON (`missing_signature`, `unknown_signing_key`,
  `invalid_signature`) with `WWW-Authenticate: Minnow-Signature`. Signatures
  are checked in constant time. There is no replay cache inside the skew window
  (documented limitation — combine with rate limits/idempotent routes).
- **Request transformation**: `request_header_set <Name> <Value>` and
  `request_header_remove <Name>` rewrite/purge headers forwarded to proxy,
  FastCGI and WebSocket upstreams (and HTTP/2/HTTP/3 synthetic paths). Values
  expand `$api_key_id`, `$client_ip`, `$request_id`, `$method`, `$path` and
  `${...}` forms; runtime CR/LF/NUL injection is rejected fail-closed.
- **Response transformation**: `response_header_set`/`response_header_remove`
  rewrite buffered responses (static, errors, redirects, buffered
  proxy/FastCGI and HTTP/2/HTTP/3 static bridge) and support the same variables;
  `response_body_replace <match> <replacement>` performs literal replacement
  on buffered bodies with a `Content-Length` and no `Transfer-Encoding`,
  updating `Content-Length` automatically (capped at 32 MiB; chunked or
  streaming SSE bodies are left untouched). Header values with control
  characters, set/remove conflicts and removing `Content-Length` with body
  replacement are rejected at config load.
- **Errors and limits**: gateway failures return compact JSON bodies and
  still pass through configured response header transforms. Gateway
  auth/rate/signing runs before path-error responses, so unauthenticated or
  tampered requests cannot probe path decoding first. Keys, secrets and
  signature inputs are never logged. Request/response transforms are bounded
  and malformed upstream header lines are ignored safely. See `QA.md` and
  `test/gateway_probe.py` for the 46-check end-to-end matrix and
  `test/test_gateway.c` for SHA-256/HMAC RFC vectors and unit properties.

### Offloading routes (longest prefix match wins)

    proxy   <prefix> <address>            # HTTP reverse proxy
    fastcgi <prefix> <address> <script>  # FastCGI responder
    ws      <prefix> <address>            # WebSocket upgrade + frame tunnel

Example — offload `/node/*` to a Node app on port 3000, `/php/*` to
PHP-FPM on port 9000, and `/ws` to a WebSocket frame server on port 4000:

    proxy   /node 127.0.0.1:3000
    fastcgi /php 127.0.0.1:9000 /index.php
    ws      /ws 127.0.0.1:4000

Backend addresses must be literal IPs. The proxy forwards the original
headers plus `X-Forwarded-For`, `X-Forwarded-For-Server`, `X-Real-IP` and
rewrites `Host`/`X-Forwarded-Host`. The FastCGI path emits the standard
CGI-ish env (REQUEST_METHOD, REQUEST_URI, QUERY_STRING, SCRIPT_NAME,
SCRIPT_FILENAME, CONTENT_TYPE, CONTENT_LENGTH, REMOTE_ADDR, SERVER_PORT).

Responses with `Content-Type: text/event-stream` are **streamed straight
through**: the proxy de-chunks the upstream body and writes it to the client
socket as it arrives (with backpressure), so LLM token feeds reach the
browser live. The backend-phase deadline is an idle window, refreshed on
every backend byte, so long generations are never killed mid-stream.

### WebSocket routes (`ws`)

`ws` routes terminate RFC 6455 upgrades in the C server and tunnel the raw
frame stream to the backend, so the backend speaks frames directly without
implementing HTTP:

1. Validate `GET`, `Upgrade: websocket`, `Connection: Upgrade`, version 13
   and a 16-byte base64 `Sec-WebSocket-Key` (otherwise 400; non-upgrade
   requests get `426 Upgrade Required` with `Upgrade: websocket` and
   `Sec-WebSocket-Version: 13`).
2. Compute `Sec-WebSocket-Accept` = base64(SHA-1(key + GUID)) with the
   hand-written SHA-1 in `src/sha1.c`.
3. Connect to the backend and send one text line:
   `MFWS/1 <target> <client-ip>\n` (e.g. `MFWS/1 /ws?room=lobby 127.0.0.1\n`).
   The backend is a plain TCP listener that replies with raw WebSocket frames.
4. Answer `101 Switching Protocols` only after the backend connection is
   confirmed, then move bytes in both directions opaquely with 1 MiB
   backpressure buffers. Once established the tunnel has no idle deadline
   (the app owns pings); connect failures answer 502 and timeout before 101
   answers 504.

Frame masking, fragmentation, ping/pong and subprotocols are left to the
backend app (see `examples/ws-chat/server.js` for a zero-dependency server).

### HTTP/2 Support (Phase 4 — core streams working, extras in progress)

HTTP/2 (`http2 1`) enables concurrent HTTP/2 streams over TLS via ALPN `h2`
and over cleartext via prior-knowledge preface (`http2_prior_knowledge 1`,
RFC 9113 §3.3) or `Upgrade: h2c` compatibility for clients like curl `--http2`.
HTTP/1.1 and HTTP/2 clients coexist on the same listeners.

**Configuration directives:**

    http2 0                       # default off; set 1 to enable HTTP/2 on site
    http2_max_streams 128         # peer-initiated concurrent stream cap (1-8192)
    http2_max_header_list 64k     # decoded header-list size cap
    http2_prior_knowledge 1       # h2c prior-knowledge preface (requires http2 1)
    tls_alpn h2,http/1.1          # ALPN protocols; h2 entry requires http2 1

`tls_alpn` entries containing `h2` now **require `http2 1`** in the same
resolved site scope (fail-closed config error otherwise) so ALPN can never
negotiate `h2` while the connection parser expects HTTP/1.1. `http2_max_*`
line markers are per-scope so global knobs do not leak false validation
errors into unrelated `server { }` blocks.

**Working end-to-end (covered in `test/run_tests.sh` and `test/h2_probe.py`):**

- ✅ **Full RFC 7541 HPACK** (`src/hpack.c`): Huffman encode/decode, dynamic
  table with exact size accounting (+32 overhead), eviction, SETTINGS table
  size limits and Dynamic Table Size Update instructions, all four field
  representations; verified byte-for-byte against all 16 official RFC 7541
  Appendix C vectors (including encoder byte-exactness for C.3/C.4).
- ✅ **HTTP/2 frame codec & builders** (`src/http2.c`): RFC 9113 framing,
  PADDED/PRIORITY stripping, SETTINGS validation/application, WINDOW_UPDATE
  overflow checks, unknown frame tolerance, SETTINGS ACK, PING ACK, RST_STREAM,
  GOAWAY, HEADERS + CONTINUATION splitting for outbound responses.
- ✅ **Stream multiplexer & flow control** (`src/server.c`): per-connection
  bounded stream table, HEADERS+CONTINUATION assembly, DATA request body
  accumulation with connection/stream WINDOW_UPDATE receive flow control,
  response DATA flow control respecting connection and stream send windows
  and peer `MAX_FRAME_SIZE`, HPACK kept in sync across refused streams,
  concurrent-stream cap enforcement (`REFUSED_STREAM`), stream error isolation
  (`RST_STREAM`) vs connection errors (`GOAWAY`), and Rapid Reset budgets
  (CVE-2023-44487 -> `ENHANCE_YOUR_CALM`). `SETTINGS_HEADER_TABLE_SIZE`
  reduction from peer emits the required table-size update on next response.
- ✅ **Dispatch integration**: static files (in-memory and large-file
  `pread`/sendfile-class streaming, byte ranges and preconditions), HTTP
  reverse proxy (GET/POST bodies, upstream 4xx/5xx status passthrough and
  client h2 trailers forwarded upstream as chunked trailers), FastCGI (query
  strings and POST bodies), SSE streaming (`text/event-stream` delivered as
  live DATA frames without closing the TCP connection afterward) and
  `103 Early Hints` over h2. Runs across multiple `SO_REUSEPORT` workers and
  logs `HTTP/2` in request lines.
- ✅ **Extended CONNECT WebSocket over HTTP/2 (RFC 8441)**: server advertises
  `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`; `CONNECT` + `:protocol = websocket`
  requests on `ws` routes get HTTP/2 `:status: 200` HEADERS (no HTTP/1 `101`
  or `Sec-WebSocket-Key` exchange, per RFC 8441 §5) and tunnel RFC 6455 frame
  bytes inside flow-controlled h2 DATA frames through `src/ws.c` to the same
  `MFWS/1` backend. Tunnels run **concurrently** with other HTTP/2 requests
  on the same connection (dedicated epoll tags per tunnel), apply per-stream
  flow-control backpressure (`WINDOW_UPDATE` withholding), and close on
  `END_STREAM` (orderly) or `RST_STREAM(CANCEL)` (reset) without disturbing
  other streams. Reverting `ENABLE_CONNECT_PROTOCOL` 1→0 is rejected per
  RFC 8441 §3. `ws_create_h2` in `src/ws.c` supports this mode.
- ✅ **RFC 9218 priority urgency scheduling**: `Priority` header `u=0..7`
  urgency values are parsed (default urgency 3 per RFC 9218 §4) and READY
  streams are dispatched in urgency order (lower numeric value first, ties
  by stream id). Malformed priority values fall back to default.
- ✅ **Multi-protocol ALPN**: fixed OpenSSL ALPN wire builder length math so
  `tls_alpn h2,http/1.1` builds valid ALPN wire format; `http2 1` with
  `tls_alpn h2,http/1.1` serves both HTTP/2 and HTTP/1.1 on one TLS port.

**Remaining Phase 4 follow-ups (non-core):**

- 🔄 **External conformance & fuzzing**: run `h2spec`/`nghttp` interop and
  extend the Phase 7 fuzz-lite harness to target CONTINUATION and WS tunnel
  framing specifically (HPACK/HTTP-2 frame codecs and HTTP/3/QUIC parsers are
  already covered). Server push (`PUSH_PROMISE`) is intentionally not
  implemented (disabled per RFC 9113). Priority incremental weighting beyond
  dispatch-order urgency and upstream FastCGI trailer parameters are minor
  future polish.

Runnable demo: `examples/http2_demo/` (`sh examples/http2_demo/start.sh`),
with browser protocol badge and parallel-vs-sequential fetch timings.

### Runtime control and stats

Runtime control is enabled by default. It creates a mode-0600 Unix socket
(default `/tmp/mfws-admin-<uid>.sock`), a shared-memory control block created
before fork, and an admin loop thread in each worker. Configure the socket
path or turn runtime control off in the global section:

    admin_listen /run/minnow-admin.sock   # custom Unix socket path
    admin_listen none                     # disable runtime control

The same binary is also the CLI client (the first argument is an admin verb
when it is not a readable config path). Socket selection: `--admin <path>`
(or `-a <path>`) overrides `MFWS_ADMIN`, which overrides the default
`/tmp/mfws-admin-<uid>.sock`:

    ./webserver --admin /tmp/minnow-tls-pq-admin.sock ping   # explicit socket
    MFWS_ADMIN=/tmp/minnow-tls-pq-admin.sock ./webserver ping # via environment
    ./webserver ping                 # default /tmp/mfws-admin-<uid>.sock
    ./webserver list                 # per-site state, counters, listen addrs
    ./webserver status <site>        # full resolved settings for one site
    ./webserver stats                # workers, connections, requests, bytes
    ./webserver conns                # live connection table
    ./webserver pause <site>         # new requests get 503 + Retry-After
    ./webserver resume <site>        # back to running (alias: enable)
    ./webserver drain <site>         # drain state: new requests get 503
    ./webserver undrain <site>       # back to running
    ./webserver log_level [silent|error|warn|info|debug]
                                     # runtime verbosity (all workers)
    ./webserver log_format [common|json]
                                     # runtime request log format (all workers)
    ./webserver reload [path]       # re-read the config file (hot reload)
    ./webserver quit                 # graceful shutdown of all workers

`<site>` is a site index or a `server_name` from the config. Pausing or
draining a site replies `503 Service Unavailable` with `Retry-After: 5` to
new requests, while established keep-alive connections, cached responses and
WebSocket tunnels survive; the next request is served normally after
`resume`/`enable`/`undrain`. If the control block or admin socket cannot be
created, the server continues without runtime control.

`reload [path]` (admin command or CLI verb) re-reads the config file and
swaps the global config without a restart. Scope: the site count, the
listener set (listen/tls_listen addresses), the per-site cache policy
(cache_bytes, cache_file_max, cache_entries, cache_revalidate,
max_header, max_body), the timing knobs (header_timeout,
backend_timeout), the TLS policy, and the global workers/max_connections
must be unchanged; live connections keep their site identity (index)
and their Site*/Cache* pointers are re-validated against the new site
table. Everything else per-site (root, index, server_name list,
strict_host, routes, HTTP/2 settings, early_hints, redirect URL,
log_level/log_format) may change and takes effect immediately (a runtime
log_level/log_format override, once set, still wins until restart).

The swap propagates to every worker process: the admin command stores
the config path and bumps a generation counter in the shared control
block; each worker notices the change in its event loop, re-reads
the config file and swaps its own copy (re-pointing its live
connections' Site*/Cache* pointers, same site index).

`tools/pause_test.py` is a manual smoke test for pause/resume/drain/quit
against a server on `127.0.0.1:18091`.

## Architecture

- One epoll loop per worker process (level-triggered), forked `workers`
  times; each worker owns its listening socket (`SO_REUSEPORT`, with
  `EPOLLEXCLUSIVE` attempted and fallen back gracefully).
- Requests are parsed incrementally; pipelined remainders are compacted
  and served in the same connection loop.
- Static responses: bounded LRU cache; small files buffered in memory,
  large files streamed with `sendfile()`; ETag/Last-Modified -> 304/HEAD.
- Backends are nonblocking state machines driven by the same epoll loop;
  timeouts are a deadline-sorted list that also sets `epoll_wait`'s
  timeout (no timerfd, no extra threads).
- WebSocket tunnels (`src/ws.c`) share the same loop: backend connect,
  preamble, 101 flush and both byte pumps are nonblocking with bounded
  pending buffers (`c2b`/`b2c`, 1 MiB each).
- HTTP/2 (`src/http2.c`, `src/hpack.c` + `src/server.c`): RFC 9113 frame
  codec/builders, RFC 7541 HPACK (Huffman + dynamic table) and a stream
  multiplexer with flow control mapping onto static/proxy/FastCGI/SSE
  dispatch; RFC 8441 Extended CONNECT WebSocket tunnels and RFC 9218
  urgency ordering included.
- QUIC/HTTP/3 (`src/quic.c`, `src/quic_recovery.c`, `src/qpack.c`,
  `src/http3.c` + `src/server.c`): UDP listeners in the same epoll workers,
  QUIC v1 packet protection/Retry/anti-amplification, RFC 9002 loss recovery
  and CUBIC, QPACK, HTTP/3 static bridge, QUIC/HTTP Datagrams and WebTransport
  draft-17 sessions/capsules. TLS backend specifics stay in `src/tls/`.
- Large cleartext file responses stream through a direct nonblocking
  `sendfile()` loop; connections use a 64-byte-aligned slab and QUIC transient
  records use zero-on-alloc pools.
- DEFLATE/zlib/gzip (`src/deflate.c`): dependency-free stored, fixed-Huffman
  and dynamic-Huffman compressor shared by cached static gzip and buffered
  upstream gzip.
- Closed connections are reaped after the whole epoll batch: one batch can
  carry events for both the client and backend fd of the same connection.
- The header-block end search and URL plain-run scan use runtime-dispatched
  SIMD (`src/simd.c`: AVX-512 when CPUID+XCR0 allow, then AVX2, SSE2, scalar)
  with portable C fallbacks elsewhere.

## Testing

`make test` runs `test/run_tests.sh` (492 checks with the default mbedTLS
backend, 481 with `TLS_BACKEND=openssl` on OpenSSL 3.0.13, 548 on OpenSSL
4.1.1 built without zlib, and 558 when linked against an OpenSSL ≥ 4.0 built
with `zlib`/`zlib-dynamic` that enables live RFC 8879 wire compression checks
instead of startup-rejection checks; check counts are backend-aware): it starts a Node proxy backend, a
Python FastCGI responder, the Node WebSocket chat backend and a Python SSE
backend from `test/`, runs the server on `127.0.0.1:18080` with
proxy/fastcgi/ws routes, and checks static serving, 304/HEAD, traversal
blocking, sendfile integrity, keep-alive reuse, cache revalidation on file
replace/delete, proxy body/status passthrough, FastCGI framing (including
SCRIPT_FILENAME normalization of `..` components), the full
WebSocket chat protocol through the tunnel (`test/ws_probe.py`: handshake
accept, welcome, broadcast, reactions, fragmented frames, ping/pong,
presence/rename, leave) plus 426/400/502 handshake edges, live SSE
de-chunking/passthrough (`test/sse_probe.py`) plus an abrupt-disconnect
storm regression (`test/sse_backend.py`), and name-based vhosts with
strict_host 421 semantics on 18090/18092. Logging coverage checks
X-Request-Id echo/log IDs, `common` and JSON request lines
(client address, real `Referer`/`User-Agent`, `""` for absent headers with
no dash placeholders, quote/backslash escaping, proxied backend response
status/body-byte logging), config `log_format json`, `--admin` CLI socket
selection and error diagnostics,
per-site `log_level`/`log_format` (common, JSON and suppressed sites), and
runtime `log_level`/`log_format` propagation across two workers (override
bits, silent suppression, per-site override precedence), plus the HTTP
redirect directive and zero-downtime reload propagation/validation on
18083/18087. Codec unit checks run the 16 RFC 7541 Appendix C vectors
(official HPACK byte streams, Huffman coding, table evictions and size
updates) and HTTP/2 frame parser/builder edge cases; config/HTTP checks also
verify `tls_alpn h2` fail-closed validation and `early-hints` 103→200 delivery
and per-site `0` override. HTTP/2 end-to-end tests run curl `--http2`,
`--http2-prior-knowledge` and HTTPS ALPN h2 (static, 300 KB streaming, proxy
POST 200 KB and 404 passthrough, FastCGI GET/POST, two workers) plus
`test/h2_probe.py` (24 wire checks: multiplexed concurrent streams,
CONTINUATION assembly, receive flow control, HPACK table-shrink and refused-
stream state sync, concurrent-stream `REFUSED_STREAM`, Rapid Reset /
CONTINUATION / oversize-frame / invalid-settings / idle-RST / PUSH_PROMISE
GOAWAY codes, PING/SETTINGS ACKs, SSE-then-next-stream connection reuse,
RFC 9218 priority order, h2 request trailer forwarding to upstream
`req.trailers`, and RFC 8441 Extended CONNECT WS welcome/ping/pong, WS+HTTP
multiplexing on one socket, tunnel close/conn reuse, and `RST_STREAM(CANCEL)`).
`test/http_semantics_probe.py` adds 34 Range/conditional checks (single,
suffix, open-ended, coalesced and multipart ranges, large-file streaming
slices, 416/malformed handling, over h2c and TLS-h2; `If-Match` strong vs
`If-None-Match` weak, `If-Modified-Since`, `If-Unmodified-Since` including
RFC 850 dates and invalid-date tolerance, precedence matrix, `If-Range`).
`test/upload_cache_probe.py` adds 25 upload/chunked/cache checks (raw 100-continue
handshake timing before body send, curl `Expect` libcurl interop, 100 omission
when body already sent, oversized CL 413 without 100, chunked extensions,
chunked trailers forwarded upstream, FastCGI chunked body decode, pipelined
request after chunk trailer wire offset, TCP-fragmented chunk/100/trailers,
`TE+CL` smuggling 400 + connection close, duplicate/list `Transfer-Encoding`
400, non-chunked coding 501, bad hex/CRLF/forbidden-trailer/obs-fold 400s, and
`Cache-Control` `no-cache`/`max-age=0`/`no-store`/`Pragma` freshness and
quote-safety checks on `cache_revalidate 0`). The PHP `php-guestbook` sample is
also exercised with chunked and `Expect: 100-continue` form POSTs end-to-end.
`test/test_deflate.c` adds 10 DEFLATE unit groups (checksums, stored/fixed/
dynamic blocks decoded by an independent RFC 1951 canonical-Huffman inflate
decoder, zlib FCHECK/Adler-32 framing, gzip CRC-32/ISIZE framing, 32 KiB window
wraparound, block/match boundary sizes, deep 15-bit Huffman length limiting,
append/determinism) and is part of `make test-codecs`.
`test/gzip_probe.py` adds 40 compression end-to-end checks covering q-value
negotiation (`*`, `identity;q=0`, `*;q=0` explicit override, empty field, `x-gzip`,
406 matrix), MIME and min/max size thresholds, incompressible fallback with
negative caching, `HEAD`, `Range` over identity, variant `ETag` preconditions
and `304` headers, cache refresh, `.br`/`.zst`/`.gz` sidecars decoded by real
`libbrotlidec`/`libzstd`/`gzip` (and client `q` priority over server order),
`prefer_precompressed` / `precompressed` knobs, large sidecar streaming
(`sendfile`, TLS `pread` and h2 `pread`), h2c/ALPN-h2 compression, libcurl
`--compressed` interop, and dynamic gzip of Node proxy JSON, custom upstream
`ETag`/`Vary`/`no-transform`/already-encoded/404/binary cases, FastCGI bodies
and h2 proxied responses. The `http2_demo` and `php-guestbook` sample apps are
also exercised with real compressed responses.
`test/dict_probe.py` adds 20 RFC 9842 wire checks (decoded with real
`libbrotlidec` Shared Brotli prefix dictionaries and `libzstd` raw dictionaries)
plus 3 fail-closed `use_as_dictionary` config validation checks (regex pattern
metacharacters, non-`/` dictionary URL, >4 rules — all `path:line:` errors).
The wire checks cover `Use-As-Dictionary` and fresh `Cache-Control` on the
dictionary resource, `Link`/`Vary` on targets, `dcb`/`dcz` encoding and
decompression to byte-identical targets, RFC §2.2's literal example base64
hash parsing, `Dictionary-ID` required/optional/mismatch/malformed escapes and
`\"`/`\\` round-trip, wrong-hash fallback and `406` when `identity` refused,
10 malformed `Available-Dictionary` Byte Sequence cases (including non-zero pad
bits and 2 KB garbage), client `q`-value ranking across delta and non-delta
codings, rogue `.dcb` outside matching URL patterns never served, exact glob
boundary match, `dcb` `304` with `Content-Encoding`/`Vary`/`Link`, false-`304`
prevention across mismatched `Dictionary-ID`, `Range`/`HEAD` behavior, h2c and
TLS ALPN `h2` deltas, large sidecar fd streaming, and non-dictionary sites
emitting no dictionary headers or codings. The `dict_delta_demo` sample is also
verified end-to-end with `probe.py` (41,058 B v2 bundle compressed to ~165 B `dcz`
and ~159 B `dcb`).
`test/cert_comp_probe.py` adds backend-aware RFC 8879 checks (5 on every
backend, 15 when `cert_compression_zlib=1` and `mldsa=1`): invalid directive
value and plaintext-scope rejection with line numbers, `tls_cert_compression 0`
and omitted-default uncompressed `Certificate` delivery, and on unsupported
builds `tls_cert_compression 1` fail-closed with a line number. On zlib-enabled
OpenSSL 4.1.1 it verifies real `CompressedCertificate` (type 25) frames via
`s_client -msg` with Python `zlib.decompress` and full TLS 1.3 `certificate_list`
structure/DER match, strict `clen < ulen` size benefit, `-no_rx_cert_comp` and
Python `ssl` non-advertising client opt-out, per-SNI vhost compression flags,
distinct RSA SNI cert compression, ALPN `h2` and HTTP/1.1 negotiation, TLS 1.2
unaffected, ML-DSA-65 SAN cert compression by our hand-rolled compressor
decoded to exact ML-DSA DER with valid ML-DSA handshake, independent classical
slot compression on the same dual-cert site, and the bare ML-DSA size-benefit
invariant.

The TLS section runs `test/tls_probe.py` against name-vhost HTTPS listeners
using the fixtures in `test/tls/` (ECDSA alpha, RSA beta, wildcard, encrypted
key, CRL, OCSP response, ML-DSA-65 `pq.crt`/`pq.key`, mismatch/encrypted PQ
keys): TLS 1.2/1.3 handshakes, all six
TLS 1.2 suites and all three TLS 1.3 suites, server cipher preference, groups
X25519/P-256/P-384 (P-521 rejected), CBC/static-RSA/DHE/TLS-1.1 rejection,
SNI cert selection incl. wildcard/default/no-SNI, ALPN preference and fatal
no-overlap alert, per-site and global `tls_min_version 1.3`, keep-alive,
pipelining, 200 KB file integrity, plaintext/garbage sent to TLS ports,
session tickets on/off (TLS 1.2 + 1.3 via `openssl s_client`), HTTPS
proxy/WebSocket/SSE routes against the live backends, relative config-dir
path resolution, valid/invalid CRL, OCSP stapling (OpenSSL) or fail-closed
OCSP (mbedTLS), and fail-closed startup checks for invalid/encrypted
material, mismatched cert/key, missing files and every rejected TLS
directive. PQ coverage adds capability-gating checks (mbedTLS KEM-only,
OpenSSL 4.1.1 KEM+ML-DSA, 3.0.13 fail-closed), all six hybrid/raw ML-KEM
groups plus retained classical groups, default hybrid preference, HRR,
unsupported-group rejection, malformed key-share `illegal_parameter` probes,
TLS 1.2 rejection of PQ-only groups, dual-cert ML-DSA vs classical selection
with and without SNI plus SNI isolation, relative PQ path resolution, and fail-closed wrong-type/
mismatched/encrypted/malformed PQ material.

**Phase 6/7 + gateway testing**: `make test-codecs` runs standalone unit
suites for HPACK/HTTP/2, QPACK (8 groups), HTTP/3 (11 groups), DEFLATE, SIMD
dispatch/URL/header-end equivalence, slab/pool/aligned allocation, io_uring
(async read/write/splice), API gateway (SHA-256/HMAC, auth, rate limit,
signing, transforms; 6 groups), QUIC codecs/DATAGRAM/RESET_STREAM_AT, QUIC
recovery/CUBIC and RFC 9001 packet protection. Integration coverage is in
`test/quic_udp_probe.py` (UDP listener/version/Retry/amplification probes),
`test/quic_tls_probe.py` (real OpenSSL 4.1.1 `s_client -quic -alpn h3`
handshake), `test/http3_probe.py` (30 HTTP/3 GET/HEAD/Range/404/POST/concurrent/
malformed/WebTransport/datagram checks via `test/h3_client.c`),
`test/ech_probe.py` (14 ECH/HPKE checks) and `test/gateway_probe.py` (46
gateway checks covering HTTP/1.1, HTTP/2 prior-knowledge, proxy request
transforms, response transforms, per-IP/per-API-key limits, signing/tamper/
stale/unknown/malformed cases and config fail-closed validation). `make fuzz`
runs the ASan/UBSan fuzz-lite harness; `make test-qa` adds Hypothesis,
h2spec, libFuzzer, Valgrind, ASan/UBSan, Clang analyzer, OSV and benchmark
regression/comparison gates. The suites are capability-aware, so
non-QUIC/ECH backends still verify fail-closed behavior instead of skipping
silently.

`make test-pq` and
`make test-dsa` run the reduced NIST ACVP KAT subsets (42 ML-KEM and 79
ML-DSA checks across all parameter sets). The script needs `openssl` CLI in
addition to node/python3; PQ negotiation/dual-cert tests use a PQ-capable
OpenSSL 3.5+ CLI (the suite finds one on PATH or at
`$HOME/.local/bin/openssl`, and prints a skip notice if none exists). Run it
against both builds with:

    make TLS_BACKEND=mbedtls && make test
    make TLS_BACKEND=openssl && make test
    make TLS_BACKEND=openssl OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1 && make test

## Sample applications

All fourteen samples live under [`examples/`](examples/README.md), each in its
own folder with a README, config and run scripts. Web apps have two scripts —
`start-backend.sh` and `start-frontend.sh` (the C webserver is the front door
serving the UI and offloading to the backend); the static gallery, TLS demos,
microservices gateway and zero-downtime reload demo ship a `start.sh` (plus
helper probe/reload scripts where useful). The HTTP/2 demo ships a `start.sh`.
The all-in-one demo hosts every app
front door from ONE webserver process via `server { }` blocks.

| Port | Example | What it shows |
|------|---------|---------------|
| 8080 | `examples/webui/` | LLM chat: React 19 + Tailwind v4 + Vite UI, Node backend proxies `/api`; SSE streaming of LLM completions |
| 8081 | `examples/php-guestbook/` | PHP 8.3 via php-fpm/FastCGI on 9001, sessions, PRG, JSON API |
| 8082 | `examples/cgi-retro/` | C CGI/1.1 app via fcgiwrap on 9003, deliberately 1996 Web 1.0 |
| 8083 | `examples/ws-chat/` | WebSocket chat: `ws` route on 8083, raw RFC 6455 frame backend on 4000, modern glass UI |
| 8084 | `examples/sse-dashboard/` | Live metrics dashboard via SSE `/events` + `/api`, Node backend on 4001 |
| 8085 | `examples/static-gallery/` | Seven static showcase pages served from cache: Canvas game, WebGL shader, Web Audio synth, SVG/SMIL orrery, 827-byte Wasm Mandelbrot kernel, offline-first encrypted PWA vault, retro 1996 homepage |
| 8086 | `examples/fastapi-inventory/` | Parts Bin stock inventory: Python 3.12 FastAPI + Uvicorn + SQLite (WAL) backend on 4002, C server proxies `/api`, transactional stock adjustments |
| 8087 | `examples/sinatra-linkloom/` | Linkloom link shortener: Ruby 3.2 Sinatra + WEBrick + SQLite backend on 4003, C server proxies `/api` + `/r`, redirect audit trail |
| 8092 | `examples/zero_downtime_reload/` | Zero-downtime reload demo: `reload` swaps `site-a/` → `site-b/` and `common` → JSON request logs without dropping requests; `reload-demo.sh` streams traffic through a live reload |
| 8094, 8444 | `examples/tls_pq_demo/` | HTTP→HTTPS redirect 8094 → HTTPS 8444; SNI vhosts for ECDSA P-256/P-384 and RSA-2048/3072; hybrid/raw ML-KEM groups; with an OpenSSL ≥ 3.5 build + `webserver-pq.conf`, `mldsa44.local` is the default (and `localhost`) dual-cert vhost plus ML-DSA-65/87 vhosts (ML-DSA cert needs client ML-DSA signature support; otherwise classical fallback); per-site JSON logging, runtime logging control and `probe.sh` |
| 8098 | `examples/dict_delta_demo/` | RFC 9842 Compression Dictionary Transport: `Use-As-Dictionary` on v1 bundle, `Link`/`Vary` on v2, `Available-Dictionary` + `Dictionary-ID` negotiation of `.dcz`/`.dcb` deltas (~165 B delta for a 41 KB bundle), offline `make_sidecars.py` generator and `probe.py` |
| 8096, 8446 | `examples/http2_demo/` | HTTP/2 (`http2 1`, RFC 7541 HPACK) over h2c prior knowledge + `Upgrade: h2c` on 8096 and TLS ALPN `h2` on 8446 with HTTP/1.1 fallback; parallel fetch timing UI; dynamic gzip (`style.css`) and precompressed `.gz` sidecar (`app.js`) demo, `start.sh` |
| 8095, 8445 | `examples/microservices_gateway/` | HTTP→HTTPS redirect 8095 → 8445; one TLS API gateway with SNI vhosts `stable.local`/`canary.local` proxying two Python JSON microservices on 9101/9102; per-site logs, runtime logging; zero-downtime `reload` promotes `canary-v2/` |
| 8443 | `examples/tls_demo/` | HTTPS + SNI demo: one process, alpha.local (ECDSA P-256, TLS 1.2+) and beta.local (RSA-2048, tls_min_version 1.3), ALPN, self-signed cert generator |
| 8080-8087, 8090-8091 | `examples/all-in-one/` | Multi-site demo: ONE config, ONE process, ten front doors — all app front doors 8080-8087 plus name vhosts on 8090 (a.local/b.local/*.local) and `strict_host 421` on 8091 |

Each script is idempotent, frees only the ports it owns, starts its process
detached with `setsid nohup`, and waits until that port answers. Logs go to
`/tmp/minnow/`. Typical run from the repository root (after `make`):

```sh
sh examples/webui/start-backend.sh
sh examples/webui/start-frontend.sh
# open http://127.0.0.1:8080/

sh examples/tls_pq_demo/start.sh       # probe: sh examples/tls_pq_demo/probe.sh
sh examples/microservices_gateway/start.sh
sh examples/zero_downtime_reload/start.sh
sh examples/zero_downtime_reload/reload-demo.sh
```

Logging is editable in config (`log_level` / `log_format`, global or per
site) and at runtime on each demo's admin socket; the `tls_pq_demo`,
`microservices_gateway` and `zero_downtime_reload` READMEs list the exact
commands (`MFWS_ADMIN=... ./webserver log_level ...`, `log_format ...`,
`status <site>` and config `reload`). `tls_pq_demo` and
`microservices_gateway` include self-signed certs/cert generation for local
HTTPS demos.

No npm install is needed to run any sample: the Node backends use only core
modules and the webui's `frontend/dist` bundle is prebuilt (its
`node_modules` is not shipped; `npm ci && npm run build` rebuilds it). The
FastAPI example auto-creates a venv from its pinned `requirements.txt`, and
the Sinatra example auto-installs its gems into a project-local directory —
both happen on first `start-backend.sh`. See `examples/README.md` and each
sample's README for endpoints, ports and file layouts.

## Benchmarks (WSL2 x86_64, loopback, 1 worker unless noted)

See `BENCHMARKS.md` for the full methodology, scenario matrix, worker-scaling
and nginx/Caddy comparison, wrk tail-latency observations and limitations.
Latest local summary:

| scenario | result |
|---|---:|
| static 1 KiB keep-alive c=20 | 376,563-384,192 req/s |
| static 1 KiB keep-alive c=100 / c=200 | 339,132-361,899 / 270,927-308,214 req/s |
| connection churn c=20 | 47,423-48,311 req/s |
| medium 64 KiB cached c=20 | 129,060-135,405 req/s (~8.1-8.5 GiB/s) |
| large 1 MiB direct sendfile c=8 | 8,845-10,113 req/s (~8.6-10.1 GiB/s) |
| 404 / 304 / 206 range c=20 | 246,678-252,186 / 243,191-256,168 / 277,829-287,562 req/s |
| dynamic gzip / gzip sidecar c=20 | 198,629-200,481 / 271,199 req/s |
| gateway auth+transform / signing c=20 | 322,580-336,097 / 154,547-155,183 req/s |
| TLS 1.3 keep-alive c=20 (`ab` OpenSSL) | 109,497 req/s |
| wrk static 1 KiB c=20 (closed loop) | 283,402 req/s; p50 36 us, p99 188 us |
| wrk mixed 5 paths c=20 (closed loop) | 38,165 req/s; p50 276 us, p99 1,260 us |
| vs nginx 1.24.0 (1 KiB c=20) | 364,940 vs 187,979 req/s (1.94x) |
| vs Caddy 2.11.9 (1 KiB c=20) | 364,940 vs 118,121 req/s (3.09x) |
| 1 MiB vs nginx / Caddy | 9,353 vs 10,163 (0.92x) / 8,130 (1.15x) req/s |

Probe (`python3 test/bench_probe.py ./webserver 800`, OpenSSL 4.1.1,
1 worker, 4 Python client threads, 1 KiB file, WSL2 loopback; client-bound):

| metric | value |
|---|---|
| binary size (unstripped / stripped) | 422,960 B / 383,136 B |
| idle RSS (TLS/QUIC probe config) | 9,284 KiB (~9.1 MiB; plain perf suite 5,592 KiB) |
| HTTP/1.1 keep-alive (Python probe) | 17,447 req/s (~18.4 MiB/s) |
| TLS 1.3 keep-alive (Python probe) | 17,062 req/s (~18.0 MiB/s) |
| QUIC handshake via `openssl s_client -quic` | 84.8 ms avg over 10/10 successful handshakes (includes CLI spawn) |

Backend-bound examples (FastCGI Python responder ~4.9k req/s, Node proxy
~13.6k req/s at c=20) measure the test daemons, not Minnow core; the server
adds no measurable overhead over a raw echo server at those rates.

## Limits

- Request bodies are bounded by `max_body` and fully buffered before dispatch
  (no streaming upload relay to upstreams yet). `Transfer-Encoding: chunked`
  is decoded in place; non-chunked transfer codings are `501`, TE+CL / duplicate
  or comma-list `Transfer-Encoding` are `400` (connection closed). Static cache
  is per worker process.
- One upstream connection per client request (no upstream connection pool).
- Backend addresses must be literal IPs; no DNS resolution.
- HTTP/2 (`http2 1`) multiplexes streams with HPACK and flow control, runs
  through static/proxy/FastCGI/SSE dispatch, supports RFC 8441 Extended
  CONNECT WebSocket tunnels and RFC 9218 urgency ordering; server push is
  intentionally not implemented and `Upgrade: h2c` is retained for
  compatibility. HTTP/3 (QUIC) requires an OpenSSL >= 3.5 backend (tested
  4.1.1); mbedTLS 3.6.5 and OpenSSL 3.0.13 fail closed. HTTP/3 serves static
  routes (GET/HEAD/Range/conditional/errors); proxy/FastCGI/WebSocket routes
  return 501. The QPACK encoder is literal-only (server advertises dynamic
  table capacity 0) while the decoder supports the full dynamic table and
  encoder-stream instructions. WebTransport follows draft-17: client bidi
  streams and datagrams are echoed, server-initiated streams are not exposed,
  and flow-control capsules are parsed/validated but session-level limits are
  not fully enforced; native QUIC DATAGRAM wire interop remains unit/codec-
  tested because OpenSSL's client API lacks datagram send/receive. 0-RTT has
  no external anti-replay cache/ticket-age policy; enable `tls_early_data 1`
  only for idempotent routes.
- Dynamic compression supports `gzip` only (Brotli/Zstandard content codings
  are served from precompressed `.br`/`.zst` sidecars, and RFC 9842 `dcb`/`dcz`
  deltas from precomputed `.dcb`/`.dcz` sidecars; on-the-fly Shared Brotli or
  Zstandard encoding is not linked into the server). Dynamic `gzip` is
  whole-body on cached/compressible static files and buffered non-SSE upstream
  bodies (not streaming uploads or SSE). Byte ranges are served over identity
  representations.
- Built-in TLS 1.2/1.3 uses the fixed AES-256/128-GCM and ChaCha20-Poly1305
  suites. TLS 1.3 key exchange uses the fixed group order above
  (hybrid/raw ML-KEM plus X25519/P-256/P-384, capability-gated); TLS 1.2
  keeps the classical groups only.
- Post-quantum authentication (`tls_cert_pq`/`tls_key_pq`) requires the
  OpenSSL ≥ 3.5 backend; mbedTLS and older OpenSSL fail closed at startup.
  Raw ML-KEM groups follow a working-group draft (values isolated in
  `src/crypto/kem_ml.h`). SLH-DSA is deferred.
- API gateway rate limits are per worker process (not shared across forked
  workers or nodes), stored in a bounded 256-entry table; restart/reload resets
  counters. Request signing validates HMAC/timestamp skew but has no replay
  cache within the skew window. Response header/body transformations apply to
  buffered responses (static, errors, buffered proxy/FastCGI, HTTP/2 and the
  HTTP/3 static bridge); streaming SSE responses and chunked bodies are not
  body-rewritten. API key/signing secrets live in the config file (plaintext)
  and are never logged. Gateway request transformation feeds upstream
  proxy/FastCGI/WebSocket backends; HTTP/3 proxy/FastCGI/WS routes remain 501.
- QA automation detections are explicit: AFL++ and Coverity hooks exist in
  `Makefile`/`test/run_qa.sh`/`test/static_analysis.sh` but those proprietary/
  external tools are optional; libFuzzer, Clang Static Analyzer, Valgrind,
  ASan/UBSan, Hypothesis, h2spec, OSV and nginx/Caddy comparison were run
  locally. h2spec strict mode (`MF_H2SPEC_STRICT=1`) is opt-in; the default
  standard suite passes 145/145.
- ECH requires OpenSSL >= 4.0 with both `tls_ech_config` and `tls_ech_key`;
  mbedTLS and older OpenSSL fail closed. The ECH context is shared across
  sites (including SNI selection); HPKE/EVP internals are the TLS backend's
  responsibility.
- AVX-512 SIMD paths are compiled via target attributes and only dispatched
  when CPUID and OS XCR0 permit; the current WSL2 test host lacks AVX-512 so
  runtime tests exercise the AVX2/SSE2 fallbacks and the dispatcher invariants
  (AVX-512 hardware execution is pending AVX-512 hardware).
- Client-certificate (mTLS) enforcement is not wired yet: `tls_crl` is parsed
  into the verify store and malformed CRLs fail startup, but no client
  certificate is required yet. `tls_ocsp_staple` is a static DER file
  and is supported on the OpenSSL backend only; the vendored mbedTLS profile
  has no server stapling API and fails closed at startup.
- TLS certificate compression (`tls_cert_compression`) is limited to TLS 1.3
  `zlib` on OpenSSL ≥ 4.0 built with zlib (`brotli`/`zstd` cert compression
  algorithms and mbedTLS server cert compression are not implemented; clients
  not advertising zlib transparently receive uncompressed certificates).
- WebSocket support is an opaque `ws` frame tunnel: the server handles the
  HTTP/1.1 upgrade or HTTP/2 RFC 8441 Extended CONNECT, then tunnels frames
  to the `MFWS/1` backend; extensions (permessage-deflate), subprotocol
  negotiation and frame validation belong to the backend.

## License

Apache License 2.0 — see [LICENSE](LICENSE). The vendored Mbed TLS copy in
`third-party/mbedTLS/` is also Apache-2.0 (see `third-party/mbedTLS/LICENSE`).