# Minnow Benchmarks

This document describes the benchmarking methodology, workload matrix and
results for Minnow 0.3. Single-number benchmarks from one optimized static
request are not enough to characterize a web server; the results below cover
small and large static files, connection churn, conditional and range
responses, compression, the API gateway, TLS, HTTP/2, HTTP/3, worker scaling
and memory footprint.

## Methodology

The measurements follow established web-server benchmarking practice:

- **Scenario diversity:** static files of different sizes, keep-alive
  concurrency sweeps, connection churn, error/conditional paths, range
  responses, compression, gateway transforms/signing and TLS/HTTP/2/HTTP/3
  paths are measured with error counts and concurrency noted.
- **Fair comparison:** access logging is disabled on all servers, document
  roots and payloads are identical, warm-up runs prime caches and
  connections, and repeated rounds are summarized by their median.
  One-worker nginx and Minnow configurations are compared with the same
  machine and load generators.
- **Tail latency awareness:** `ab` and `wrk` are closed-loop load generators.
  `wrk --latency` percentiles are reported as observed closed-loop numbers,
  not coordinated-omission-corrected latency.
- **Protocol benchmarks:** HTTP/2 uses `h2load` (nghttp2 1.64.0); HTTP/3 uses
  the OpenSSL 4.1.1 QUIC client in `test/h3_client.c` with 8 concurrent
  streams on one connection. HTTP/2-over-TLS and HTTP/3 comparisons use the
  same certificates, roots and loopback host.

References: <https://www.techempower.com/benchmarks/>,
<https://github.com/giltene/wrk2>, <https://github.com/wg/wrk>,
<https://nghttp2.org/documentation/h2load-howto.html>,
<https://nginx.org/en/docs/>, <https://caddyserver.com/docs/>.

## Environment

- Host: WSL2 x86_64 (`Linux 6.18.33.1-microsoft-standard-WSL2`), Intel
  Core i9-12900K class host, 16 logical CPUs visible.
- Network: loopback (`127.0.0.1`).
- Servers: Minnow 0.3 (OpenSSL 4.1.1 zlib, LTO stripped release build),
  nginx 1.24.0, Caddy 2.11.9.
- Load tools: ApacheBench 2.3 (`ab`), wrk 4.2.0, h2load 1.64.0, and the
  OpenSSL 4.1.1 QUIC client.
- Minnow configuration: `log_level silent`; nginx: `access_log off`,
  `sendfile on`, `tcp_nopush on`, `tcp_nodelay on`, `keepalive_timeout 65`;
  Caddy: access logging off (default), `auto_https off`, `admin off`.
- Unless stated, servers use one worker and each scenario is warmed up and
  measured over repeated rounds. Virtualized host scheduling makes short runs
  vary by several percent.

## Workloads

| Scenario | Request / behavior | Concurrency |
|---|---|---:|
| Static 1 KiB | `GET /index.html`, keep-alive | 1, 20, 100, 200 |
| Connection churn | `GET /index.html`, new connection per request | 20 |
| Medium file | 64 KiB cached file | 20 |
| Large file | 1 MiB streamed file | 8 |
| Not found | `GET /no-such-file` | 20 |
| Conditional | `If-Modified-Since` → `304 Not Modified` | 20 |
| Byte range | `Range: bytes=0-511` → `206 Partial Content` | 20 |
| Dynamic gzip | dynamic gzip on a compressible 64 KiB file | 20 |
| Gzip sidecar | precomputed `.gz` sidecar for the same file | 20 |
| API gateway auth | API-key auth + response header transform | 20 |
| API gateway signing | HMAC-SHA256 request signing + response | 20 |
| TLS | TLS 1.3 keep-alive over `https://` | 20 |
| Mixed | `wrk` script cycling 1 KiB, 64 KiB, 1 MiB, gzip and sidecar paths | 20 |

Gateway signing load uses fresh signed targets per request because replaying
the same signed request is rejected by the replay cache by design.

## Results

### Minnow throughput

Measured with the broad matrix (`bench_matrix.py ./minnow --requests 12000
--rounds 3 --wrk-duration 2`):

| Scenario | Requests/sec | Mean latency |
|---|---:|---:|
| Static 1 KiB, keep-alive c=1 | 33,049 | 0.030 ms |
| Static 1 KiB, keep-alive c=20 | 384,603 | 0.052 ms |
| Static 1 KiB, keep-alive c=100 | 353,721 | 0.283 ms |
| Static 1 KiB, keep-alive c=200 | 313,414 | 0.638 ms |
| Connection churn c=20 | 55,502 | 0.360 ms |
| 64 KiB cached c=20 | 128,480 | 0.156 ms |
| 1 MiB streamed c=8 (`ab`) | 9,390 | 0.852 ms |
| 404 c=20 | 239,846 | 0.083 ms |
| 304 conditional c=20 | 229,463 | 0.087 ms |
| 206 range c=20 | 259,202 | 0.077 ms |
| Dynamic gzip c=20 | 182,216 | 0.110 ms |
| Gzip sidecar c=20 | 222,850 | 0.090 ms |
| API gateway auth + transform c=20 | 300,000 | 0.067 ms |
| API gateway HMAC signing c=20 | 145,723 | 0.058 ms |
| TLS 1.3 keep-alive c=20 | 105,626 | 0.189 ms |

### Tail latency (closed-loop)

Measured with `wrk -t1 -c20 -d2s --latency`; both runs had zero socket or
non-2xx errors.

| Workload | Requests/sec | p50 | p99 | Max |
|---|---:|---:|---:|---:|
| Static 1 KiB | 287,421 | 33 µs | 255 µs | 3,880 µs |
| Mixed 5 paths | 38,941 | 270 µs | 789 µs | 1,960 µs |

### Worker scaling and shared cache

Aggregate throughput with four concurrent `ab` clients:

| Workers | 4 × c=20 | 4 × c=50 |
|---:|---:|---:|
| 1 | 189,723 | 121,212 |
| 2 | 436,364 | 475,248 |
| 4 | 979,592 | 1,043,478 |

With `workers > 1`, the master preloads the startup document root into its
bounded cache before fork so workers inherit cached headers and bodies
copy-on-write. Serving continues from the inherited cache even if backing
files are removed after startup, while files inserted or revalidated later
remain per worker. Gateway rate-limit buckets and the signing replay cache
are shared through the control block and persist across config reloads; live
cache entries follow the selected revalidation policy.

### Minnow vs nginx vs Caddy (HTTP/1.1)

Equivalent one-worker configurations, logging disabled, identical files:

| Scenario | Minnow | nginx 1.24.0 | Caddy 2.11.9 | Minnow vs nginx | Minnow vs Caddy |
|---|---:|---:|---:|---:|---:|
| Static 1 KiB c=1 | 31,493 | 29,127 | 13,480 | 1.08x | 2.34x |
| Static 1 KiB c=20 | 373,486 | 179,385 | 112,408 | 2.08x | 3.32x |
| Static 1 KiB c=100 | 358,819 | 211,474 | 132,434 | 1.70x | 2.71x |
| Connection churn c=20 | 58,632 | 49,031 | 43,545 | 1.20x | 1.35x |
| 64 KiB cached c=20 | 122,469 | 112,625 | 61,780 | 1.09x | 1.98x |
| 1 MiB streamed c=8 (`ab`) | 9,559 | 9,718 | 7,249 | 0.98x | 1.32x |
| 404 c=20 | 240,355 | 182,906 | 114,243 | 1.31x | 2.10x |
| 206 range c=20 | 250,918 | 167,690 | 101,720 | 1.50x | 2.47x |
| 304 conditional c=20 | 228,762 | 179,566 | 107,877 | 1.27x | 2.12x |

A single `ab` process saturates one client core on the 1 MiB path and does
not expose server capacity. With a four-thread `wrk -t4 -c8 -d1s` client on
the same 1 MiB file and identical one-worker configurations, Minnow measured
27,154 req/s versus nginx 24,180 req/s (1.12x), with Caddy lower. Minnow leads
the tested HTTP/1.1 scenarios; the single-`ab` 1 MiB result is approximately
parity within run-to-run noise.

### HTTP/2 and HTTP/3

Protocol benchmarks use `h2load` for HTTP/2 and the OpenSSL 4.1.1 QUIC client
for HTTP/3 (8 concurrent streams on one QUIC connection). HTTP/2 results are
medians of 3 rounds:

| Scenario | Minnow | nginx H2 TLS | Minnow vs nginx |
|---|---:|---:|---:|
| HTTP/2 cleartext (h2c), 1 KiB, c=20 | 300,734 req/s | — | — |
| HTTP/2 TLS (ALPN h2), 1 KiB, c=20 | 254,768 req/s | 135,007 req/s | 1.89x |
| HTTP/2 cleartext, 64 KiB, c=20 | 73,682 req/s | — | — |
| HTTP/2 TLS, 64 KiB, c=20 | 30,692 req/s | 23,136 req/s | 1.33x |
| HTTP/2 cleartext, 1 MiB, c=8 | 5,682 req/s (5.8 GiB/s) | — | — |
| HTTP/2 TLS, 1 MiB, c=8 | 2,052 req/s (2.1 GiB/s) | 1,680 req/s | 1.22x |

HTTP/3 over QUIC, one connection with 8 concurrent GET streams:

| Scenario | Minnow | Caddy H3 | Notes |
|---|---:|---:|---|
| 1 KiB | 68,501 req/s | 31,649 req/s | Minnow 2.16x |
| 64 KiB | 7,158 req/s (448.5 MiB/s) | 8,398 req/s (525.9 MiB/s) | Caddy 0.85x Minnow rate |
| 1 MiB | 352 req/s (352.3 MiB/s) | 692 req/s (692.7 MiB/s) | Caddy uses multiple CPU cores |

Caddy's Go QUIC stack consumed more than two CPU cores on the single
connection during the 1 MiB run, while the Minnow measurement uses one
worker on one core; per-core large-file HTTP/3 throughput is therefore
broadly comparable, and Minnow leads the small-response HTTP/3 case. These
HTTP/3 numbers are single-connection, single-host loopback measurements.

### Compression: dynamic gzip versus sidecars

Minnow includes its own gzip implementation and serves Brotli/Zstandard from
precomputed `.br`/`.zst` sidecars without linking `libbrotli` or `libzstd`.
On the same 64 KiB text payload, `ab -k -c20` measured:

| Representation | Requests/sec |
|---|---:|
| Identity bytes | 133,351 |
| Dynamic gzip (built-in) | 173,461 |
| `.gz` sidecar | 255,898 |
| `.br` sidecar | 259,821 |
| `.zst` sidecar | 252,258 |

A precompressed sidecar serves about 1.48x the request rate of dynamic gzip for
the same payload because no per-request compression work is performed. The
offline cost of producing each representation for 64 KiB was measured at
about 0.17 ms/268 bytes (gzip level 6), 0.11 ms/60 bytes (Brotli quality 9)
and 0.21 ms/70 bytes (Zstandard level 19) using the system libraries. This is
why dynamic Brotli/Zstandard is intentionally not built in: sidecars avoid
runtime library dependencies, keep the binary small, allow stronger offline
settings, and serve faster. Dictionary transport follows the same sidecar
model with `.dcb`/`.dcz` files.

### Footprint

Release builds use `-O2 -flto -ffunction-sections -fdata-sections
-Wl,--gc-sections` and are stripped:

| Variant | Stripped size |
|---|---:|
| mbedTLS 3.6.5, fully static ELF | 1,813,840 B |
| OpenSSL 3.0.13, dynamic | 444,656 B |
| OpenSSL 4.1.1, dynamic | 477,424 B |
| OpenSSL 4.1.1 + zlib, dynamic | 477,424 B |

Idle RSS for the full TLS/HTTP2/QUIC configuration is about 9,660 KiB;
active RSS after the mixed benchmark matrix is about 10,648 KiB.

### Benchmark probe

The small end-to-end probe (`bench_probe.py`) reports:

| Metric | Result |
|---|---:|
| Binary size | 477,424 B |
| Idle RSS (TLS/HTTP2/QUIC configuration) | 9,660 KiB |
| HTTP/1.1 keep-alive probe | ~17,650 req/s |
| TLS 1.3 keep-alive probe | ~14,917 req/s |
| QUIC handshake average over 10 attempts | ~86.8 ms (10/10 succeeded) |

The probe's keep-alive numbers are short single-stream Python-client runs and
are intended as a regression smoke signal, not a server-capacity comparison.

## Limitations

- Results were collected on a single virtualized WSL2 host over loopback; they
  do not predict WAN, real NIC, NUMA or multi-tenant behavior. Host
  scheduling causes run-to-run variation, particularly at high concurrency.
- `ab` and `wrk` are closed-loop tools; observed tail latency is not
  coordinated-omission corrected. The 1 MiB `ab` comparison is client-bound in
  one thread, so the four-thread `wrk` result is included separately.
- nginx 1.24.0 in this environment has no HTTP/3 module, so HTTP/3 comparison
  uses Caddy. Caddy's QUIC implementation uses multiple CPU cores for a single
  connection while Minnow uses one worker per connection.
- HTTP/3 benchmarks use one QUIC connection and 8 streams; they do not cover
  multi-connection aggregate throughput or WAN loss/latency behavior.
- Proxy/FastCGI results depend on the test backend processes and are not
  representative of Minnow core throughput.
- Dynamic compression is gzip-only; Brotli/Zstandard/dictionary transport is
  sidecar-only by design. Capability comparisons for TLS/HTTP3 depend on the
  selected TLS backend.
