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
  streams per connection. Single-connection HTTP/3 uses one worker; the
  multi-connection scaling cases run eight independent HTTP/3 connections
  against four workers. HTTP/2-over-TLS and HTTP/3 comparisons use the same
  certificates, roots and loopback host.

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
--rounds 3 --workers-sweep 1,2,4 --wrk-duration 2`):

| Scenario | Requests/sec | Mean latency |
|---|---:|---:|
| Static 1 KiB, keep-alive c=1 | 35,051 | 0.029 ms |
| Static 1 KiB, keep-alive c=20 | 374,193 | 0.053 ms |
| Static 1 KiB, keep-alive c=100 | 371,909 | 0.269 ms |
| Static 1 KiB, keep-alive c=200 | 311,510 | 0.642 ms |
| Connection churn c=20 | 57,291 | 0.349 ms |
| 64 KiB cached c=20 | 132,949 | 0.150 ms |
| 1 MiB streamed c=8 (`ab`) | 9,871 | 0.810 ms |
| 404 c=20 | 243,388 | 0.082 ms |
| 304 conditional c=20 | 234,046 | 0.085 ms |
| 206 range c=20 | 251,172 | 0.080 ms |
| Dynamic gzip c=20 | 195,542 | 0.102 ms |
| Gzip sidecar c=20 | 259,785 | 0.077 ms |
| API gateway auth + transform c=20 | 317,259 | 0.063 ms |
| API gateway HMAC signing c=20 | 142,232 | 0.059 ms |
| TLS 1.3 keep-alive c=20 | 107,635 | 0.186 ms |

### Tail latency (closed-loop)

Measured with `wrk -t1 -c20 -d2s --latency`; both runs had zero socket or
non-2xx errors.

| Workload | Requests/sec | p50 | p99 | Max |
|---|---:|---:|---:|---:|
| Static 1 KiB | 305,694 | 30 µs | 168 µs | 1,170 µs |
| Mixed 5 paths | 38,807 | 266 µs | 743 µs | 1,720 µs |

### Worker scaling and shared cache

Aggregate throughput with four concurrent `ab` clients:

| Workers | 4 × c=20 | 4 × c=50 |
|---:|---:|---:|
| 1 | 173,285 | 118,812 |
| 2 | 440,367 | 457,143 |
| 4 | 960,000 | 1,142,857 |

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
| Static 1 KiB c=1 | 33,121 | 31,388 | 13,547 | 1.06x | 2.44x |
| Static 1 KiB c=20 | 368,295 | 171,310 | 114,970 | 2.15x | 3.20x |
| Static 1 KiB c=100 | 349,196 | 200,257 | 136,159 | 1.74x | 2.56x |
| Connection churn c=20 | 56,331 | 45,151 | 43,842 | 1.25x | 1.28x |
| 64 KiB cached c=20 | 126,436 | 118,783 | 65,079 | 1.06x | 1.94x |
| 1 MiB streamed c=8 (`ab`) | 9,496 | 9,503 | 7,332 | 1.00x | 1.30x |
| 404 c=20 | 235,611 | 165,220 | 113,569 | 1.43x | 2.07x |
| 206 range c=20 | 242,486 | 167,658 | 109,760 | 1.45x | 2.21x |
| 304 conditional c=20 | 226,081 | 160,382 | 101,250 | 1.41x | 2.23x |

A single `ab` process saturates one client core on the 1 MiB path and does
not expose server capacity. With a four-thread `wrk -t4 -c8 -d2s` client on
the same 1 MiB file and identical one-worker configurations, Minnow measured
26,394 req/s versus nginx 23,881 req/s (1.11x). Minnow leads the tested
HTTP/1.1 scenarios; the single-`ab` 1 MiB result is approximately parity
within run-to-run noise.

### HTTP/2 and HTTP/3

Protocol benchmarks use `h2load` for HTTP/2 and the OpenSSL 4.1.1 QUIC client
for HTTP/3 (8 concurrent streams per connection). HTTP/2 results are medians
of 3 rounds:

| Scenario | Minnow | nginx H2 TLS | Minnow vs nginx |
|---|---:|---:|---:|
| HTTP/2 cleartext (h2c), 1 KiB, c=20 | 289,589 req/s | — | — |
| HTTP/2 TLS (ALPN h2), 1 KiB, c=20 | 246,966 req/s | 134,824 req/s | 1.83x |
| HTTP/2 cleartext, 64 KiB, c=20 | 72,537 req/s | — | — |
| HTTP/2 TLS, 64 KiB, c=20 | 31,059 req/s | 22,495 req/s | 1.38x |
| HTTP/2 cleartext, 1 MiB, c=8 | 5,685 req/s | — | — |
| HTTP/2 TLS, 1 MiB, c=8 | 2,018 req/s (2.0 GiB/s) | 1,627 req/s | 1.24x |

HTTP/3 over QUIC, one connection with 8 concurrent GET streams (one worker):

| Scenario | Minnow | Caddy H3 | Minnow vs Caddy |
|---|---:|---:|---:|
| 1 KiB | 67,878 req/s | 33,280 req/s | 2.04x |
| 64 KiB | 12,178 req/s (763.0 MiB/s) | 8,435 req/s (528.2 MiB/s) | 1.44x |
| 1 MiB | 833 req/s (833.3 MiB/s) | 692 req/s (692.2 MiB/s) | 1.20x |

HTTP/3 over QUIC, four-worker Minnow against Caddy, eight concurrent
connections with 8 streams each:

| Scenario | Minnow | Caddy H3 | Minnow vs Caddy |
|---|---:|---:|---:|
| 1 KiB | 184,011 req/s | 45,266 req/s | 4.06x |
| 64 KiB | 20,075 req/s (1,257.8 MiB/s) | 15,530 req/s (972.5 MiB/s) | 1.29x |
| 1 MiB | 1,445 req/s (1,445.9 MiB/s) | 1,036 req/s (1,036.7 MiB/s) | 1.39x |

Minnow batches UDP output with Linux UDP GSO (falling back to per-datagram
sends when unavailable) and prioritizes retransmissions ahead of
flow-control-blocked new data, which keeps single-connection large-file
throughput high without stalling under loss. Caddy's Go QUIC stack uses
multiple CPU cores for a single connection while a single-connection Minnow
run uses one worker on one core; Minnow still leads the tested single- and
multi-connection HTTP/3 cases. These HTTP/3 numbers are loopback
measurements and vary with host scheduling and connection-to-worker
placement.

### Compression: dynamic gzip versus sidecars

Minnow includes its own gzip implementation and serves Brotli/Zstandard from
precomputed `.br`/`.zst` sidecars without linking `libbrotli` or `libzstd`.
On the same 64 KiB text payload, `ab -k -c20` measured:

| Representation | Requests/sec |
|---|---:|
| Identity bytes | 132,760 |
| Dynamic gzip (built-in) | 177,544 |
| `.gz` sidecar | 257,639 |
| `.br` sidecar | 265,491 |
| `.zst` sidecar | 262,151 |

A precompressed sidecar serves about 1.50x the request rate of dynamic gzip for
the same payload because no per-request compression work is performed. The
offline cost of producing each representation for 64 KiB was measured at
about 0.18 ms/268 bytes (gzip level 6), 0.11 ms/60 bytes (Brotli quality 9)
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
| mbedTLS 3.6.5, fully static ELF | 1,822,032 B |
| OpenSSL 3.0.13, dynamic | 444,656 B |
| OpenSSL 4.1.1, dynamic | 477,424 B |
| OpenSSL 4.1.1 + zlib, dynamic | 477,424 B |

Idle RSS for the full TLS/HTTP2/QUIC configuration is about 9,696 KiB;
active RSS after the mixed benchmark matrix is about 10,576 KiB.

### Benchmark probe

The small end-to-end probe (`bench_probe.py`) reports:

| Metric | Result |
|---|---:|
| Binary size | 477,424 B |
| Idle RSS (TLS/HTTP2/QUIC configuration) | 9,696 KiB |
| HTTP/1.1 keep-alive probe | ~15,922 req/s |
| TLS 1.3 keep-alive probe | ~15,930 req/s |
| QUIC handshake average over 10 attempts | ~88.4 ms (10/10 succeeded) |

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
  connection while a single-connection Minnow run uses one worker per core.
- HTTP/3 single-connection benchmarks use one QUIC connection with 8 streams;
  the multi-connection table uses 8 connections against four workers. Neither
  covers WAN loss/latency behavior, and multiple-client throughput varies
  with connection-to-worker placement and host scheduling.
- Proxy/FastCGI results depend on the test backend processes and are not
  representative of Minnow core throughput.
- Dynamic compression is gzip-only; Brotli/Zstandard/dictionary transport is
  sidecar-only by design. Capability comparisons for TLS/HTTP3 depend on the
  selected TLS backend.
