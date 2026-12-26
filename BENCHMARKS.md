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
  certificates, roots and loopback host. Large-file HTTP/1.1 comparisons use
  both single-`ab` (reported as a client-bound diagnostic) and four
  concurrent `ab -c8` clients plus multi-threaded `wrk` for non-client-bound
  server capacity.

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
| Static 1 KiB, keep-alive c=1 | 32,046 | 0.031 ms |
| Static 1 KiB, keep-alive c=20 | 351,865 | 0.057 ms |
| Static 1 KiB, keep-alive c=100 | 361,511 | 0.277 ms |
| Static 1 KiB, keep-alive c=200 | 321,561 | 0.622 ms |
| Connection churn c=20 | 58,291 | 0.343 ms |
| 64 KiB cached c=20 | 130,733 | 0.153 ms |
| 1 MiB streamed c=8 (single `ab`, client-bound) | 9,432 | 0.848 ms |
| 404 c=20 | 242,131 | 0.083 ms |
| 304 conditional c=20 | 230,486 | 0.087 ms |
| 206 range c=20 | 258,487 | 0.077 ms |
| Dynamic gzip c=20 | 194,099 | 0.103 ms |
| Gzip sidecar c=20 | 251,678 | 0.079 ms |
| API gateway auth + transform c=20 | 293,657 | 0.068 ms |
| API gateway HMAC signing c=20 | 140,360 | 0.070 ms |
| TLS 1.3 keep-alive c=20 | 107,181 | 0.187 ms |

### Tail latency (closed-loop)

Measured with `wrk -t1 -c20 -d2s --latency`; both runs had zero socket or
non-2xx errors.

| Workload | Requests/sec | p50 | p99 | Max |
|---|---:|---:|---:|---:|
| Static 1 KiB | 298,458 | 33 µs | 236 µs | 1,340 µs |
| Mixed 5 paths | 39,324 | 261 µs | 870 µs | 2,090 µs |

### Worker scaling and shared cache

Aggregate throughput with four concurrent `ab` clients:

| Workers | 4 × c=20 | 4 × c=50 |
|---:|---:|---:|
| 1 | 215,247 | 122,449 |
| 2 | 424,779 | 421,053 |
| 4 | 1,021,277 | 1,043,478 |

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
| Static 1 KiB c=1 | 31,566 | 30,699 | 14,174 | 1.03x | 2.23x |
| Static 1 KiB c=20 | 359,720 | 172,686 | 110,860 | 2.08x | 3.24x |
| Static 1 KiB c=100 | 337,445 | 207,015 | 131,495 | 1.63x | 2.57x |
| Connection churn c=20 | 55,517 | 45,421 | 41,846 | 1.22x | 1.33x |
| 64 KiB cached c=20 | 123,141 | 111,172 | 62,802 | 1.11x | 1.96x |
| 1 MiB streamed c=8 (single `ab`, client-bound) | 9,191 | 9,689 | 6,888 | 0.95x | 1.33x |
| 1 MiB streamed, 4×c8 (`ab`, non-client-bound) | 25,257 | 21,682 | 7,882 | 1.16x | 3.20x |
| 404 c=20 | 234,706 | 175,123 | 130,511 | 1.34x | 1.80x |
| 206 range c=20 | 243,771 | 155,743 | 108,852 | 1.57x | 2.24x |
| 304 conditional c=20 | 227,327 | 143,749 | 103,091 | 1.58x | 2.21x |

A single `ab` process becomes CPU-bound on the loopback 1 MiB path (the
client consumes about one full CPU core while the Minnow worker uses less
than a third of a core), so its request rate measures the load generator
rather than server capacity and varies by several percent between runs.
The non-client-bound comparison uses four concurrent `ab -c8` clients
(32 total connections): Minnow measures 25,257 req/s versus nginx 21,682
req/s (1.16x) and Caddy 7,882 req/s (3.20x). A multi-threaded
`wrk -t4 -c8 -d2s` run on the same 1 MiB file measured 26,151 req/s versus
nginx 23,021 req/s (1.14x). Minnow leads all tested non-client-bound
HTTP/1.1 comparisons.

### HTTP/2 and HTTP/3

Protocol benchmarks use `h2load` for HTTP/2 and the OpenSSL 4.1.1 QUIC client
for HTTP/3 (8 concurrent streams per connection). HTTP/2 results are medians
of 3 rounds:

| Scenario | Minnow | nginx H2 TLS | Minnow vs nginx |
|---|---:|---:|---:|
| HTTP/2 cleartext (h2c), 1 KiB, c=20 | 282,172 req/s | — | — |
| HTTP/2 TLS (ALPN h2), 1 KiB, c=20 | 237,658 req/s | 131,038 req/s | 1.81x |
| HTTP/2 cleartext, 64 KiB, c=20 | 69,579 req/s | — | — |
| HTTP/2 TLS, 64 KiB, c=20 | 29,696 req/s | 21,740 req/s | 1.37x |
| HTTP/2 cleartext, 1 MiB, c=8 | 5,402 req/s | — | — |
| HTTP/2 TLS, 1 MiB, c=8 | 1,976 req/s (1.9 GiB/s) | 1,532 req/s | 1.29x |

HTTP/3 over QUIC, one connection with 8 concurrent GET streams (one worker):

| Scenario | Minnow | Caddy H3 | Minnow vs Caddy |
|---|---:|---:|---:|
| 1 KiB | 63,203 req/s | 32,230 req/s | 1.96x |
| 64 KiB | 11,218 req/s (702.9 MiB/s) | 8,563 req/s (536.2 MiB/s) | 1.31x |
| 1 MiB | 780 req/s (780.0 MiB/s) | 685 req/s (685.1 MiB/s) | 1.14x |

HTTP/3 over QUIC, four-worker Minnow against Caddy, eight concurrent
connections with 8 streams each:

| Scenario | Minnow | Caddy H3 | Minnow vs Caddy |
|---|---:|---:|---:|
| 1 KiB | 147,718 req/s | 46,123 req/s | 3.20x |
| 64 KiB | 22,425 req/s (1,405.0 MiB/s) | 15,634 req/s (979.1 MiB/s) | 1.44x |
| 1 MiB | 1,566 req/s (1,566.6 MiB/s) | 1,037 req/s (1,037.0 MiB/s) | 1.51x |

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
| Identity bytes | 126,704 |
| Dynamic gzip (built-in) | 170,753 |
| `.gz` sidecar | 244,176 |
| `.br` sidecar | 252,080 |
| `.zst` sidecar | 252,042 |

A precompressed sidecar serves about 1.48x the request rate of dynamic gzip for
the same payload because no per-request compression work is performed. The
offline cost of producing each representation for 64 KiB was measured at
about 0.17 ms/268 bytes (gzip level 6), 0.13 ms/60 bytes (Brotli quality 9)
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

Idle RSS for the full TLS/HTTP2/QUIC configuration is about 9,800 KiB;
active RSS after the mixed benchmark matrix is about 10,688 KiB.

### Benchmark probe

The small end-to-end probe (`bench_probe.py`) reports:

| Metric | Result |
|---|---:|
| Binary size | 477,424 B |
| Idle RSS (TLS/HTTP2/QUIC configuration) | 9,800 KiB |
| HTTP/1.1 keep-alive probe | ~17,721 req/s |
| TLS 1.3 keep-alive probe | ~14,918 req/s |
| QUIC handshake average over 10 attempts | ~84.9 ms (10/10 succeeded) |

The probe's keep-alive numbers are short single-stream Python-client runs and
are intended as a regression smoke signal, not a server-capacity comparison.

## Limitations

- Results were collected on a single virtualized WSL2 host over loopback; they
  do not predict WAN, real NIC, NUMA or multi-tenant behavior. Host
  scheduling causes run-to-run variation, particularly at high concurrency.
- `ab` and `wrk` are closed-loop tools; observed tail latency is not
  coordinated-omission corrected. The single-client 1 MiB `ab` figure is
  client-bound and shown as a diagnostic; the four-client `ab` and
  multi-thread `wrk` results provide non-client-bound server comparisons.
- nginx 1.24.0 in this environment has no HTTP/3 module, so HTTP/3 comparison
  uses Caddy. Caddy's QUIC implementation uses multiple CPU cores for a single
  connection while a single-connection Minnow run uses one worker per core.
- HTTP/3 single-connection benchmarks use one QUIC connection with 8 streams;
  the multi-connection table uses 8 connections against four workers. Neither
  covers WAN loss/latency behavior, and multiple-client throughput varies
  with connection-to-worker placement and host scheduling.
- Proxy/FastCGI results depend on the test backend processes and are not
  representative of Minnow core throughput.
- The fully static mbedTLS release resolves user/group names from local
  `/etc/passwd` and `/etc/group` files rather than loadable NSS modules;
  numeric uid/gid values are also accepted.
- Dynamic compression is gzip-only; Brotli/Zstandard/dictionary transport is
  sidecar-only by design. Capability comparisons for TLS/HTTP3 depend on the
  selected TLS backend.
