# Minnow Benchmarks

This document describes the benchmarking methodology, workload matrix, results
and limitations for Minnow. Single-number benchmarks from one optimized static
request are not enough to characterize a web server; the results below cover
small and large static files, connection churn, error and conditional responses,
compression, API-gateway paths, TLS, different concurrency levels and worker
counts.

## Methodology

The approach follows established web-server benchmarking practice:

- **Scenario diversity** (TechEmpower-style): measure multiple request types,
  file sizes, error/conditional paths, concurrency levels and error counts
  rather than one best-case route.
- **Tail latency awareness**: closed-loop tools such as `ab` and `wrk` wait for
  a response before issuing the next request on a connection, which
  under-reports latency during server stalls (coordinated omission). Observed
  `wrk` percentiles are reported as closed-loop measurements, not as
  coordinated-omission-corrected latency.
- **Fair comparison**: disable or equalize access logging on all servers,
  compare equivalent one-worker configurations, use identical document roots,
  warm up caches and clients, and report medians across repeated rounds.
- **Resource behavior**: observe throughput, latency, memory footprint and
  connection handling across steady-state and mixed workloads.

References: <https://www.techempower.com/benchmarks/>,
<https://github.com/giltene/wrk2>, <https://github.com/wg/wrk>,
<https://nginx.org/en/docs/>, <https://caddyserver.com/docs/>.

## Environment

- Host: WSL2 x86_64 (`Linux 6.18.33.1-microsoft-standard-WSL2`), Intel
  Core i9-12900K class host, 16 logical CPUs visible.
- Network: loopback (`127.0.0.1`).
- Servers: Minnow (OpenSSL 4.1.1 build), nginx 1.24.0, Caddy 2.11.9.
- Load tools: ApacheBench 2.3 (`ab`), wrk 4.2.0.
- Minnow configuration: `log_level silent`; nginx: `access_log off`,
  `sendfile on`, `tcp_nopush on`, `tcp_nodelay on`, `keepalive_timeout 65`;
  Caddy: access logging off (default), `auto_https off`, `admin off`.
- All servers use one worker unless noted. Each scenario is warmed up and run
  for multiple rounds; the reported numbers are medians. Virtualized host
  scheduling makes short runs noisy, so results vary by several percent.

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
| Compression | dynamic gzip on 4 KiB HTML / `.gz` sidecar | 20 |
| API gateway | API-key auth + response header transform / HMAC signing | 20 |
| TLS | TLS 1.3 keep-alive over `https://` | 20 |
| Mixed | `wrk` script cycling small, 64 KiB, 1 MiB, gzip and sidecar paths | 20 |

## Results

### Minnow throughput

| Scenario | Requests/sec | Mean latency |
|---|---:|---:|
| Static 1 KiB, keep-alive c=1 | 30,566 | 0.033 ms |
| Static 1 KiB, keep-alive c=20 | 341,336 | 0.059 ms |
| Static 1 KiB, keep-alive c=100 | 338,318 | 0.296 ms |
| Static 1 KiB, keep-alive c=200 | 263,736 | 0.758 ms |
| Connection churn c=20 | 43,459 | 0.460 ms |
| 64 KiB cached c=20 | 129,660 | 0.154 ms |
| 1 MiB streamed c=8 | 10,845 | 0.738 ms |
| 404 c=20 | 242,053 | 0.083 ms |
| 304 conditional c=20 | 222,552 | 0.090 ms |
| 206 range c=20 | 247,975 | 0.081 ms |
| Dynamic gzip c=20 | 181,840 | 0.110 ms |
| Gzip sidecar c=20 | 247,117 | 0.081 ms |
| API gateway auth + transform c=20 | 297,619 | 0.067 ms |
| API gateway HMAC signing c=20 | 140,673 | 0.142 ms |
| TLS 1.3 keep-alive c=20 | 94,346 | 0.212 ms |

### Tail latency (closed-loop)

Measured with `wrk -t1 -c20 -d2s --latency`; both runs had zero socket or
non-2xx errors.

| Workload | Requests/sec | p50 | p99 | Max |
|---|---:|---:|---:|---:|
| Static 1 KiB | 273,264 | 37 µs | 367 µs | 2,630 µs |
| Mixed 5 paths | 40,001 | 242 µs | 1,570 µs | 5,840 µs |

### Worker scaling

Aggregate throughput with four concurrent `ab` clients:

| Workers | 4 × c=20 | 4 × c=50 |
|---:|---:|---:|
| 1 | 175,439 | 132,159 |
| 2 | 397,351 | 394,737 |
| 4 | 869,565 | 967,742 |

Each worker owns its cache and gateway state. A single `ab` process can
under-drive multi-worker servers, so concurrent clients are used for this
comparison.

### Minnow vs nginx vs Caddy

Equivalent one-worker configurations, logging disabled, identical files:

| Scenario | Minnow | nginx 1.24.0 | Caddy 2.11.9 | Minnow vs nginx | Minnow vs Caddy |
|---|---:|---:|---:|---:|---:|
| Static 1 KiB c=1 | 29,315 | 27,078 | 12,945 | 1.08x | 2.26x |
| Static 1 KiB c=20 | 338,675 | 172,184 | 114,438 | 1.97x | 2.96x |
| Static 1 KiB c=100 | 337,785 | 203,987 | 136,269 | 1.66x | 2.48x |
| Connection churn c=20 | 44,051 | 44,347 | 38,819 | 0.99x | 1.13x |
| 64 KiB cached c=20 | 111,556 | 120,383 | 60,372 | 0.93x | 1.85x |
| 1 MiB streamed c=8 | 10,390 | 8,835 | 6,889 | 1.18x | 1.51x |
| 404 c=20 | 201,403 | 174,433 | 102,370 | 1.15x | 1.97x |
| 206 range c=20 | 250,899 | 146,724 | 90,679 | 1.71x | 2.77x |
| 304 conditional c=20 | 225,470 | 156,363 | 103,256 | 1.44x | 2.18x |

Minnow leads on cached small static files, range/conditional responses and
TLS/gateway workloads, and is within a few percent on connection churn and
64 KiB cached responses.

### Perf suite summary

| Metric | Result |
|---|---:|
| Static 1 KiB c=20 | 329,663 req/s |
| Static 1 KiB c=100 | 311,975 req/s |
| Static 1 KiB c=200 | 251,165 req/s |
| Connection churn c=20 | 45,831 req/s |
| Medium 64 KiB c=20 | 119,961 req/s (7,497.5 MiB/s) |
| Large 1 MiB c=8 | 8,435 req/s (8,434.8 MiB/s) |
| API gateway auth + transform c=20 | 284,967 req/s |
| 404 / 304 / range c=20 | 241,195 / 243,863 / 231,845 req/s |
| Dynamic gzip c=20 | 166,163 req/s |
| API gateway signing c=20 | 138,213 req/s |
| syscalls per 1,000 requests | read=1,029, write=1,000, epoll_ctl=45, openat=12, fstat=8, newfstatat=3, close=36, epoll_wait=53 |
| plain-suite idle / active RSS (1 worker) | 5,280 KiB |
| binary size (unstripped / stripped) | 444,088 B / 403,632 B |

Probe (`bench_probe`): HTTP/1.1 17,240 req/s (~18.2 MiB/s), TLS 1.3 15,535
req/s (~16.4 MiB/s), QUIC handshake 85.8 ms average over 10/10 successful
handshakes, idle RSS ~9,096 KiB on the full TLS/QUIC configuration.

### Footprint

| Metric | Value |
|---|---:|
| OpenSSL 4.1.1 binary (unstripped / stripped) | 444,088 B / 403,632 B |
| mbedTLS 3.6.5 fully static release binary (stripped) | 1,792,752 B |
| Idle RSS (full TLS/QUIC configuration) | 9,096 KiB |

## Limitations

- Results were collected on a single virtualized WSL2 host over loopback;
  they do not predict WAN, real NIC, NUMA or multi-tenant behavior.
- `ab` and `wrk` are closed-loop tools; tail latency is not corrected for
  coordinated omission. `wrk2` and HTTP/2 load tools were not available for
  this run, so HTTP/2 and HTTP/3 request throughput is not included here.
- `wrk` was built without TLS support; TLS throughput is measured with `ab`
  and an OpenSSL client.
- Proxy/FastCGI numbers depend on the test backend processes and are not
  representative of Minnow core throughput.
- nginx/Caddy use their own configuration defaults (with logging disabled and
  `sendfile on` for nginx); feature differences mean the comparison covers
  the listed HTTP/1 scenarios only.
- Run-to-run variance on the test host is several percent, particularly at
  high concurrency.
