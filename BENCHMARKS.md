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
| Static 1 KiB, keep-alive c=1 | 34,142 | 0.029 ms |
| Static 1 KiB, keep-alive c=20 | 384,192 | 0.052 ms |
| Static 1 KiB, keep-alive c=100 | 361,899 | 0.276 ms |
| Static 1 KiB, keep-alive c=200 | 308,214 | 0.649 ms |
| Connection churn c=20 | 47,423 | 0.422 ms |
| 64 KiB cached c=20 | 129,060 | 0.155 ms |
| 1 MiB streamed c=8 | 8,845 | 0.905 ms |
| 404 c=20 | 252,186 | 0.079 ms |
| 304 conditional c=20 | 243,191 | 0.082 ms |
| 206 range c=20 | 277,829 | 0.072 ms |
| Dynamic gzip c=20 | 200,481 | 0.100 ms |
| Gzip sidecar c=20 | 271,199 | 0.074 ms |
| API gateway auth + transform c=20 | 336,097 | 0.060 ms |
| API gateway HMAC signing c=20 | 155,183 | 0.129 ms |
| TLS 1.3 keep-alive c=20 | 109,497 | 0.183 ms |

### Tail latency (closed-loop)

Measured with `wrk -t1 -c20 -d2s --latency`; both runs had zero socket or
non-2xx errors.

| Workload | Requests/sec | p50 | p99 | Max |
|---|---:|---:|---:|---:|
| Static 1 KiB | 283,402 | 36 µs | 188 µs | 1,150 µs |
| Mixed 5 paths | 38,165 | 276 µs | 1,260 µs | 4,240 µs |

### Worker scaling

Aggregate throughput with four concurrent `ab` clients:

| Workers | 4 × c=20 | 4 × c=50 |
|---:|---:|---:|
| 1 | 232,558 | 112,782 |
| 2 | 379,747 | 451,128 |
| 4 | 1,071,429 | 1,153,846 |

Each worker owns its cache and gateway state. A single `ab` process can
under-drive multi-worker servers, so concurrent clients are used for this
comparison.

### Minnow vs nginx vs Caddy

Equivalent one-worker configurations, logging disabled, identical files:

| Scenario | Minnow | nginx 1.24.0 | Caddy 2.11.9 | Minnow vs nginx | Minnow vs Caddy |
|---|---:|---:|---:|---:|---:|
| Static 1 KiB c=1 | 31,552 | 30,127 | 14,446 | 1.05x | 2.18x |
| Static 1 KiB c=20 | 364,940 | 187,979 | 118,121 | 1.94x | 3.09x |
| Static 1 KiB c=100 | 364,807 | 221,383 | 148,723 | 1.65x | 2.45x |
| Connection churn c=20 | 48,583 | 48,984 | 43,975 | 0.99x | 1.10x |
| 64 KiB cached c=20 | 130,730 | 118,526 | 65,678 | 1.10x | 1.99x |
| 1 MiB streamed c=8 | 9,353 | 10,163 | 8,130 | 0.92x | 1.15x |
| 404 c=20 | 250,545 | 150,023 | 139,577 | 1.67x | 1.80x |
| 206 range c=20 | 271,249 | 173,079 | 95,870 | 1.57x | 2.83x |
| 304 conditional c=20 | 188,405 | 171,798 | 128,904 | 1.10x | 1.46x |

Minnow leads on cached small/medium static files, error/range/conditional
paths and TLS/gateway workloads; nginx is slightly faster on raw 1 MiB
streaming and at parity on connection churn.

### Footprint

| Metric | Value |
|---|---:|
| OpenSSL 4.1.1 binary (unstripped / stripped) | 431,360 B / 391,328 B |
| mbedTLS 3.6.5 fully static release binary (stripped) | 1,780,464 B |
| Idle RSS (full TLS/QUIC configuration) | 9,268 KiB |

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
