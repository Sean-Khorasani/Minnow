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
| Static 1 KiB, keep-alive c=1 | 27,061 | 0.037 ms |
| Static 1 KiB, keep-alive c=20 | 378,024 | 0.053 ms |
| Static 1 KiB, keep-alive c=100 | 370,288 | 0.270 ms |
| Static 1 KiB, keep-alive c=200 | 283,474 | 0.706 ms |
| Connection churn c=20 | 46,471 | 0.430 ms |
| 64 KiB cached c=20 | 128,055 | 0.156 ms |
| 1 MiB streamed c=8 | 9,497 | 0.842 ms |
| 404 c=20 | 239,808 | 0.083 ms |
| 304 conditional c=20 | 232,234 | 0.086 ms |
| 206 range c=20 | 256,454 | 0.078 ms |
| Dynamic gzip c=20 | 191,693 | 0.104 ms |
| Gzip sidecar c=20 | 249,917 | 0.080 ms |
| API gateway auth + transform c=20 | 319,966 | 0.063 ms |
| API gateway HMAC signing c=20 | 145,391 | 0.138 ms |
| TLS 1.3 keep-alive c=20 | 111,832 | 0.179 ms |

### Tail latency (closed-loop)

Measured with `wrk -t1 -c20 -d2s --latency`; both runs had zero socket or
non-2xx errors.

| Workload | Requests/sec | p50 | p99 | Max |
|---|---:|---:|---:|---:|
| Static 1 KiB | 298,036 | 31 µs | 215 µs | 1,310 µs |
| Mixed 5 paths | 40,311 | 259 µs | 1,040 µs | 3,620 µs |

### Worker scaling

Aggregate throughput with four concurrent `ab` clients:

| Workers | 4 × c=20 | 4 × c=50 |
|---:|---:|---:|
| 1 | 185,759 | 143,885 |
| 2 | 422,535 | 428,571 |
| 4 | 937,500 | 952,381 |

Each worker owns its cache. Gateway rate limits are shared through the control
block when `workers > 1`. A single `ab` process can under-drive multi-worker
servers, so concurrent clients are used for this comparison.

### Minnow vs nginx vs Caddy

Equivalent one-worker configurations, logging disabled, identical files:

| Scenario | Minnow | nginx 1.24.0 | Caddy 2.11.9 | Minnow vs nginx | Minnow vs Caddy |
|---|---:|---:|---:|---:|---:|
| Static 1 KiB c=1 | 32,932 | 31,227 | 14,546 | 1.05x | 2.26x |
| Static 1 KiB c=20 | 354,646 | 173,480 | 122,704 | 2.04x | 2.89x |
| Static 1 KiB c=100 | 330,496 | 204,202 | 150,700 | 1.62x | 2.19x |
| Connection churn c=20 | 47,661 | 46,989 | 44,445 | 1.01x | 1.07x |
| 64 KiB cached c=20 | 122,288 | 116,938 | 58,513 | 1.05x | 2.09x |
| 1 MiB streamed c=8 | 8,941 | 9,705 | 7,160 | 0.92x | 1.25x |
| 404 c=20 | 226,380 | 182,366 | 116,608 | 1.24x | 1.94x |
| 206 range c=20 | 251,064 | 167,535 | 106,106 | 1.50x | 2.37x |
| 304 conditional c=20 | 229,214 | 167,268 | 107,626 | 1.37x | 2.13x |

Minnow leads on cached small/medium static files, error/range/conditional
responses and TLS/gateway workloads; nginx is slightly faster on raw 1 MiB
sendfile in this run.

### Perf suite summary

| Metric | Result |
|---|---:|
| Static 1 KiB c=20 | 376,166 req/s |
| Static 1 KiB c=100 | 333,135 req/s |
| Static 1 KiB c=200 | 273,572 req/s |
| Connection churn c=20 | 46,666 req/s |
| Medium 64 KiB c=20 | 136,218 req/s (8,513.6 MiB/s) |
| Large 1 MiB c=8 | 9,563 req/s (9,562.5 MiB/s) |
| API gateway auth + transform c=20 | 318,761 req/s |
| 404 / 304 / range c=20 | 245,106 / 236,034 / 236,995 req/s |
| Dynamic gzip c=20 | 188,804 req/s |
| API gateway signing c=20 | 141,183 req/s |
| syscalls per 1,000 requests | read=1,013, write=1,000, epoll_ctl=48, openat=12, fstat=8, newfstatat=3, close=36, epoll_wait=52 |
| plain-suite idle / active RSS (1 worker) | 5,532 KiB |
| binary size (unstripped / stripped) | 424,048 B / 391,336 B |

Probe (`bench_probe.py`): HTTP/1.1 17,872 req/s (~18.8 MiB/s), TLS 1.3
15,816 req/s (~16.7 MiB/s), QUIC handshake 83.5 ms average over 10/10
successful handshakes, idle RSS 9,312 KiB on the full TLS/QUIC configuration.

### Footprint (release builds)

The release script builds with `-O2 -flto -ffunction-sections -fdata-sections`
and `-Wl,--gc-sections`, then strips each binary.

| Variant | Stripped size |
|---|---:|
| mbedTLS 3.6.5, fully static ELF | 1,591,824 B |
| OpenSSL 3.0.13, dynamic | 362,664 B |
| OpenSSL 4.1.1, dynamic | 391,336 B |
| OpenSSL 4.1.1 + zlib, dynamic | 391,336 B |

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
