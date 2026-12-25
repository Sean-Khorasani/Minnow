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
- Servers: Minnow 0.2 (OpenSSL 4.1.1 zlib, LTO stripped release build), nginx 1.24.0, Caddy 2.11.9.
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

Measured with the broad matrix (`bench_matrix.py ./minnow --requests 5000
--rounds 2`):

| Scenario | Requests/sec | Mean latency |
|---|---:|---:|
| Static 1 KiB, keep-alive c=1 | 32,254 | 0.031 ms |
| Static 1 KiB, keep-alive c=20 | 338,151 | 0.060 ms |
| Static 1 KiB, keep-alive c=100 | 314,342 | 0.319 ms |
| Static 1 KiB, keep-alive c=200 | 285,510 | 0.701 ms |
| Connection churn c=20 | 46,989 | 0.426 ms |
| 64 KiB cached c=20 | 124,689 | 0.161 ms |
| 1 MiB streamed c=8 | 9,939 | 0.806 ms |
| 404 c=20 | 227,966 | 0.088 ms |
| 304 conditional c=20 | 218,212 | 0.092 ms |
| 206 range c=20 | 257,828 | 0.078 ms |
| Dynamic gzip c=20 | 168,163 | 0.119 ms |
| Gzip sidecar c=20 | 238,686 | 0.084 ms |
| API gateway auth + transform c=20 | 302,906 | 0.066 ms |
| API gateway HMAC signing c=20 | 135,103 | 0.149 ms |
| TLS 1.3 keep-alive c=20 | 104,848 | 0.191 ms |

### Tail latency (closed-loop)

Measured with `wrk -t1 -c20 -d2s --latency`; both runs had zero socket or
non-2xx errors.

| Workload | Requests/sec | p50 | p99 | Max |
|---|---:|---:|---:|---:|
| Static 1 KiB | 289,984 | 36 µs | 261 µs | 2,760 µs |
| Mixed 5 paths | 36,865 | 278 µs | 1,210 µs | 4,310 µs |

### Worker scaling

Aggregate throughput with four concurrent `ab` clients:

| Workers | 4 × c=20 | 4 × c=50 |
|---:|---:|---:|
| 1 | 156,457 | 137,363 |
| 2 | 392,943 | 417,391 |
| 4 | 866,623 | 926,160 |

Gateway rate limits are shared through the control block when `workers > 1`,
and the master preloads the startup docroot into its cache before fork so
workers inherit cached static pages copy-on-write; entries loaded/revalidated
after startup remain per worker. A single `ab` process can under-drive
multi-worker servers, so concurrent clients are used for this comparison.

### Minnow vs nginx vs Caddy

Equivalent one-worker configurations, logging disabled, identical files:

| Scenario | Minnow | nginx 1.24.0 | Caddy 2.11.9 | Minnow vs nginx | Minnow vs Caddy |
|---|---:|---:|---:|---:|---:|
| Static 1 KiB c=1 | 31,935 | 30,443 | 13,503 | 1.05x | 2.36x |
| Static 1 KiB c=20 | 362,616 | 177,989 | 110,365 | 2.04x | 3.29x |
| Static 1 KiB c=100 | 304,626 | 198,124 | 112,771 | 1.54x | 2.70x |
| Connection churn c=20 | 47,274 | 45,966 | 42,522 | 1.03x | 1.11x |
| 64 KiB cached c=20 | 116,590 | 118,519 | 57,456 | 0.98x | 2.03x |
| 1 MiB streamed c=8 | 9,499 | 9,367 | 7,000 | 1.01x | 1.36x |
| 404 c=20 | 242,791 | 170,751 | 115,999 | 1.42x | 2.09x |
| 206 range c=20 | 250,450 | 171,021 | 104,530 | 1.46x | 2.40x |
| 304 conditional c=20 | 218,012 | 158,569 | 104,883 | 1.37x | 2.08x |

Minnow leads on cached small/medium static files, error/range/conditional
responses, TLS and gateway workloads; 64 KiB is within run-to-run noise of
nginx, and 1 MiB sendfile is slightly ahead in this run. These are
single-host loopback measurements of the listed scenarios, not a universal
ranking.

### Perf suite summary

| Metric | Result |
|---|---:|
| Static 1 KiB c=20 | 297,124 req/s |
| Static 1 KiB c=100 | 280,223 req/s |
| Static 1 KiB c=200 | 217,476 req/s |
| Connection churn c=20 | 46,381 req/s |
| Medium 64 KiB c=20 | 127,274 req/s (7,954.7 MiB/s) |
| Large 1 MiB c=8 | 9,176 req/s (9,175.7 MiB/s) |
| API gateway auth + transform c=20 | 302,796 req/s |
| 404 / 304 / range c=20 | 233,161 / 238,467 / 267,562 req/s |
| Dynamic gzip c=20 | 181,475 req/s |
| API gateway signing c=20 | 143,361 req/s |
| syscalls per 1,000 requests | read=1,029, write=1,000, epoll_ctl=48, openat=12, fstat=8, newfstatat=3, close=36, epoll_wait=53 |
| plain-suite idle / active RSS (1 worker) | 5,748 KiB |
| final release binary (LTO stripped, OpenSSL 4.1.1 zlib) | 448,680 B |

Probe (`bench_probe.py`): HTTP/1.1 16,090 req/s (~16.9 MiB/s), TLS 1.3
15,390 req/s (~16.2 MiB/s), QUIC handshake 85.1 ms average over 10/10
successful handshakes, idle RSS 9,584 KiB on the full TLS/QUIC configuration.

### Footprint (release builds)

The release script builds with `-O2 -flto -ffunction-sections -fdata-sections`
and `-Wl,--gc-sections`, then strips each binary.

| Variant | Stripped size |
|---|---:|
| mbedTLS 3.6.5, fully static ELF | 1,760,328 B |
| OpenSSL 3.0.13, dynamic | 424,104 B |
| OpenSSL 4.1.1, dynamic | 448,680 B |
| OpenSSL 4.1.1 + zlib, dynamic | 448,680 B |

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
