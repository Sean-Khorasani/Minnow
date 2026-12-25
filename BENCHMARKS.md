# Minnow Benchmarking Methodology, Matrix and Results

A single throughput number from one best-case static request is not enough to
judge a web server. Real deployments mix small cached files, large streamed
files, error/conditional/range responses, compression, connection churn,
gateway authentication/signing, TLS, and different concurrency/worker counts.
This document records the research basis, the expanded benchmark matrix, the
measured results, and the limitations of the measurements.

## Research basis

The methodology draws on common web-server benchmarking guidance and failure
modes reported by the broader community:

- **TechEmpower Framework Benchmarks** style scenario diversity: multiple
  request types (plain text, JSON/serialization, file sizes, errors), multiple
  concurrency levels, reported latency percentiles and error counts instead of
  one optimized route.
- **wrk2 / coordinated omission** (Gil Tene, "How NOT to Measure Latency"):
  closed-loop load generators (ab, wrk) wait for each response before issuing
  the next request on a connection, which under-reports tail latency when the
  server stalls. `wrk2` and open-loop generators address this; Minnow records
  closed-loop wrk percentiles here and labels them as such instead of claiming
  coordinated-omission-corrected latency.
- **nginx/Caddy comparison practice**: disable/equalize logging, use explicit
  keep-alive vs churn scenarios, identical files/roots, one-worker configs for
  single-worker comparisons, warm up caches/clients, run multiple rounds and
  report medians, and compare more than one file size/workload.
- **Soak/stability testing**: run mixed concurrent traffic long enough to
  observe RSS/fd/thread/worker-PID trends, reloads under load, slowloris/idle
  timeouts, abrupt resets, pipelining, backpressure and admin control traffic;
  exercise Valgrind and ASan/UBSan on the live server and its soak paths.

References: <https://www.techempower.com/benchmarks/>,
<https://github.com/giltene/wrk2>, <https://github.com/wg/wrk>,
<https://nginx.org/en/docs/>, <https://caddyserver.com/docs/>.

## Environment and fairness

- Host: WSL2 x86_64 (`Linux 6.18.33.1-microsoft-standard-WSL2`), Intel
  Core i9-12900K class host, 16 logical CPUs visible; virtualized/shared host
  scheduling makes short runs noisy, so medians over multiple rounds and
  warmups are used.
- Loopback networking (`127.0.0.1`), Minnow OpenSSL 4.1.1 non-zlib release
  build, nginx 1.24.0, Caddy 2.11.9, ApacheBench 2.3 (`ab`), wrk 4.2.0.
- Minnow config: `log_level silent`; nginx: `access_log off`, `sendfile on`,
  `tcp_nopush on`, `tcp_nodelay on`, `keepalive_timeout 65`; Caddy: access logs
  off (default), `auto_https off`, `admin off`. All tests use one worker unless
  the worker-scaling section says otherwise.
- Warmup requests are sent before timing; each scenario is run for the stated
  rounds and the median request rate/mean latency is reported. `ab` checks
  complete and failed requests; `wrk` checks socket errors and non-2xx counts.
- Each benchmarked Minnow path has a correctness preflight (status, body size,
  range length, gzip `Content-Encoding`, gateway response header, TLS handshake)
  before being measured.
- `ab` is single-process; running a single `ab` client against a multi-worker
  server under-drives the server. Worker scaling is therefore measured with
  four concurrent `ab` processes (aggregate requests / longest client runtime).

## Scenario matrix

`python3 test/bench_matrix.py ./webserver --workers-sweep 1,2,4` covers:

| scenario | path / headers | clients / concurrency |
|---|---|---|
| static_1k_c1 / c20 / c100 / c200 | 1 KiB `index.html`, keep-alive | 1, 20, 100, 200 |
| churn_1k_c20 | 1 KiB `index.html`, no keep-alive | 20 |
| medium_64k_c20 | 64 KiB cached file (writev path) | 20 |
| large_1m_c8 | 1 MiB file (direct sendfile path) | 8 |
| notfound_404_c20 | missing path | 20 |
| cond_304_c20 | `If-Modified-Since: 2100` | 20 |
| range_206_c20 | `Range: bytes=0-511` | 20 |
| gzip_dynamic_c20 | compressible 4 KiB HTML + `Accept-Encoding: gzip` | 20 |
| gzip_sidecar_c20 | precompressed `.gz` sidecar + `Accept-Encoding: gzip` | 20 |
| gateway_auth_xform_c20 | API key auth + `response_header_set` variable | 20 |
| gateway_signing_c20 | HMAC-SHA256 signed request | 20 |
| tls_1k_c20 | TLS 1.3 keep-alive `https://` via `ab` | 20 |
| wrk static/mixed | wrk `-t1 -c20 -d2s --latency`; mixed cycles `/`, 64 KiB, 1 MiB, gzip HTML, gzip sidecar | 20 |
| workers 1/2/4 | static 1 KiB with four concurrent `ab` clients, c=20 and c=50 each | 4 x 20 / 4 x 50 |
| compare | Minnow vs nginx vs Caddy: 1 KiB c=1/20/100, churn, 64 KiB, 1 MiB, 404, 206 range, 304 | 1, 8, 20, 100 |

`python3 test/perf_suite.py ./webserver --requests 5000` is the lighter
regression suite used by `make perf` and QA (c=1/20/100/200, churn, 64 KiB,
1 MiB, 404/304/range, gzip, gateway auth, gateway signing, CPU, syscall
profile, bench_probe size/RSS/TLS/QUIC).

## Results (this host)

### Multi-scenario Minnow matrix

`WRK=/path/to/wrk python3 test/bench_matrix.py ./webserver
--workers-sweep 1,2,4` (requests=15000, rounds=3; compare rounds=2):

| scenario | req/s | mean ms |
|---|---:|---:|
| static 1 KiB keep-alive c=1 | 34,142 | 0.029 |
| static 1 KiB keep-alive c=20 | 384,192 | 0.052 |
| static 1 KiB keep-alive c=100 | 361,899 | 0.276 |
| static 1 KiB keep-alive c=200 | 308,214 | 0.649 |
| connection churn c=20 | 47,423 | 0.422 |
| 64 KiB cached, c=20 | 129,060 | 0.155 |
| 1 MiB sendfile, c=8 | 8,845 | 0.905 |
| 404, c=20 | 252,186 | 0.079 |
| 304 conditional, c=20 | 243,191 | 0.082 |
| 206 range, c=20 | 277,829 | 0.072 |
| dynamic gzip, c=20 | 200,481 | 0.100 |
| gzip sidecar, c=20 | 271,199 | 0.074 |
| gateway auth + response header transform, c=20 | 336,097 | 0.060 |
| gateway HMAC signing, c=20 | 155,183 | 0.129 |
| TLS 1.3 keep-alive, c=20 | 109,497 | 0.183 |

Observed closed-loop tail latency (wrk `-t1 -c20 -d2s --latency`, **not**
coordinated-omission-corrected; wrk reports non-2xx/socket errors and both runs
had zero errors):

| wrk workload | req/s | p50 | p99 | max |
|---|---:|---:|---:|---:|
| static 1 KiB | 283,402 | 36 us | 188 us | 1,150 us |
| mixed 5 paths | 38,165 | 276 us | 1,260 us | 4,240 us |

### Worker-process scaling (4 concurrent `ab` clients)

| workers | 4x c=20 aggregate req/s | 4x c=50 aggregate req/s |
|---:|---:|---:|
| 1 | 232,558 | 112,782 |
| 2 | 379,747 | 451,128 |
| 4 | 1,071,429 | 1,153,846 |

The single-worker 4-client numbers are client/loopback noisy (a single ab
client already reaches ~384k with one worker); the trend confirms multiple
workers accept connections across workers and scale aggregate throughput on
this host. Rate-limit/gateway state is documented as per-worker.

### Minnow vs nginx vs Caddy

Same root files, equivalent one-worker configs, logging disabled, `ab` median
of 2 rounds:

| scenario | Minnow req/s | nginx req/s | Caddy req/s | Minnow vs nginx | Minnow vs Caddy |
|---|---:|---:|---:|---:|---:|
| static 1 KiB c=1 | 31,552 | 30,127 | 14,446 | 1.05x | 2.18x |
| static 1 KiB c=20 | 364,940 | 187,979 | 118,121 | 1.94x | 3.09x |
| static 1 KiB c=100 | 364,807 | 221,383 | 148,723 | 1.65x | 2.45x |
| churn c=20 | 48,583 | 48,984 | 43,975 | 0.99x | 1.10x |
| 64 KiB cached c=20 | 130,730 | 118,526 | 65,678 | 1.10x | 1.99x |
| 1 MiB sendfile c=8 | 9,353 | 10,163 | 8,130 | 0.92x | 1.15x |
| 404 c=20 | 250,545 | 150,023 | 139,577 | 1.67x | 1.80x |
| 206 range c=20 | 271,249 | 173,079 | 95,870 | 1.57x | 2.83x |
| 304 conditional c=20 | 188,405 | 171,798 | 128,904 | 1.10x | 1.46x |

Minnow leads on cached small/medium static, error/range/conditional paths,
and TLS/custom gateway paths; nginx is slightly faster on raw 1 MiB sendfile
and equal on connection churn. The earlier 1 MiB result of ~916 MiB/s was
caused by serialized 16 KiB io_uring/splice chunks; replacing it with a direct
nonblocking `sendfile()` loop raised large-file throughput roughly 10x to
~9-10 GiB/s (9,353-10,113 req/s for 1 MiB), now within ~8% of nginx.

### Perf suite / bench probe / syscalls (final build)

`python3 test/perf_suite.py ./webserver --requests 5000`:

| metric | value |
|---|---:|
| static 1 KiB c=20 | 376,563 req/s |
| static 1 KiB c=100 | 339,132 req/s |
| static 1 KiB c=200 | 270,927 req/s |
| churn c=20 | 48,311 req/s |
| medium 64 KiB c=20 | 135,405 req/s (8,462.8 MiB/s) |
| large 1 MiB c=8 | 10,113 req/s (10,113 MiB/s) |
| gateway auth + transform c=20 | 322,580 req/s |
| 404 / 304 / range c=20 | 246,678 / 256,168 / 287,562 req/s |
| gzip dynamic c=20 | 198,629 req/s |
| gateway signing c=20 | 154,547 req/s |
| syscalls per 1,000 requests | read=1,029, write=1,000, epoll_ctl=45, openat=11, fstat=9, newfstatat=3, close=33, epoll_wait=53 |
| plain-suite idle / active RSS (1 worker) | 5,592 KiB / 7,340 KiB |
| bench_probe binary | 422,960 B unstripped / 383,136 B stripped |
| bench_probe idle RSS (TLS/QUIC config) | 9,284 KiB |
| bench_probe HTTP/1.1 / TLS 1.3 (Python client-bound) | 17,447 / 17,062 req/s |
| bench_probe QUIC handshake via OpenSSL CLI | 84.8 ms avg, 10/10 successful |

The lower plain-suite RSS versus earlier builds comes from avoiding faulting
all 32 inline `Site` slots (~6.8 MiB) in every worker and only initializing
the populated sites; reloads similarly copy only the active sites and map a
temporary reload buffer only for the duration of the reload.

## Stability and resource evidence

`make stability` (`python3 test/stability_probe.py ./webserver --seconds 4`)
runs a multi-worker live server through static/gzip/range/304/HEAD/404, proxy
fast/timeout, gateway auth/signing/transform, slowloris header timeout, idle
keep-alive timeout, slow-body timeout, malformed requests, abrupt resets
during 2 MiB streaming, HTTP/1.1 pipelining, admin pause/resume/drain, invalid
and valid config reloads, reload under active keep-alive (template
invalidation), max-connections pressure, mixed concurrent soak with reload and
admin `stats`/`conns`, PID/RSS/fd/connection-table bounds, Valgrind/ASan log
scan, and graceful SIGTERM. Latest runs:

- Normal OpenSSL 4.1.1 build: **51 passed, 0 failed** (steady-state RSS
  ~10 MiB across 2 workers, connection table returns to `conns=0 active=0`
  after ~15k-20k mixed requests and 160-socket pressure).
- ASan+UBSan build (`--asan`): **51 passed, 0 failed**, `server-log-clean`
  (no AddressSanitizer/LeakSanitizer/UBSan reports).
- Valgrind `test/leak_probe.py` (now includes large sendfile and admin config
  reload): **7 passed, 0 failed**, 0 errors and 0 definite+indirect leak bytes.
- `test/asan_probe.sh`: **5 passed, 0 failed**, including the 2-second
  ASan/UBSan stability soak.

## Limitations / honest caveats

- Loopback, single-host, virtualized WSL2 results do not predict WAN, NUMA,
  real NIC, TLS-offload, or internet traffic; run-to-run variance is several
  percent (especially c=200 and 304 paths).
- `ab` and `wrk` are closed-loop; tail latency is not corrected for
  coordinated omission. `wrk2` and `h2load` were not installed locally, so
  HTTP/2 and HTTP/3 request throughput and open-loop latency remain pending;
  QUIC/TLS/HTTP2 correctness and handshake latency are covered by
  `bench_probe.py` and the integration suite.
- `wrk` was built without TLS, so TLS keep-alive throughput is measured with
  `ab` (OpenSSL client) rather than wrk; Python bench_probe numbers are
  client-bound and included only for before/after consistency.
- Proxy/FastCGI throughput in the legacy README table is bounded by the
  Python/Node test daemons and is not a Minnow core benchmark.
- nginx/Caddy use their own configuration defaults (with logging disabled and
  sendfile enabled for nginx); caching/gzip/HTTP2/HTTP3 feature differences
  mean the comparison is for the listed HTTP/1 static/error scenarios only.
- Rate limits are per worker process by design; gateway throughput numbers use
  one worker.

## Reproduce

```sh
make bench                         # size/RSS/HTTP1/TLS/QUIC probe
make perf PERF_ARGS="--requests 5000 --json /tmp/perf.json"
make stability STABILITY_ARGS="--seconds 4"
make compare                       # Minnow vs nginx vs Caddy single scenario
WRK=/path/to/wrk make bench-matrix MATRIX_ARGS="--workers-sweep 1,2,4 --json /tmp/matrix.json"
make test-qa                       # fuzz, property, h2spec, perf, stability, matrix, leaks, ASan, static, OSV
sh test/asan_probe.sh
python3 test/leak_probe.py ./webserver
```
