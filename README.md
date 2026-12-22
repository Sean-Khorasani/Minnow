# Minnow

A small, fast, event-driven web server: static file hosting (HTTP or HTTPS
with TLS 1.2/1.3, SNI, ALPN and session tickets; built-in mbedTLS or OpenSSL
backend) plus app-server offloading (PHP via FastCGI, Node/apps via HTTP
reverse proxy or WebSocket tunnel, SSE streaming passthrough). Linux-first
(epoll + sendfile), with `_WIN32` guards kept for a future Windows build.

## Build

    make                        # -> ./webserver (vendored mbedTLS 3.6.5, static)
    make TLS_BACKEND=openssl    # -> ./webserver linked against system libssl/libcrypto
    make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl
                                # -> link a non-system OpenSSL (adds -I/-L + RUNPATH)
    make test                   # full suite (needs node + python3 + openssl CLI)
    make run                    # build and run with ./webserver.conf
    make clean

The default build vendors mbedTLS with a minimal server-only profile (TLS 1.2
+ 1.3, AEAD suites, X25519/P-256/P-384) and links it statically (binary
~680 KiB, ~582 KiB stripped, no shared TLS libraries). `TLS_BACKEND=openssl`
drops the vendored archive and links OpenSSL dynamically (binary ~139 KiB,
~122 KiB stripped with OpenSSL 4.1.1, plus `libssl`/`libcrypto`; verified
against system OpenSSL 3.0.13 and OpenSSL 4.1.1 via `OPENSSL_PREFIX`). Both
builds implement the same `src/tls_api.h`
contract and pass the same test suite. Switching `TLS_BACKEND` (or
`OPENSSL_PREFIX`) always rebuilds/relinks (`make TLS_BACKEND=...`).
OpenSSL ≥ 3.5 provides native ML-KEM/ML-DSA/hybrid groups and 4.x adds ECH,
QUIC server and DTLS 1.3; those are available for future work, while the
current profile still pins the classical groups and suites listed below.

Sources are plain C11 + one GAS assembly file (`src/header_end_x86_64.S`,
an SSE2 CRLFCRLF header scanner, fuzz-verified against the C fallback).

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
    cache_revalidate 1        # restat on every hit (cheap correctness)
    cache_max_age 0           # Cache-Control max-age to emit (0 = none)

    max_connections 1024      # per worker
    header_timeout 15         # seconds to receive a full request head
    backend_timeout 30        # seconds per backend request phase
    max_header 16k
    max_body 1m               # request bodies are bounded and buffered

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
    tls_alpn http/1.1           # only http/1.1 is available today
    tls_tickets 1               # default 1; 0 disables all resumption
    tls_crl crl.pem             # PEM/DER CRL loaded into the verify store
    tls_ocsp_staple ocsp.der    # static DER OCSP response (OpenSSL backend)

`tls_listen` requires both `tls_cert` and `tls_key` in the same scope; cert
and key are loaded before fork and checked to match. Encrypted private keys,
missing/malformed files, malformed CRLs, ALPN protocols other than
`http/1.1`, and TLS directives without `tls_listen` abort startup. Directives
for features not implemented yet fail closed too (`tls_cert_pq`, `tls_key_pq`,
`tls_sct`, `tls_early_data 1`, `tls_ech_config`, `tls_ech_key`).

Protocol profile (fixed, explicit preference order, never library defaults):

- **TLS 1.3 suites**: AES-256-GCM-SHA384, AES-128-GCM-SHA256,
  ChaCha20-Poly1305-SHA256.
- **TLS 1.2 suites**: ECDHE-ECDSA/RSA with AES-256-GCM-SHA384,
  AES-128-GCM-SHA256, ChaCha20-Poly1305-SHA256. No CBC, static-RSA or DHE.
- **Groups**: X25519, P-256, P-384 (P-521 and FFDHE rejected).
- **ALPN**: server preference `http/1.1`; a client offering no overlap gets a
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
  ML-KEM/ML-DSA/hybrid-group APIs exist in OpenSSL ≥ 3.5 and ECH/QUIC in 4.x,
  but post-quantum TLS is not wired into the server yet.

All client I/O — static files (via `pread()` chunks over TLS), proxied
bodies, SSE streams and WebSocket tunnels — goes through the same encrypted
`MfClient` path; `sendfile()` is used for cleartext connections only.
`tls_crl` parsing/serving is active, but enforcing client-certificate chains
(mTLS) is not implemented yet. See `examples/tls_demo/` for a runnable
two-vhost SNI HTTPS demo on `:8443` and `test/tls_probe.py` for the automated
matrix.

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

### Runtime control and stats

Runtime control is enabled by default. It creates a mode-0600 Unix socket
(default `/tmp/mfws-admin-<uid>.sock`), a shared-memory control block created
before fork, and an admin loop thread in each worker. Configure the socket
path or turn runtime control off in the global section:

    admin_listen /run/minnow-admin.sock   # custom Unix socket path
    admin_listen none                     # disable runtime control

The same binary is also the CLI client (the first argument is an admin verb
when it is not a readable config path):

    ./webserver ping                 # PONG when the control plane is up
    ./webserver list                 # per-site state, counters, listen addrs
    ./webserver status <site>        # full resolved settings for one site
    ./webserver stats                # workers, connections, requests, bytes
    ./webserver conns                # live connection table
    ./webserver pause <site>         # new requests get 503 + Retry-After
    ./webserver resume <site>        # back to running (alias: enable)
    ./webserver drain <site>         # drain state: new requests get 503
    ./webserver undrain <site>       # back to running
    ./webserver quit                 # graceful shutdown of all workers

`<site>` is a site index or a `server_name` from the config. Pausing or
draining a site replies `503 Service Unavailable` with `Retry-After: 5` to
new requests, while established keep-alive connections, cached responses and
WebSocket tunnels survive; the next request is served normally after
`resume`/`enable`/`undrain`. If the control block or admin socket cannot be
created, the server continues without runtime control.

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
- Closed connections are reaped after the whole epoll batch: one batch can
  carry events for both the client and backend fd of the same connection.
- The header-block end search uses an SSE2 SIMD scan on x86-64 with a
  portable C fallback elsewhere.

## Testing

`make test` runs `test/run_tests.sh` (81 checks with the default mbedTLS
backend, 83 with `TLS_BACKEND=openssl`): it starts a Node proxy backend, a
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
strict_host 421 semantics on 18090/18092.

The TLS section runs `test/tls_probe.py` against name-vhost HTTPS listeners
using the fixtures in `test/tls/` (ECDSA alpha, RSA beta, wildcard, encrypted
key, CRL, OCSP response): TLS 1.2/1.3 handshakes, all six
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
directive. The script needs `openssl` CLI in addition to node/python3. Run it
against both builds with:

    make TLS_BACKEND=mbedtls && make test
    make TLS_BACKEND=openssl && make test

## Sample applications

All ten samples live under [`examples/`](examples/README.md), each in its own
folder with a README, config and run scripts. Web apps have two scripts —
`start-backend.sh` and `start-frontend.sh` (the C webserver is the front door
serving the UI and offloading to the backend); the static gallery and TLS demo
have one `start.sh`. The all-in-one demo hosts every front door from ONE
webserver process via `server { }` blocks.

| Port | Example | What it shows |
|------|---------|---------------|
| 8080 | `examples/webui/` | LLM chat: React 19 + Tailwind v4 + Vite UI, Node backend proxies `/api`; SSE streaming of LLM completions |
| 8081 | `examples/php-guestbook/` | PHP 8.3 via php-fpm/FastCGI on 9001, sessions, PRG, JSON API |
| 8082 | `examples/cgi-retro/` | C CGI/1.1 app via fcgiwrap on 9003, deliberately 1996 Web 1.0 |
| 8083 | `examples/ws-chat/` | WebSocket chat: `ws` route on 8083, raw RFC 6455 frame backend on 4000, modern glass UI |
| 8084 | `examples/sse-dashboard/` | Live metrics dashboard via SSE `/events` + `/api`, Node backend on 4001 |
| 8085 | `examples/static-gallery/` | Seven static showcase pages served from cache: Canvas game, WebGL shader, Web Audio synth, SVG/SMIL orrery, 827-byte Wasm Mandelbrot kernel, offline-first encrypted PWA vault, retro 1996 homepage |
| 8443 | `examples/tls_demo/` | HTTPS + SNI demo: one process, alpha.local (ECDSA P-256, TLS 1.2+) and beta.local (RSA-2048, tls_min_version 1.3), ALPN, self-signed cert generator |
| 8086 | `examples/fastapi-inventory/` | Parts Bin stock inventory: Python 3.12 FastAPI + Uvicorn + SQLite (WAL) backend on 4002, C server proxies `/api`, transactional stock adjustments |
| 8087 | `examples/sinatra-linkloom/` | Linkloom link shortener: Ruby 3.2 Sinatra + WEBrick + SQLite backend on 4003, C server proxies `/api` + `/r`, redirect audit trail |
| 8080-8087, 8090, 8091 | `examples/all-in-one/` | Multi-site demo: ONE config, ONE process, ten front doors — name vhosts (a.local/b.local/*.local), strict_host 421, and every app above behind one front door |

Each script is idempotent, frees only the port it owns, starts its process
detached with `setsid nohup`, and waits until that port answers. Logs go to
`/tmp/minnow/`. Typical run from the repository root (after
`make`):

```sh
sh examples/webui/start-backend.sh
sh examples/webui/start-frontend.sh
# open http://127.0.0.1:8080/
```

No npm install is needed to run any sample: the Node backends use only core
modules and the webui's `frontend/dist` bundle is prebuilt (its
`node_modules` is not shipped; `npm ci && npm run build` rebuilds it). The
FastAPI example auto-creates a venv from its pinned `requirements.txt`, and
the Sinatra example auto-installs its gems into a project-local directory —
both happen on first `start-backend.sh`. See `examples/README.md` and each
sample's README for endpoints, ports and file layouts.

## Benchmarks (WSL2 x86_64, loopback, 4 workers, `ab`)

| scenario                              | req/s    |
|---------------------------------------|----------|
| static 3 KB file, keep-alive, c=50   | ~155,000 |
| static, no keep-alive (churn), c=50  | ~35,000  |
| FastCGI (Python responder), c=20      | ~4,900   |
| reverse proxy (Node backend), c=20    | ~13,600  |

Backend-bound numbers measure the test daemons, not the server: the
FastCGI and proxy paths add no measurable overhead over a raw echo server
at these rates. Idle keep-alive connections are reaped after
`header_timeout` seconds (verified: closed at ~15 s).

## Limits

- Request bodies are bounded by `max_body` and fully buffered (no streaming
  to backends); `Transfer-Encoding` requests are rejected 501.
- One upstream connection per client request (no upstream connection pool).
- Backend addresses must be literal IPs; no DNS resolution.
- HTTP/1.x only (no HTTP/2 or HTTP/3); built-in TLS 1.2/1.3 uses the fixed
  AES-256/128-GCM and ChaCha20-Poly1305 suites and X25519/P-256/P-384 groups
  only.
- Client-certificate (mTLS) enforcement is not wired yet: `tls_crl` is parsed
  into the verify store and malformed CRLs fail startup, but no client
  certificate is required yet. `tls_ocsp_staple` is a static DER file
  and is supported on the OpenSSL backend only; the vendored mbedTLS profile
  has no server stapling API and fails closed at startup.
- WebSocket support is an opaque `ws` byte tunnel: the server does the RFC
  6455 handshake, but extensions (permessage-deflate), subprotocol
  negotiation and frame validation belong to the backend.

## License

Apache License 2.0 — see [LICENSE](LICENSE). The vendored Mbed TLS copy in
`third-party/mbedTLS/` is also Apache-2.0 (see `third-party/mbedTLS/LICENSE`).