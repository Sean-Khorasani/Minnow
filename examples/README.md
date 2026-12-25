# Examples

Fifteen self-contained sample projects that exercise `Minnow`: seven
backend-driven web apps, one static multi-page showcase, two HTTPS/SNI demos
(classical and post-quantum TLS), an HTTP/2 multiplexing demo, an RFC 9842
dictionary-delta demo, a microservices API gateway, a zero-downtime reload demo,
and one all-in-one config that hosts the app front doors from a single process. Each folder has its own README, config and run scripts; nothing
depends on npm packages being installed (prebuilt frontend assets are
included).

Build the C server once from the repository root, then run an example's
scripts:

```sh
make
sh examples/<example>/start-backend.sh   # web apps only
sh examples/<example>/start-frontend.sh  # web apps only
sh examples/static-gallery/start.sh      # static site (single script)
sh examples/tls_demo/start.sh            # HTTPS + SNI demo on :8443
sh examples/tls_pq_demo/start.sh         # redirect + classical TLS/PQC on :8094/:8444
sh examples/http2_demo/start.sh          # HTTP/2 multiplexing on :8096 / :8446
sh examples/microservices_gateway/start.sh  # gateway + two microservices
sh examples/zero_downtime_reload/start.sh   # reload demo on :8092
sh examples/all-in-one/start.sh          # app front doors, one process
```

| Example | Type | Front door | Backend | Scripts |
|---|---|---|---|---|
| [`webui/`](webui/README.md) | Web app | C server `:8080` | Node.js LLM proxy `:3999` | `start-backend.sh`, `start-frontend.sh` |
| [`php-guestbook/`](php-guestbook/README.md) | Web app | C server `:8081` | PHP 8.3 via php-fpm/FastCGI `:9001` | `start-backend.sh`, `start-frontend.sh` |
| [`cgi-retro/`](cgi-retro/README.md) | Web app | C server `:8082` | C CGI/1.1 via fcgiwrap `:9003` | `start-backend.sh`, `start-frontend.sh` |
| [`ws-chat/`](ws-chat/README.md) | Web app | C server `:8083` | Node.js raw WebSocket frames `:4000` | `start-backend.sh`, `start-frontend.sh` |
| [`sse-dashboard/`](sse-dashboard/README.md) | Web app | C server `:8084` | Node.js SSE source `:4001` | `start-backend.sh`, `start-frontend.sh` |
| [`fastapi-inventory/`](fastapi-inventory/README.md) | Web app | C server `:8086` | Python 3.12 FastAPI + Uvicorn (SQLite) `:4002` | `start-backend.sh`, `start-frontend.sh` |
| [`sinatra-linkloom/`](sinatra-linkloom/README.md) | Web app | C server `:8087` | Ruby 3.2 Sinatra + WEBrick (SQLite) `:4003` | `start-backend.sh`, `start-frontend.sh` |
| [`static-gallery/`](static-gallery/README.md) | Static site | C server `:8085` | none | `start.sh` |
| [`tls_demo/`](tls_demo/README.md) | HTTPS + SNI demo | C server `:8443` (TLS) | none | `start.sh` |
| [`tls_pq_demo/`](tls_pq_demo/README.md) | HTTP→HTTPS + classical/PQC TLS | C server `:8094` → redirect, `:8444` (TLS) | none | `start.sh`, `probe.sh`, `gen-certs.sh` |
| [`http2_demo/`](http2_demo/README.md) | HTTP/2 multiplexing demo | C server `:8096` (h2c) / `:8446` (TLS ALPN h2) | none | `start.sh` |
| [`dict_delta_demo/`](dict_delta_demo/README.md) | RFC 9842 compression dictionary delta (`dcb`/`dcz`) | C server `:8098` (HTTP) | none (Python ctypes uses system libzstd/libbrotli offline) | `start.sh`, `probe.py`, `make_sidecars.py` |
| [`microservices_gateway/`](microservices_gateway/README.md) | API gateway + canary | C server `:8095` → redirect, `:8445` (TLS) | two Python JSON microservices `:9101`, `:9102` | `start.sh` |
| [`zero_downtime_reload/`](zero_downtime_reload/README.md) | Zero-downtime reload | C server `:8092` | none | `start.sh`, `reload.sh`, `reload-demo.sh` |
| [`all-in-one/`](all-in-one/README.md) | Multi-site demo | C server `:8080`-`:8087`, `:8090`, `:8091` | all app backends above | `start.sh` |

Each script frees only the ports it owns (via `fuser -k <port>/tcp`), starts
its process detached with `setsid nohup`, waits until the port answers, and is
safe to re-run. Runtime logs go to `/tmp/minnow/`.

Logging is inspectable in every example, both from config and at runtime:

- `tls_pq_demo` and `microservices_gateway` configure per-site logging
  (`log_format json` on one vhost, `common` on the rest); edit `log_level` /
  `log_format` globally or inside a `server { }` block and restart or `reload`.
  `common` lines have no `-` placeholder columns; absent headers log as `""`.
- `microservices_gateway`, `tls_pq_demo` and `zero_downtime_reload` expose an
  admin socket; target it explicitly with
  `./minnow --admin <socket> log_level ...` / `log_format ...` (or set
  `MFWS_ADMIN=<socket>` first — without either, CLI verbs try the default
  `/tmp/mfws-admin-<uid>.sock`, which can be stale or another server's socket).
  Commands override per-site config across all workers until restart.
  `./minnow --admin <socket> status <site>` prints resolved per-site config.
- `zero_downtime_reload` switches `log_format common` → `json` via config
  reload (`minnow-reloaded.conf`).

Run `sh examples/tls_pq_demo/start.sh pq` only with Minnow built against
OpenSSL ≥ 3.5 (`make clean && make TLS_BACKEND=openssl
OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1`); the default `start.sh` mode uses
classical certificates and works on either TLS backend. `tls_pq_demo` and
`microservices_gateway` generate or ship self-signed certificates for local
demos; use `--cacert` or `-k` with curl.

Stop one example by its ports, for example:

```sh
fuser -k 8083/tcp 4000/tcp                  # ws-chat frontend + backend
fuser -k 8095/tcp 8445/tcp 9101/tcp 9102/tcp # gateway + microservices
fuser -k 8094/tcp 8444/tcp                  # tls_pq_demo
fuser -k 8092/tcp                           # zero_downtime_reload
```
