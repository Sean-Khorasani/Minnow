# Examples

Ten self-contained sample projects that exercise `Minnow`:
seven backend-driven web apps, one static multi-page showcase, one HTTPS/SNI
demo, and one all-in-one config that hosts every front door from a single
process. Each folder has its own README, config and run scripts; nothing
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
sh examples/all-in-one/start.sh          # all front doors, one process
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
| [`all-in-one/`](all-in-one/README.md) | Multi-site demo | C server `:8080`-`:8087`, `:8090`, `:8091` | all of the above backends | `start.sh` |

Each script frees only the port it owns (via `fuser -k <port>/tcp`), starts
its process detached with `setsid nohup`, waits until the port answers, and
is safe to re-run. Runtime logs go to `/tmp/minnow/`.

Stop one example by its ports, for example:

```sh
fuser -k 8083/tcp 4000/tcp   # ws-chat frontend + backend
```
