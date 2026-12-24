# Minnow — microservices gateway demo

ONE Minnow process is the API gateway in front of two small JSON
microservices. It shows the microservices/API-gateway reading of the
project plus canary routing, HTTP→HTTPS redirect, runtime logging control,
and zero-downtime config reload.

```
                 HTTP :8095  --301-->  https://127.0.0.1:8445
                                             |
                         +-------------------+-------------------+
                         | SNI stable.local  | SNI canary.local  |
                         | root stable/      | root canary/      |
                         | /api -> :9101     | /api -> :9102     |
                         +---------+---------+---------+---------+
                                   |                   |
                       stable service :9101   canary service :9102
```

## Run

From the repository root (after `make`, or let the script build):

    sh examples/microservices_gateway/start.sh

The script starts both Python microservices and the Minnow gateway in the
background, logging to `/tmp/minnow/gateway*.log`, and waits until both
vhosts answer. Stop everything with:

    fuser -k 8095/tcp 8445/tcp 9101/tcp 9102/tcp

## Check the gateway and redirect

    # HTTP redirect (301, Location: https://127.0.0.1:8445)
    curl -s -D - -o /dev/null http://127.0.0.1:8095/

    # stable vhost: static page + proxied microservice API
    curl -sk --resolve stable.local:8445:127.0.0.1 https://stable.local:8445/
    curl -sk --resolve stable.local:8445:127.0.0.1 https://stable.local:8445/api/health

    # canary vhost: static page + proxied canary microservice API
    curl -sk --resolve canary.local:8445:127.0.0.1 https://canary.local:8445/
    curl -sk --resolve canary.local:8445:127.0.0.1 https://canary.local:8445/api/health

The API responses are JSON:

    {"service": "stable", "version": "v1", "canary": false, "path": "/api/health"}
    {"service": "canary", "version": "v2", "canary": true,  "path": "/api/health"}

## Logging: config and runtime

The config sets `log_level info` and `log_format common` globally, while
the canary vhost overrides `log_format json`:

    tail -f /tmp/minnow/gateway.log

A request to `stable.local` is logged in `common` format (client IP,
timestamp, request, status, bytes, real `Referer`/`User-Agent` — or `""`
when absent — and trailing `req_id=`, with no `-` placeholder columns);
a request to `canary.local` is logged as one JSON object per line.

Runtime control is enabled on `/tmp/minnow-gateway-admin.sock` (workers=2;
changes are stored in the shared control block so every worker sees them
immediately). Use `--admin` (or export `MFWS_ADMIN` in the same shell):

    export MFWS_ADMIN=/tmp/minnow-gateway-admin.sock   # or use --admin on each call

    ./webserver --admin /tmp/minnow-gateway-admin.sock log_level debug
    ./webserver log_level                 # show current runtime level
    ./webserver log_level silent          # suppress request logs on all workers
    ./webserver log_level info            # restore request logs
    ./webserver log_format                # show current runtime format
    ./webserver log_format json           # override all sites to JSON lines
    ./webserver log_format common         # override all sites to common format
    ./webserver status stable.local       # resolved config (incl. log_level/format)

To change logging in the **config**, edit `log_level` / `log_format` (global
or inside a `server { }` block) in `webserver.conf` and restart, or apply a
config-only change with `reload`:

    ./webserver --admin /tmp/minnow-gateway-admin.sock reload "$PWD/examples/microservices_gateway/webserver.conf"

Runtime admin values take precedence for request logs until the server is
restarted; removing the runtime override is done by restarting.

## Zero-downtime canary promotion (reload)

`webserver-reloaded.conf` keeps the same listeners, TLS policy, site count
and cache/timing settings, but changes the canary vhost's `root` to
`canary-v2/` and drops its per-site `log_format` override. Reload it while
serving (use `--admin` when you do not export `MFWS_ADMIN`):

    ./webserver --admin /tmp/minnow-gateway-admin.sock reload "$PWD/examples/microservices_gateway/webserver-reloaded.conf"

Then:

    curl -sk --resolve canary.local:8445:127.0.0.1 https://canary.local:8445/

returns the `canary-v2` page, and canary request lines now use the global
common format. Live connections are preserved; in-flight requests on a
worker may still use the previous config until the worker picks up the
reload (the next request shows the new state). Listener/TLS/cache/worker
changes are rejected by reload and require a restart.
