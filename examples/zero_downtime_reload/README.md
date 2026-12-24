# Minnow — zero-downtime configuration reload demo

One Minnow process (`workers 2`) serves `http://127.0.0.1:8092/` from
`site-a/`. Reloading `webserver-reloaded.conf` swaps the root to `site-b/`
and switches request logs from `common` format to JSON without a restart
and without dropping requests or closing live connections.

## Run

From the repository root (after `make`, or let the script build):

    sh examples/zero_downtime_reload/start.sh

Then:

    curl -s http://127.0.0.1:8092/              # site-a

    # automatic zero-failure traffic test (starts the server, streams
    # requests, reloads to config B mid-flight, verifies every response is 200)
    sh examples/zero_downtime_reload/reload-demo.sh

Manual reload and check:

    ./webserver --admin /tmp/minnow-reload-admin.sock reload "$PWD/examples/zero_downtime_reload/webserver-reloaded.conf"
    curl -s http://127.0.0.1:8092/              # site-b
    sh examples/zero_downtime_reload/reload.sh "$PWD/examples/zero_downtime_reload/webserver.conf"
    curl -s http://127.0.0.1:8092/              # site-a again

Logs go to `/tmp/minnow/zero_downtime_reload.log`. The demo script prints
the count of requests, HTTP 200s, and site-a/site-b responses.

## Logging: config and runtime

Config logging is in the two files:

- `webserver.conf`: `log_level info`, `log_format common`
- `webserver-reloaded.conf`: `log_level info`, `log_format json`

Reloading config B changes request lines from `common` format to one JSON
object per line; reloading config A changes them back.

Runtime logging (shared across both workers via the SHM control block). Use
`--admin` or export `MFWS_ADMIN` (without either, CLI commands hit the
default `/tmp/mfws-admin-<uid>.sock`):

    ./webserver --admin /tmp/minnow-reload-admin.sock log_level          # current runtime level
    ./webserver --admin /tmp/minnow-reload-admin.sock log_level silent   # silence request logs
    ./webserver --admin /tmp/minnow-reload-admin.sock log_level debug    # verbose
    ./webserver --admin /tmp/minnow-reload-admin.sock log_level info     # info
    ./webserver --admin /tmp/minnow-reload-admin.sock log_format         # current runtime format
    ./webserver --admin /tmp/minnow-reload-admin.sock log_format json    # JSON lines now
    ./webserver --admin /tmp/minnow-reload-admin.sock log_format common  # common lines now
    ./webserver --admin /tmp/minnow-reload-admin.sock status 0           # resolved config (root + log_*)

The runtime values override per-site config for request logs until the
server is restarted.

Stop the server with:

    fuser -k 8092/tcp
