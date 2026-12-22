# all-in-one — one process, one config, every sample app

A single `webserver.conf` with `server { }` blocks makes the C webserver the
unified front door for all sample apps at once — Apache `<VirtualHost>` /
nginx `server{}` style.

## What runs where

| Port | Site | Backend |
|---|---|---|
| 8080 | webui chat (`proxy /api`) | Node `:3999` |
| 8081 | php guestbook (`fastcgi /guestbook`) | php-fpm `:9001` |
| 8082 | cgi-retro (`fastcgi /`) | fcgiwrap `:9003` |
| 8083 | ws chat (`ws /ws`) | raw frame backend `:4000` |
| 8084 | sse dashboard (`proxy /events,/api`) | Node `:4001` |
| 8085 | static gallery (pure static) | none |
| 8086 | fastapi inventory (`proxy /api`) | Uvicorn `:4002` |
| 8087 | sinatra linkloom (`proxy /api,/r`) | WEBrick `:4003` |
| 8090 | name vhosts: `a.local` / `b.local` / `*.local` | none |
| 8091 | `strict_host 1` (`solo.local` only, else 421) | none |

Backends are separate processes by design (each app keeps its own
`start-backend.sh`); the front door is ONE pid. Global directives at the
top of `webserver.conf` are inherited defaults; each block overrides what
it needs (e.g. cgi-retro's smaller `max_body`, gallery's `cache_max_age`).
Relative roots resolve against the config file's directory.

## Run it

```sh
# 1. start the backends you want to demo (any subset):
sh examples/webui/start-backend.sh          # :3999
sh examples/php-guestbook/start-backend.sh # :9001
sh examples/cgi-retro/start-backend.sh     # :9003 (compiles the CGI)
sh examples/ws-chat/start-backend.sh        # :4000
sh examples/sse-dashboard/start-backend.sh # :4001
sh examples/fastapi-inventory/start-backend.sh # :4002
sh examples/sinatra-linkloom/start-backend.sh  # :4003

# 2. start the single front door:
sh examples/all-in-one/start.sh

# 3. poke it:
curl -s http://127.0.0.1:8080/ | head -1        # webui dist
curl -s http://127.0.0.1:8081/guestbook/api     # php-fpm via FastCGI
curl -s http://127.0.0.1:8082/time              # fcgiwrap CGI
curl -s -H 'Host: a.local' http://127.0.0.1:8090/   # vhost A root
curl -s -H 'Host: b.local' http://127.0.0.1:8090/   # vhost B root
curl -s -H 'Host: zzz.local' http://127.0.0.1:8090/ # wildcard root
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: solo.local' http://127.0.0.1:8091/  # 200
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: other.host' http://127.0.0.1:8091/  # 421

# stop the front door (backends keep running):
fuser -k 8080/tcp 8081/tcp 8082/tcp 8083/tcp 8084/tcp 8085/tcp 8086/tcp 8087/tcp 8090/tcp 8091/tcp
```

## Why this matters

- **One pid serves everything** — `ss -tlnp` shows a single webserver
  process (plus fork workers) on all ten ports.
- **No cross-site bleed**: each server block owns its cache instance,
  root, routes and limits; the suite proves it with wrong-Host probes.
- **Flat confs still work**: the per-app `webserver.conf` files are the
  old flat style and keep working byte-for-byte (compat proof).
