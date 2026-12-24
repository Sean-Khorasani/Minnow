#!/bin/sh
# Start the microservices gateway demo: two JSON microservices + Minnow
# HTTPS API gateway front door (HTTP :8095 redirects to HTTPS :8445).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
ADMIN=/tmp/minnow-gateway-admin.sock
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
    echo "building webserver..."
    make -C "$ROOT" >/dev/null
fi

fuser -k 8095/tcp 8445/tcp 9101/tcp 9102/tcp >/dev/null 2>&1 || true
sleep 0.3

setsid nohup python3 "$HERE/service.py" stable 9101 v1 \
    >"$LOGDIR/gateway-stable.log" 2>&1 </dev/null &
setsid nohup python3 "$HERE/service.py" canary 9102 v2 \
    >"$LOGDIR/gateway-canary.log" 2>&1 </dev/null &

# Wait for both microservices before starting the gateway, so startup probes
# never show up in the gateway log as transient 502s.
i=0
while [ "$i" -lt 40 ]; do
    if curl -sf -m 1 http://127.0.0.1:9101/api/health 2>/dev/null | grep -q '"service": "stable"' \
       && curl -sf -m 1 http://127.0.0.1:9102/api/health 2>/dev/null | grep -q '"service": "canary"'; then
        break
    fi
    i=$((i + 1))
    sleep 0.25
done
if [ "$i" -ge 40 ]; then
    echo "microservices gateway: backends failed to start (see $LOGDIR/gateway-*.log)" >&2
    tail -10 "$LOGDIR/gateway-stable.log" "$LOGDIR/gateway-canary.log" >&2 || true
    fuser -k 9101/tcp 9102/tcp >/dev/null 2>&1 || true
    exit 1
fi

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" \
    >"$LOGDIR/gateway.log" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -skf -m 1 --resolve stable.local:8445:127.0.0.1 \
            https://stable.local:8445/api/health 2>/dev/null | grep -q '"service": "stable"' \
       && curl -skf -m 1 --resolve canary.local:8445:127.0.0.1 \
            https://canary.local:8445/api/health 2>/dev/null | grep -q '"service": "canary"'; then
        echo "microservices gateway up:"
        echo "  HTTP  :8095 -> 301 Location: https://127.0.0.1:8445"
        echo "  HTTPS :8445 stable.local -> stable/ + API :9101 (common log)"
        echo "  HTTPS :8445 canary.local -> canary/ + API :9102 (JSON log)"
        echo
        echo "  curl -s -D - -o /dev/null http://127.0.0.1:8095/"
        echo "  curl -sk --resolve stable.local:8445:127.0.0.1 https://stable.local:8445/api/health"
        echo "  curl -sk --resolve canary.local:8445:127.0.0.1 https://canary.local:8445/api/health"
        echo
        echo "  logs: tail -f $LOGDIR/gateway.log"
        echo "  runtime logging (workers=2, shared, via --admin socket):"
        echo "    $ROOT/webserver --admin $ADMIN log_level debug"
        echo "    $ROOT/webserver --admin $ADMIN log_format json"
        echo "    $ROOT/webserver --admin $ADMIN log_level"
        echo "  zero-downtime canary promotion:"
        echo "    $ROOT/webserver --admin $ADMIN reload $HERE/webserver-reloaded.conf"
        exit 0
    fi
    i=$((i + 1))
    sleep 0.25
done
echo "microservices gateway failed to start (see $LOGDIR/gateway.log)" >&2
tail -20 "$LOGDIR/gateway.log" >&2 || true
exit 1
