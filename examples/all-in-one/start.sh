#!/bin/sh
# Start the all-in-one front door: ONE webserver process, ONE config file
# hosting every sample app (webui, guestbook, cgi-retro, ws-chat,
# sse-dashboard, gallery, fastapi, sinatra) plus name-vhost demo blocks.
#
# Backends stay separate processes (start them with each app's own
# start-backend.sh); this script only owns the C front-door ports.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/all-in-one.log"
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
  echo "building webserver..."
  make -C "$ROOT" >/dev/null
fi

fuser -k 8080/tcp 8081/tcp 8082/tcp 8083/tcp 8084/tcp 8085/tcp 8086/tcp 8087/tcp 8090/tcp 8091/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:8085/; then
    echo "all-in-one front door up (single process):"
    echo "  :8080 webui chat   :8081 php guestbook   :8082 cgi-retro"
    echo "  :8083 ws chat      :8084 sse dashboard   :8085 static gallery"
    echo "  :8086 fastapi      :8087 sinatra         :8090/:8091 vhosts"
    echo "Backends must run separately (see examples/*/start-backend.sh)."
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "all-in-one failed to answer on :8085 (see $LOG)" >&2
exit 1
