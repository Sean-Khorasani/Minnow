#!/bin/sh
# Start the Linkloom frontend/front door: Minnow on :8087
# serving public/ and reverse-proxying /api and /r/ to Sinatra (:4003).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/sinatra-linkloom-frontend.log"
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
  echo "building webserver..."
  make -C "$ROOT" >/dev/null
fi

fuser -k 8087/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:8087/; then
    echo "sinatra-linkloom frontend :8087 up — http://127.0.0.1:8087/ (needs backend on :4003)"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "sinatra-linkloom frontend failed to answer on :8087 (see $LOG)" >&2
exit 1
