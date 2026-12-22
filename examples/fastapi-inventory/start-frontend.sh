#!/bin/sh
# Start the FastAPI inventory frontend/front door: Minnow on
# :8086 serving public/ and reverse-proxying /api to FastAPI (:4002).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/fastapi-inventory-frontend.log"
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
  echo "building webserver..."
  make -C "$ROOT" >/dev/null
fi

fuser -k 8086/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:8086/; then
    echo "fastapi-inventory frontend :8086 up — http://127.0.0.1:8086/ (needs backend on :4002)"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "fastapi-inventory frontend failed to answer on :8086 (see $LOG)" >&2
exit 1
