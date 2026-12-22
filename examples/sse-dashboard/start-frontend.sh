#!/bin/sh
# Start the SSE dashboard frontend/front door: Minnow on :8084
# serving the UI and proxying /events and /api to the Node backend (:4001).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/sse-dashboard-frontend.log"
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
  echo "building webserver..."
  make -C "$ROOT" >/dev/null
fi

fuser -k 8084/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:8084/; then
    echo "sse-dashboard frontend :8084 up — http://127.0.0.1:8084/ (needs backend on :4001)"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "sse-dashboard frontend failed to answer on :8084 (see $LOG)" >&2
exit 1
