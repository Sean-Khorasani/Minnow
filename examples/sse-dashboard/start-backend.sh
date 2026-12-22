#!/bin/sh
# Start the SSE dashboard backend: zero-dependency Node HTTP server on
# 127.0.0.1:4001 (/events, /api/state, /api/health).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/sse-dashboard-backend.log"
mkdir -p "$LOGDIR"

if ! command -v node >/dev/null 2>&1; then
  echo "node not found on PATH (Node.js 18+ required)" >&2
  exit 1
fi

fuser -k 4001/tcp 2>/dev/null || true
sleep 0.3

setsid nohup node "$HERE/server.js" 4001 >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:4001/api/health; then
    echo "sse-dashboard backend :4001 up — log: $LOG"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "sse-dashboard backend failed to answer on :4001 (see $LOG)" >&2
exit 1
