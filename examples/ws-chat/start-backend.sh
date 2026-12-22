#!/bin/sh
# Start the WebSocket chat backend: zero-dependency raw RFC 6455 server
# (node:net) on 127.0.0.1:4000.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/ws-chat-backend.log"
mkdir -p "$LOGDIR"

if ! command -v node >/dev/null 2>&1; then
  echo "node not found on PATH (Node.js 18+ required)" >&2
  exit 1
fi

fuser -k 4000/tcp 2>/dev/null || true
sleep 0.3

setsid nohup node "$HERE/server.js" 4000 >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if ss -ltn 2>/dev/null | grep -Eq '127\.0\.0\.1:4000([[:space:]]|$)'; then
    echo "ws-chat backend :4000 up (raw WebSocket frames) — log: $LOG"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "ws-chat backend failed to listen on :4000 (see $LOG)" >&2
exit 1
