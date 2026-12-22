#!/bin/sh
# Start the LLM chat backend: zero-dependency Node HTTP server on :3999.
# Reads ~/.config/opencode/opencode.json (override with OPENCODE_CONFIG).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/webui-backend.log"
mkdir -p "$LOGDIR"

if ! command -v node >/dev/null 2>&1; then
  echo "node not found on PATH (Node.js 18+ required)" >&2
  exit 1
fi

fuser -k 3999/tcp 2>/dev/null || true
sleep 0.3

setsid nohup node "$HERE/server/server.js" 3999 >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:3999/api/health; then
    echo "webui backend :3999 up — log: $LOG"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "webui backend failed to answer on :3999 (see $LOG)" >&2
exit 1
