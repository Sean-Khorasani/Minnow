#!/bin/sh
# Start the chat frontend/front door: Minnow on :8080 serving
# frontend/dist statically and proxying /api to the Node backend (:3999).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/webui-frontend.log"
mkdir -p "$LOGDIR"

if [ ! -f "$HERE/frontend/dist/index.html" ]; then
  if ! command -v npm >/dev/null 2>&1; then
    echo "frontend/dist is missing and npm is not installed; cannot build the UI" >&2
    exit 1
  fi
  echo "frontend/dist missing — installing dependencies and building..."
  (cd "$HERE/frontend" && npm ci --no-audit --no-fund && npm run build)
fi

if [ ! -x "$ROOT/webserver" ]; then
  echo "building webserver..."
  make -C "$ROOT" >/dev/null
fi

fuser -k 8080/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:8080/; then
    echo "webui frontend :8080 up — http://127.0.0.1:8080/ (needs backend on :3999)"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "webui frontend failed to answer on :8080 (see $LOG)" >&2
exit 1
