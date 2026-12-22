#!/bin/sh
# Start the WebSocket chat frontend/front door: Minnow on :8083
# serving the chat UI and tunneling RFC 6455 upgrades on /ws to :4000.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/ws-chat-frontend.log"
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
  echo "building webserver..."
  make -C "$ROOT" >/dev/null
fi

fuser -k 8083/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:8083/; then
    echo "ws-chat frontend :8083 up — http://127.0.0.1:8083/ (needs backend on :4000)"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "ws-chat frontend failed to answer on :8083 (see $LOG)" >&2
exit 1
