#!/bin/sh
# Start the CGI bulletin board frontend/front door: Minnow on
# :8082, which sends every request to fcgiwrap (:9003).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/cgi-retro-frontend.log"
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
  echo "building webserver..."
  make -C "$ROOT" >/dev/null
fi

fuser -k 8082/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  # Any HTTP response means the front door is listening; 502 just means the
  # CGI backend has not been started yet.
  if curl -s -o /dev/null --max-time 1 http://127.0.0.1:8082/; then
    echo "cgi-retro frontend :8082 up — http://127.0.0.1:8082/ (needs backend on :9003)"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "cgi-retro frontend failed to answer on :8082 (see $LOG)" >&2
exit 1
