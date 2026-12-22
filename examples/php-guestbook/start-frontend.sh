#!/bin/sh
# Start the PHP guestbook frontend/front door: Minnow on :8081
# serving public/ statically and offloading /guestbook to php-fpm (:9001).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/php-guestbook-frontend.log"
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
  echo "building webserver..."
  make -C "$ROOT" >/dev/null
fi

fuser -k 8081/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:8081/; then
    echo "php-guestbook frontend :8081 up — http://127.0.0.1:8081/guestbook/"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "php-guestbook frontend failed to answer on :8081 (see $LOG)" >&2
exit 1
