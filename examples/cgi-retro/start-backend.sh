#!/bin/sh
# Start the CGI bulletin board backend: fcgiwrap on 127.0.0.1:9003.
# fcgiwrap execs ./cgi-retro, compiled from main.c on first start or update.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/cgi-retro-backend.log"
mkdir -p "$LOGDIR"

if [ ! -x "$HERE/cgi-retro" ] || [ "$HERE/main.c" -nt "$HERE/cgi-retro" ]; then
  echo "compiling cgi-retro..."
  cc -O2 -Wall -Wextra -Werror -o "$HERE/cgi-retro" "$HERE/main.c"
fi

if ! command -v fcgiwrap >/dev/null 2>&1; then
  echo "fcgiwrap not found on PATH" >&2
  exit 1
fi

fuser -k 9003/tcp 2>/dev/null || true
sleep 0.3

setsid nohup fcgiwrap -s tcp:127.0.0.1:9003 -c 2 >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if ss -ltn 2>/dev/null | grep -Eq '127\.0\.0\.1:9003([[:space:]]|$)'; then
    echo "cgi-retro backend :9003 up (fcgiwrap) — log: $LOG"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "cgi-retro backend failed to listen on :9003 (see $LOG)" >&2
exit 1
