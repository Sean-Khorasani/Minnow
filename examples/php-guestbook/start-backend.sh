#!/bin/sh
# Start the PHP guestbook backend: php-fpm (FastCGI) on 127.0.0.1:9001
# using the pool config beside this script.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/php-fpm-stderr.log"
PHP_FPM=${PHP_FPM:-php-fpm8.3}
mkdir -p "$LOGDIR" "$LOGDIR/php-sessions"

if ! command -v "$PHP_FPM" >/dev/null 2>&1; then
  echo "$PHP_FPM not found on PATH (set PHP_FPM to override)" >&2
  exit 1
fi

fuser -k 9001/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$PHP_FPM" \
  --fpm-config "$HERE/php-fpm.conf" \
  --php-ini /etc/php/8.3/fpm/php.ini \
  >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
  if ss -ltn 2>/dev/null | grep -Eq '127\.0\.0\.1:9001([[:space:]]|$)'; then
    echo "php-guestbook backend :9001 up (php-fpm) — log: $LOG"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "php-guestbook backend failed to listen on :9001 (see $LOG)" >&2
exit 1
