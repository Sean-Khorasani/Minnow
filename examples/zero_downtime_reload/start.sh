#!/bin/sh
# Start the zero-downtime reload demo on http://127.0.0.1:8092/.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/zero_downtime_reload.log"
SOCK=/tmp/minnow-reload-admin.sock
mkdir -p "$LOGDIR"

if [ ! -x "$ROOT/webserver" ]; then
    echo "building webserver..."
    make -C "$ROOT" >/dev/null
fi

fuser -k 8092/tcp >/dev/null 2>&1 || true
sleep 0.3
rm -f "$SOCK"
setsid nohup "$ROOT/webserver" "$HERE/webserver.conf" \
    >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -sf -m 1 http://127.0.0.1:8092/ | grep -q 'site-a'; then
        echo "zero-downtime reload demo up on http://127.0.0.1:8092/ (site-a)"
        echo "  logs: tail -f $LOG"
        echo "  runtime logging (via --admin socket):"
        echo "    $ROOT/webserver --admin $SOCK log_level debug"
        echo "    $ROOT/webserver --admin $SOCK log_format json"
        echo "    $ROOT/webserver --admin $SOCK log_level"
        echo "  reload config B (canary/root swap in place):"
        echo "    $ROOT/webserver --admin $SOCK reload $HERE/webserver-reloaded.conf"
        echo "  zero-failure traffic demo:"
        echo "    sh $HERE/reload-demo.sh"
        exit 0
    fi
    i=$((i + 1))
    sleep 0.25
done
echo "reload demo failed to start (see $LOG)" >&2
tail -20 "$LOG" >&2 || true
exit 1
