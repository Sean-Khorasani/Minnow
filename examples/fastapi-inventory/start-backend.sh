#!/bin/sh
# Start the FastAPI + SQLite inventory backend on 127.0.0.1:4002.
# A small virtualenv lives under /tmp/minnow/venv-fastapi and
# is created + populated from requirements.txt on first run.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/fastapi-inventory-backend.log"
VENV=${FASTAPI_VENV:-$LOGDIR/venv-fastapi}
PYTHON=${PYTHON:-python3}
mkdir -p "$LOGDIR"

if [ ! -x "$VENV/bin/python" ]; then
  echo "creating FastAPI virtualenv at $VENV ..."
  "$PYTHON" -m venv "$VENV"
fi
if ! "$VENV/bin/python" -c 'import fastapi, uvicorn' >/dev/null 2>&1; then
  echo "installing Python requirements..."
  "$VENV/bin/pip" install --disable-pip-version-check -q -r "$HERE/requirements.txt"
fi

fuser -k 4002/tcp 2>/dev/null || true
sleep 0.3

setsid nohup "$VENV/bin/uvicorn" app:app \
  --app-dir "$HERE" \
  --host 127.0.0.1 --port 4002 \
  --log-level warning \
  >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 60 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:4002/api/health; then
    echo "fastapi-inventory backend :4002 up (FastAPI + SQLite) — log: $LOG"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "fastapi-inventory backend failed to answer on :4002 (see $LOG)" >&2
exit 1
