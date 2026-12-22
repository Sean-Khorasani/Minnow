#!/bin/sh
# Start the Sinatra + SQLite Linkloom backend on 127.0.0.1:4003.
# Gems live in /tmp/minnow/gems and are installed on first run.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/sinatra-linkloom-backend.log"
GEMDIR=${LINKLOOM_GEMDIR:-$LOGDIR/gems}
mkdir -p "$LOGDIR" "$GEMDIR"

SYSTEM_GEMS=$(ruby -e 'print Gem.path.join(":")')
export GEM_HOME="$GEMDIR"
export GEM_PATH="$GEMDIR:$SYSTEM_GEMS"

if ! ruby -e 'require "sinatra/base"; require "rackup"; require "webrick"; require "sqlite3"' >/dev/null 2>&1; then
  echo "installing Ruby gems (sinatra, rackup, webrick, sqlite3)..."
  gem install --install-dir "$GEMDIR" --no-document \
    'sinatra:4.2.2' 'rackup:2.3.1' 'webrick:1.8.1' 'sqlite3:2.10.2' >/dev/null
fi

fuser -k 4003/tcp 2>/dev/null || true
sleep 0.3

setsid nohup env GEM_HOME="$GEMDIR" GEM_PATH="$GEM_PATH" \
  ruby "$HERE/app.rb" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 60 ]; do
  if curl -sf -o /dev/null --max-time 1 http://127.0.0.1:4003/api/health; then
    echo "sinatra-linkloom backend :4003 up (Sinatra + SQLite) — log: $LOG"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.25
done
echo "sinatra-linkloom backend failed to answer on :4003 (see $LOG)" >&2
exit 1
