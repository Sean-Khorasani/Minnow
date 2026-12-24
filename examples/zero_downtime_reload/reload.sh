#!/bin/sh
# Reload a config into the running demo (default: webserver-reloaded.conf).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
SOCK=/tmp/minnow-reload-admin.sock
CONF=${1:-"$HERE/webserver-reloaded.conf"}
MFWS_ADMIN="$SOCK" "$ROOT/webserver" reload "$CONF"
