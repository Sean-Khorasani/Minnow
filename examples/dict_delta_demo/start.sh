#!/bin/sh
# Start the RFC 9842 compression-dictionary delta demo on 127.0.0.1:8098.
#
#   sh examples/dict_delta_demo/start.sh
#   python3 examples/dict_delta_demo/probe.py
#
# Runtime assets, dictionary, sidecars and config live under
# /tmp/minnow/dict_delta_demo — nothing generated is written into the repo.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
RUN_DIR=/tmp/minnow/dict_delta_demo
SITE="$RUN_DIR/site"
LOG="$RUN_DIR/server.log"
HTTP_PORT=${DICT_DEMO_PORT:-8098}

if [ ! -x "$ROOT/webserver" ]; then
    echo "building webserver..."
    make -C "$ROOT" >/dev/null
fi

mkdir -p "$SITE/dict" "$SITE/app"
# Generate deterministic v1 bundle (dictionary) and v2 bundle (delta target).
python3 - "$SITE" <<'PYEOF'
import sys
site = sys.argv[1]
v1 = ('function renderDashboard(userId, options) {\n'
      '    const cfg = buildDefaultConfig(options);\n'
      '    logTelemetry("dashboard.render", userId);\n'
      '    return mountComponent("#root", cfg);\n'
      '}\n') * 220
v2 = v1.replace('buildDefaultConfig(options)', 'buildV2DefaultConfig(options, true)') + (
    '\n// v2 additions\nexport const bundleVersion = "2.0.0";\n'
    'export function prefetchDashboard(id) { return preloadRoute("/dashboard/" + id); }\n'
)
open(site + '/dict/app-v1.js', 'w', encoding='utf-8').write(v1)
open(site + '/app/app-v2.js', 'w', encoding='utf-8').write(v2)
PYEOF

python3 "$HERE/make_sidecars.py" "$SITE/dict/app-v1.js" "$SITE/app/app-v2.js"

cat > "$RUN_DIR/webserver.conf" <<EOF
workers 1
admin_listen none
log_level info

server {
    listen 127.0.0.1:$HTTP_PORT
    server_name localhost
    root $SITE
    index index.html
    gzip 1
    gzip_min_size 256
    precompressed 1
    use_as_dictionary /dict/app-v1.js /app/*.js demo-bundle-v1
}
EOF
printf '<html><body><h1>RFC 9842 dictionary delta demo</h1><p>See probe.py</p></body></html>\n' > "$SITE/index.html"

fuser -k "$HTTP_PORT"/tcp >/dev/null 2>&1 || true
sleep 0.3
setsid nohup "$ROOT/webserver" "$RUN_DIR/webserver.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -sf -m 1 "http://127.0.0.1:$HTTP_PORT/dict/app-v1.js" >/dev/null 2>&1; then
        echo "dict_delta_demo up: http://127.0.0.1:$HTTP_PORT/"
        echo "  dictionary: /dict/app-v1.js  (Use-As-Dictionary: match=\"/app/*.js\", id=\"demo-bundle-v1\")"
        echo "  target:     /app/app-v2.js   (Link rel=compression-dictionary + .dcz/.dcb sidecars)"
        echo "  verify:     python3 $HERE/probe.py"
        exit 0
    fi
    i=$((i + 1))
    sleep 0.25
done
echo "dict_delta_demo failed to start (see $LOG)" >&2
exit 1
