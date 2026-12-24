#!/bin/sh
# Continuously request http://127.0.0.1:8092/ while reloading the config,
# then report HTTP statuses and which site (A -> B) was served.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
BASE=http://127.0.0.1:8092
OUT=/tmp/minnow/reload-demo-results.txt
mkdir -p /tmp/minnow

sh "$HERE/start.sh" >/dev/null

: > "$OUT"
(
    i=0
    while [ "$i" -lt 120 ]; do
        if body=$(curl -sf -m 2 "$BASE/" 2>/dev/null); then
            printf '%s|200\n' "$(printf '%s' "$body" | grep -o 'site-[ab]' | head -1)" >> "$OUT"
        else
            printf 'ERR\n' >> "$OUT"
        fi
        i=$((i + 1))
        sleep 0.02
    done
) &
LOOP=$!
sleep 0.4
sh "$HERE/reload.sh" >/dev/null
wait "$LOOP"

total=$(wc -l < "$OUT" | tr -d ' ')
ok200=$(grep -c 'site-[ab]|200$' "$OUT" || true)
a=$(grep -c '^site-a|200$' "$OUT" || true)
b=$(grep -c '^site-b|200$' "$OUT" || true)
echo "requests=$total http200=$ok200 site-a=$a site-b=$b"
if [ "$ok200" = "$total" ] && [ "$a" -gt 0 ] && [ "$b" -gt 0 ]; then
    echo "PASS: zero failed requests during reload; site-a -> site-b"
    exit 0
fi
echo "FAIL: reload dropped requests or did not switch roots" >&2
exit 1
