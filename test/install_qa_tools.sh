#!/bin/sh
# Optional installer for external Minnow QA tools (not required to build).
# Installs Hypothesis (PyPI) and h2spec (Go) into user locations. Optional
# Caddy/AFL++/Coverity remain opt-in if already present or installed manually.
set -e
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PY=${PYTHON:-python3}
echo "== installing Hypothesis =="
if $PY -m pip install --user --break-system-packages -r "$ROOT/test/requirements-qa.txt" 2>/dev/null; then
    :
else
    $PY -m pip install --user -r "$ROOT/test/requirements-qa.txt"
fi
$PY -c "import hypothesis; print('hypothesis', hypothesis.__version__)"
echo "== installing h2spec (Go) =="
if command -v go >/dev/null 2>&1; then
    BIN=${MF_QA_BIN:-$HOME/.local/bin}
    mkdir -p "$BIN"
    GOBIN="$BIN" go install github.com/summerwind/h2spec/cmd/h2spec@latest
    "$BIN/h2spec" --version 2>&1 | head -1 || true
else
    echo "go toolchain not found; install h2spec manually from https://github.com/summerwind/h2spec/releases"
fi
echo "== optional tools =="
for t in afl-fuzz afl-clang-fast cov-build caddy nginx valgrind clang ab; do
    if command -v "$t" >/dev/null 2>&1; then
        echo "  found: $t"
    else
        echo "  optional/not installed: $t"
    fi
done
echo "QA tools ready. Run: make test-qa"
