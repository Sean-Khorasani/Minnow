"""Unique-signature wrk load helper for gateway HMAC signing benchmarks.

The gateway replay cache intentionally rejects repeated identical signed
requests, so a static-header ab run cannot measure the accepted signing path.
This helper precomputes a cycling table of fresh HMAC-signed targets for wrk's
Lua request script; each request uses a unique target/nonce and the table is
larger than the replay cache so reused signatures have been evicted.
"""
import hashlib
import hmac
import os
import re
import subprocess
import tempfile
import time

_nonce_lock = None
_nonce_value = 0


def _next_nonce():
    global _nonce_lock, _nonce_value
    if _nonce_lock is None:
        import threading
        _nonce_lock = threading.Lock()
    with _nonce_lock:
        _nonce_value += 1
        return '%d-%d' % (int(time.time() * 1000), _nonce_value)


def make_signed_lua(directory, base_path='/index.html', count=2048,
                    keyid='matrix-sign', secret='matrix-secret-key'):
    ts = str(int(time.time()))
    nonce = _next_nonce()
    lua_path = os.path.join(directory, 'signed-%s.lua' % nonce.replace('-', '_'))
    lines = ['local reqs = {']
    for i in range(count):
        path = '%s?bench=%s-%d' % (base_path, nonce, i)
        canon = ('GET\n%s\n%s\n%s\n%s' % (
            path, ts, hashlib.sha256(b'').hexdigest(), keyid)).encode()
        sig = hmac.new(secret.encode(), canon, hashlib.sha256).hexdigest()
        lines.append('{p="%s",h={["X-MF-Key-Id"]="%s",'
                     '["X-MF-Timestamp"]="%s",'
                     '["X-MF-Signature"]="v1=%s"}},' % (path, keyid, ts, sig))
    lines.append('}')
    lines.append('local i = 0')
    lines.append('function request()')
    lines.append('  i = i + 1')
    lines.append('  local r = reqs[(i % #reqs) + 1]')
    lines.append('  return wrk.format("GET", r.p, r.h)')
    lines.append('end')
    with open(lua_path, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    return lua_path


def run_signed_wrk(wrk, port, base_path='/index.html', duration=1.0,
                   conns=20, count=2048, keyid='matrix-sign',
                   secret='matrix-secret-key'):
    tmp = tempfile.mkdtemp(prefix='minnow-sign-wrk-')
    try:
        lua = make_signed_lua(tmp, base_path, count, keyid, secret)
        cmd = [wrk, '-t1', '-c', str(conns), '-d', '%ds' % max(1, int(duration)),
               '--latency', '-s', lua,
               'http://127.0.0.1:%d%s' % (port, base_path)]
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=max(30, duration * 3 + 15))
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout)[-240:])
        out = r.stdout
        m = re.search(r'Requests/sec:\s+([0-9.]+)', out)
        if not m:
            raise RuntimeError('wrk did not report Requests/sec: ' + out[-200:])
        non2xx = 0
        me = re.search(r'Non-2xx or 3xx responses:\s+(\d+)', out)
        if me:
            non2xx = int(me.group(1))
        sockerr = 0
        ms = re.search(r'Socket errors:\s*connect\s+(\d+),\s*read\s+(\d+),'
                       r'\s*write\s+(\d+),\s*timeout\s+(\d+)', out)
        if ms:
            sockerr = sum(int(x) for x in ms.groups())
        if non2xx or sockerr:
            raise RuntimeError('signed wrk errors: non2xx=%d socket=%d' %
                               (non2xx, sockerr))
        mean_ms = 0.0
        ml = re.search(r'Latency\s+([0-9.]+)(us|ms|s)\s+([0-9.]+)(us|ms|s)',
                       out)
        if ml:
            v = float(ml.group(3))
            unit = ml.group(4)
            mean_ms = v / 1000.0 if unit == 'us' else (
                v if unit == 'ms' else v * 1000.0)
        return float(m.group(1)), mean_ms
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
