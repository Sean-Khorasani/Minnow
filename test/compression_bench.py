#!/usr/bin/env python3
"""Benchmark dynamic gzip versus precompressed .gz/.br/.zst sidecars.

Minnow serves Brotli/Zstandard content from precomputed sidecars instead of
linking dynamic compression libraries. This probe measures the serving
throughput difference and reports one-time offline compression cost/sizes for
the same text payload using the system zlib, libbrotli and libzstd (ctypes).

Usage: python3 test/compression_bench.py ./minnow [--json FILE]
"""
import argparse
import ctypes
import gzip
import json
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
PASS = 0
FAIL = 0

try:
    _be = ctypes.CDLL('libbrotlienc.so.1')
    _be.BrotliEncoderCompress.argtypes = [
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p]
    _be.BrotliEncoderCompress.restype = ctypes.c_int
except OSError:
    _be = None
try:
    _zs = ctypes.CDLL('libzstd.so.1')
    _zs.ZSTD_compress.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_int]
    _zs.ZSTD_compress.restype = ctypes.c_size_t
    _zs.ZSTD_isError.argtypes = [ctypes.c_size_t]
    _zs.ZSTD_isError.restype = ctypes.c_uint
except OSError:
    _zs = None


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('SIDECAR-PASS ' + name + ((' ' + detail) if detail else ''),
          flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('SIDECAR-FAIL ' + name + ((' ' + detail) if detail else ''),
          flush=True)


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def brotli_compress(data, quality=9):
    cap = len(data) + len(data) // 3 + 4096
    out = (ctypes.c_ubyte * cap)()
    n = ctypes.c_size_t(cap)
    if _be.BrotliEncoderCompress(quality, 22, 0, len(data), data,
                                 ctypes.byref(n), out) != 1:
        raise RuntimeError('brotli compress failed')
    return bytes(out[:n.value])


def zstd_compress(data, level=19):
    cap = len(data) * 2 + 65536
    out = (ctypes.c_ubyte * cap)()
    n = _zs.ZSTD_compress(out, cap, data, len(data), level)
    if _zs.ZSTD_isError(n):
        raise RuntimeError('zstd compress failed')
    return bytes(out[:n])


def timed_compress(fn, data, iters=5):
    t0 = time.perf_counter()
    out = b''
    for _ in range(iters):
        out = fn(data)
    return (time.perf_counter() - t0) / iters, len(out)


def raw_get(port, path, enc=None):
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    hdr = 'GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n' % path
    if enc:
        hdr += 'Accept-Encoding: %s\r\n' % enc
    s.sendall((hdr + '\r\n').encode())
    out = b''
    while True:
        d = s.recv(65536)
        if not d:
            break
        out += d
    s.close()
    head, _, body = out.partition(b'\r\n\r\n')
    code = int(head.split(b' ', 2)[1]) if b' ' in head else 0
    hv = {}
    for line in head.split(b'\r\n')[1:]:
        if b':' in line:
            k, v = line.split(b':', 1)
            hv[k.decode().lower()] = v.decode().strip().lower()
    return code, hv, body


def run_ab(port, path, enc=None, n=5000, c=20):
    ab = shutil.which('ab')
    if not ab:
        raise RuntimeError('ab not installed')
    cmd = [ab, '-k', '-q', '-n', str(n), '-c', str(c)]
    if enc:
        cmd += ['-H', 'Accept-Encoding: ' + enc]
    cmd.append('http://127.0.0.1:%d%s' % (port, path))
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout)[-200:])
    m = re.search(r'Requests per second:\s+([0-9.]+)', r.stdout)
    if not m:
        raise RuntimeError('cannot parse ab output')
    return float(m.group(1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', nargs='?', default='./minnow')
    ap.add_argument('--rounds', type=int, default=3)
    ap.add_argument('--json', default='')
    args = ap.parse_args()
    ws = os.path.abspath(args.binary)
    tmp = tempfile.mkdtemp(prefix='minnow-sidecar-bench-')
    proc = None
    lf = None
    try:
        port = free_port()
        root = os.path.join(tmp, 'root')
        os.makedirs(root)
        # 64 KiB compressible text used for sidecar/offline compression tests.
        payload = (b'<p>compressible minnow sidecar benchmark payload line</p>\n'
                   * 1200)[:64 * 1024]
        dyn = b'<p>dynamic gzip response payload line</p>\n' * 300
        with open(os.path.join(root, 'dynamic.html'), 'wb') as f:
            f.write(dyn)
        with open(os.path.join(root, 'static.txt'), 'wb') as f:
            f.write(payload)
        # Same payload without sidecars so dynamic gzip compresses identical
        # input/size to the sidecar route.
        with open(os.path.join(root, 'dynamic.txt'), 'wb') as f:
            f.write(payload)
        t_gzip, s_gzip = timed_compress(
            lambda d: zlib.compress(d, 6), payload)
        gz_sidecar = gzip.compress(payload, mtime=0)
        br_sidecar = zst_sidecar = None
        t_br = t_zst = 0.0
        if _be:
            t_br, s_br = timed_compress(lambda d: brotli_compress(d, 9), payload)
            br_sidecar = brotli_compress(payload, 9)
            with open(os.path.join(root, 'static.txt.br'), 'wb') as f:
                f.write(br_sidecar)
        if _zs:
            t_zst, s_zst = timed_compress(lambda d: zstd_compress(d, 19),
                                          payload)
            zst_sidecar = zstd_compress(payload, 19)
            with open(os.path.join(root, 'static.txt.zst'), 'wb') as f:
                f.write(zst_sidecar)
        with open(os.path.join(root, 'static.txt.gz'), 'wb') as f:
            f.write(gz_sidecar)
        conf = os.path.join(tmp, 'sidecar.conf')
        with open(conf, 'w') as f:
            f.write('''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    root %s
    index dynamic.html
    gzip 1
    precompressed 1
    prefer_precompressed 1
    log_level silent
}
''' % (port, root))
        lf = open(os.path.join(tmp, 'server.log'), 'wb')
        proc = subprocess.Popen([ws, conf], stdout=lf, stderr=lf,
                                start_new_session=True)
        for _ in range(100):
            try:
                s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
                s.close()
                break
            except OSError:
                time.sleep(0.04)
        else:
            bad('server-start', open(os.path.join(tmp, 'server.log'),
                                     errors='replace').read()[-200:])
            return 1
        ok('server-start', 'port=%d' % port)

        checks = [
            ('dynamic-gzip-serves-gzip', '/dynamic.txt', 'gzip', 'gzip'),
            ('sidecar-gz-encoding', '/static.txt', 'gzip', 'gzip'),
        ]
        if _be:
            checks.append(('sidecar-br-encoding', '/static.txt', 'br', 'br'))
        if _zs:
            checks.append(('sidecar-zst-encoding', '/static.txt', 'zstd', 'zstd'))
        for name, path, enc, want in checks:
            code, hv, body = raw_get(port, path, enc)
            if code != 200 or hv.get('content-encoding') != want or not body:
                bad(name, 'code=%d enc=%r len=%d' %
                    (code, hv.get('content-encoding'), len(body)))
            else:
                ok(name, 'bytes=%d' % len(body))

        specs = [
            ('static_identity', '/dynamic.txt', None),
            ('dynamic_gzip', '/dynamic.txt', 'gzip'),
            ('sidecar_gz', '/static.txt', 'gzip'),
        ]
        if _be:
            specs.append(('sidecar_br', '/static.txt', 'br'))
        if _zs:
            specs.append(('sidecar_zst', '/static.txt', 'zstd'))
        results = {}
        # warmup
        try:
            for _ in specs:
                run_ab(port, '/dynamic.txt', 'gzip', n=200, c=20)
        except Exception:
            pass
        for name, path, enc in specs:
            vals = []
            try:
                for _ in range(max(1, args.rounds)):
                    vals.append(run_ab(port, path, enc))
            except Exception as e:
                bad(name, str(e)[:180])
                continue
            results[name] = float(statistics.median(vals))
            ok(name, 'rps=%.0f' % results[name])
        results['offline_compress_bytes'] = len(payload)
        results['offline_gzip6_ms'] = t_gzip * 1000.0
        results['offline_gzip6_size'] = s_gzip
        if _be:
            results['offline_br9_ms'] = t_br * 1000.0
            results['offline_br9_size'] = s_br
        if _zs:
            results['offline_zstd19_ms'] = t_zst * 1000.0
            results['offline_zstd19_size'] = s_zst
        if 'dynamic_gzip' in results and 'sidecar_gz' in results:
            ratio = results['sidecar_gz'] / results['dynamic_gzip']
            ok('sidecar-vs-dynamic-gzip', '%.2fx' % ratio)
        print('SIDECAR-INFO ' + json.dumps(results, sort_keys=True), flush=True)
        if args.json:
            with open(args.json, 'w') as f:
                json.dump(results, f, indent=2, sort_keys=True)
                f.write('\n')
    finally:
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        if lf is not None:
            lf.close()
        subprocess.run(['fuser', '-k', '%d/tcp' % port],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmp, ignore_errors=True)
    print('compression sidecar bench: %d passed, %d failed' % (PASS, FAIL),
          flush=True)
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
