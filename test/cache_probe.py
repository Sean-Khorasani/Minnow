#!/usr/bin/env python3
"""Multi-worker pre-fork cache preload probe.

Starts Minnow with workers 2 and a small static root, waits for startup,
then removes every file from the root before sending any request. With
pre-fork cache preloading the inherited copy-on-write cache entries are
served by every worker despite the removed backing files (cache_revalidate
0). Prints CACHE-PASS/CACHE-FAIL lines; exits 0 iff all pass.
"""
import http.client
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

WS = sys.argv[1]
PORT = 18160
TMP = tempfile.mkdtemp(prefix='minnow-cache-')
ROOT = os.path.join(TMP, 'root')
PROC = None
FAIL = []
PASS = []


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('CACHE-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('CACHE-FAIL ' + name + (' :: ' + detail[:200] if detail else ''),
              flush=True)


def stop():
    global PROC
    if not PROC:
        return
    try:
        os.killpg(PROC.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        PROC.wait(timeout=3)
    except Exception:
        try:
            os.killpg(PROC.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        PROC._lf.close()
    except Exception:
        pass
    PROC = None


def main():
    global PROC
    os.makedirs(os.path.join(ROOT, 'sub'), exist_ok=True)
    with open(os.path.join(ROOT, 'index.html'), 'wb') as f:
        f.write(b'<html>preload-index</html>\n')
    with open(os.path.join(ROOT, 'sub', 'page.txt'), 'wb') as f:
        f.write(b'preload-sub-page\n')
    asset = bytes((i * 13 + 7) & 0xff for i in range(64 * 1024))
    with open(os.path.join(ROOT, 'asset.bin'), 'wb') as f:
        f.write(asset)
    conf = os.path.join(TMP, 'cache.conf')
    with open(conf, 'w') as f:
        f.write('workers 2\n'
                'admin_listen none\n'
                'server {\n'
                '    listen 127.0.0.1:%d\n'
                '    root %s\n'
                '    index index.html\n'
                '    cache_revalidate 0\n'
                '    cache_file_max 262144\n'
                '    cache_size 1048576\n'
                '    cache_entries 32\n'
                '}\n' % (PORT, ROOT))
    lf = open(os.path.join(TMP, 'server.log'), 'wb')
    PROC = subprocess.Popen([WS, conf], stdout=lf, stderr=lf,
                            start_new_session=True)
    PROC._lf = lf
    ready = False
    for _ in range(100):
        if PROC.poll() is not None:
            break
        try:
            s = socket.create_connection(('127.0.0.1', PORT), timeout=0.2)
            s.close()
            ready = True
            break
        except OSError:
            time.sleep(0.05)
    check('server-started', ready,
          open(os.path.join(TMP, 'server.log'), 'rb').read().decode(
              'utf-8', 'replace')[:200])
    if not ready:
        stop()
        return 1

    # Remove the backing root after startup but before the first HTTP
    # request. Only the inherited preload cache can serve these paths.
    shutil.rmtree(ROOT)

    def fetch(path):
        c = http.client.HTTPConnection('127.0.0.1', PORT, timeout=3)
        try:
            c.request('GET', path)
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    tests = [
        ('/index.html', b'<html>preload-index</html>\n'),
        ('/', b'<html>preload-index</html>\n'),
        ('/sub/page.txt', b'preload-sub-page\n'),
        ('/asset.bin', asset),
    ]
    all_ok = True
    for rnd in range(12):
        for path, want in tests:
            st, body = fetch(path)
            if st != 200 or body != want:
                all_ok = False
                check('preload-serve-all-workers', False,
                      'round %d path %s status %d len %d' %
                      (rnd, path, st, len(body)))
                break
        if not all_ok:
            break
    if all_ok:
        check('preload-serve-all-workers', True)
    check('server-alive', PROC.poll() is None)
    stop()
    print('cache probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    finally:
        stop()
