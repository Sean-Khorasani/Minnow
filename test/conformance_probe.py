#!/usr/bin/env python3
"""HTTP/2 conformance probe using h2spec.

Starts a Minnow h2c prior-knowledge listener, runs h2spec against it and
reports the official summary. Exits 2 if h2spec is not installed (install via
test/install_qa_tools.sh or GOOS/GOARCH go install).

Usage: python3 test/conformance_probe.py [webserver_binary]
"""
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './webserver')
PORT = int(os.environ.get('MF_H2SPEC_PORT', '18220'))


def find_h2spec():
    for cand in (os.environ.get('H2SPEC'), os.environ.get('MF_H2SPEC'),
                 shutil.which('h2spec'),
                 os.path.expanduser('~/.local/bin/h2spec'),
                 '/tmp/opencode/bin/h2spec'):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def main():
    h2spec = find_h2spec()
    if not h2spec:
        print('CONF-SKIP h2spec not installed '
              '(run: GOBIN=$HOME/.local/bin go install '
              'github.com/summerwind/h2spec/cmd/h2spec@latest)')
        return 2
    tmp = tempfile.mkdtemp(prefix='minnow-h2spec-')
    root = os.path.join(tmp, 'root')
    os.makedirs(root)
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(b'conformance-ok\n')
    conf = os.path.join(tmp, 'h2spec.conf')
    with open(conf, 'w') as f:
        f.write('workers 1\nadmin_listen none\n'
                'listen 127.0.0.1:%d\nroot %s\n'
                'http2 1\nhttp2_prior_knowledge 1\n' % (PORT, root))
    log = open(os.path.join(tmp, 'server.log'), 'wb')
    proc = subprocess.Popen([WS, conf], stdout=log, stderr=log,
                            start_new_session=True)
    try:
        up = False
        for _ in range(80):
            if proc.poll() is not None:
                break
            try:
                s = socket.create_connection(('127.0.0.1', PORT), timeout=0.2)
                s.close()
                up = True
                break
            except OSError:
                time.sleep(0.05)
        if not up:
            print('CONF-FAIL server-start ' +
                  open(os.path.join(tmp, 'server.log')).read()[-200:])
            return 1
        cmd = [h2spec, '-h', '127.0.0.1', '-p', str(PORT), '-o', '2']
        if os.environ.get('MF_H2SPEC_STRICT') == '1':
            cmd.append('-S')
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True,
                               timeout=180)
        except subprocess.TimeoutExpired as e:
            print('CONF-FAIL h2spec-timeout')
            return 1
        out = r.stdout.replace('\r', '')
        m = None
        for m in re.finditer(
                r'(\d+) tests, (\d+) passed, (\d+) skipped, (\d+) failed',
                out):
            pass
        if not m:
            print('CONF-FAIL h2spec-no-summary rc=%d out=%r' %
                  (r.returncode, out[-300:]))
            return 1
        tests, passed, skipped, failed = (int(x) for x in m.groups())
        if failed == 0 and passed > 0:
            print('CONF-PASS h2spec-http2 %d/%d passed (%d skipped, 0 failed)'
                  % (passed, tests, skipped), flush=True)
        else:
            print('CONF-FAIL h2spec-http2 %d/%d passed (%d skipped, %d failed)'
                  % (passed, tests, skipped, failed), flush=True)
            for line in out.splitlines():
                if '×' in line or 'Expected:' in line or 'Actual:' in line:
                    print('CONF-DETAIL ' + line.strip(), flush=True)
        if r.returncode != 0 and failed == 0:
            print('CONF-FAIL h2spec-exit rc=%d' % r.returncode)
            return 1
        return 1 if failed else 0
    finally:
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
        log.close()
        subprocess.run(['fuser', '-k', '%d/tcp' % PORT],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
