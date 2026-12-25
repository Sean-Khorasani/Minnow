#!/usr/bin/env python3
"""HTTP/3 over QUIC interop probe for quic_listen (RFC 9114 + QPACK).

For backends advertising quic_tls=1 this starts a local server, compiles
test/h3_client.c against the OpenSSL 4.x QUIC client library and runs the
client suite over a real UDP/QUIC connection (static GET/HEAD/404/Range/304/
POST/large body/concurrent streams, server control SETTINGS and QPACK
unidirectional streams, Alt-Svc). Backends without QUIC TLS report
quic_tls=0 and this probe records a passing skip.

Usage: python3 test/http3_probe.py <minnow_binary>
Prints H3-PASS <name> / H3-FAIL <name> lines; exits 0 iff all pass.
"""
import glob
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time

WS = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
CERT = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.crt')
KEY = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.key')
CLIENT_SRC = os.path.join(HERE, 'h3_client.c')

TCP_PORT = 18180
UDP_PORT = 18181

TMP = tempfile.mkdtemp(prefix='minnow-http3-')
PASS = []
FAIL = []
PROCS = []

INDEX_BODY = 'hello-http3-body-0123456789\n'
LARGE_BODY = ''.join(chr(ord('A') + (i % 26)) for i in range(5000))


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('H3-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('H3-FAIL ' + name + (' :: ' + detail[:240] if detail else ''),
              flush=True)


def stop_proc(p):
    if p in PROCS:
        PROCS.remove(p)
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        p.wait(timeout=3)
    except Exception:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=2)
        except Exception:
            pass
    try:
        p._lf.close()
    except Exception:
        pass


def start_server(conf_text):
    path = os.path.join(TMP, 'srv.conf')
    with open(path, 'w') as f:
        f.write(conf_text)
    lf = open(path + '.log', 'wb')
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf,
                         start_new_session=True)
    p._lf = lf
    p._path = path
    PROCS.append(p)
    for _ in range(80):
        if p.poll() is not None:
            break
        try:
            s = socket.create_connection(('127.0.0.1', TCP_PORT), timeout=0.2)
            s.close()
            return p
        except OSError:
            time.sleep(0.05)
    stop_proc(p)
    raise RuntimeError('server did not start: ' +
                       open(path + '.log', errors='replace').read()[:300])


def find_openssl_prefix():
    cands = []
    if os.environ.get('MF_OPENSSL_PREFIX'):
        cands.append(os.environ['MF_OPENSSL_PREFIX'])
    home = os.path.expanduser('~')
    cands += [
        os.path.join(home, '.local', 'openssl-4.1.1'),
        os.path.join(home, '.local', 'openssl-4.1.1-zlib'),
        '/usr/local/openssl-4.1.1',
    ]
    for pre in cands:
        if (os.path.isfile(os.path.join(pre, 'include', 'openssl', 'ssl.h')) and
                glob.glob(os.path.join(pre, 'lib', 'libssl.*'))):
            return pre
    return None


def main():
    features = subprocess.check_output([WS, '--tls-features'],
                                       text=True, timeout=10).strip()
    quic_tls = 'quic_tls=1' in features
    if not quic_tls:
        check('backend-without-quic-tls', True)
        print('http3 probe: %d passed, %d failed' %
              (len(PASS), len(FAIL)), flush=True)
        return 0
    check('early-data-feature', 'early_data=1' in features, features)

    prefix = find_openssl_prefix()
    check('openssl4-prefix-available', prefix is not None,
          'set MF_OPENSSL_PREFIX to an OpenSSL >= 4 install')
    if not prefix:
        print('http3 probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
              flush=True)
        return 1
    client_bin = os.path.join(TMP, 'h3_client')
    cmd = [os.environ.get('CC', 'cc'), '-O2', '-Wall', '-Wextra',
           '-I' + os.path.join(prefix, 'include'),
           '-I' + os.path.join(ROOT_DIR, 'src'),
           CLIENT_SRC,
           os.path.join(ROOT_DIR, 'src', 'http3.c'),
           os.path.join(ROOT_DIR, 'src', 'qpack.c'),
           os.path.join(ROOT_DIR, 'src', 'hpack.c'),
           os.path.join(ROOT_DIR, 'src', 'util.c'),
           '-L' + os.path.join(prefix, 'lib'),
           '-Wl,-rpath,' + os.path.join(prefix, 'lib'),
           '-lssl', '-lcrypto', '-o', client_bin]
    comp = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    check('h3-client-compiles', comp.returncode == 0,
          (comp.stdout + comp.stderr)[:300])
    if comp.returncode != 0:
        print('http3 probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
              flush=True)
        return 1

    root = os.path.join(TMP, 'root')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write(INDEX_BODY)
    with open(os.path.join(root, 'large.txt'), 'w') as f:
        f.write(LARGE_BODY)
    with open(os.path.join(root, 'large5m.bin'), 'wb') as f:
        f.write(bytes((i * 7 + 3) & 0xff for i in range(5 * 1024 * 1024)))
    conf = ('workers 1\n'
            'server {\n'
            '    listen 127.0.0.1:%d\n'
            '    root %s\n'
            '    tls_cert %s\n'
            '    tls_key %s\n'
            '    quic_listen 127.0.0.1:%d\n'
            '    quic_idle_timeout 10\n'
            '    tls_early_data 1\n'
            '    health_path /healthz\n'
            '    metrics_path /metrics\n'
            '}\n' % (TCP_PORT, root, CERT, KEY, UDP_PORT))
    p = start_server(conf)
    try:
        env = dict(os.environ)
        env['LD_LIBRARY_PATH'] = (os.path.join(prefix, 'lib') + ':' +
                                  env.get('LD_LIBRARY_PATH', ''))
        run = subprocess.run([client_bin, str(UDP_PORT)], capture_output=True,
                             text=True, timeout=45, env=env)
        out = (run.stdout or '') + (run.stderr or '')
        seen = 0
        for line in out.splitlines():
            if line.startswith('H3C-PASS '):
                check(line[len('H3C-PASS '):].strip(), True)
                seen += 1
            elif line.startswith('H3C-FAIL '):
                check(line[len('H3C-FAIL '):].strip(), False)
                seen += 1
        check('h3-client-suite-ran', seen > 0 and run.returncode == 0,
              'rc=%d out=%s' % (run.returncode, out[:300]))
        check('server-alive-after-http3', p.poll() is None,
              'server exited %r log=%s' %
              (p.poll(), open(p._path + '.log', errors='replace').read()[:300]))
    finally:
        stop_proc(p)

    print('http3 probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    if FAIL:
        print('failed checks: ' + ', '.join(FAIL), file=sys.stderr)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
