#!/usr/bin/env python3
"""RFC 9001 QUIC TLS interop probe for quic_listen.

For backends advertising quic_tls=1 in `--tls-features` this starts a local
server and completes real QUIC v1 + TLS 1.3 handshakes using an OpenSSL >= 4
QUIC client (`openssl s_client -quic -alpn h3`), verifying:
  - QUICv1 connection establishment over UDP, TLS 1.3 ciphersuite negotiated,
  - repeated handshakes on the same listener (per-worker state cleanup),
  - Alt-Svc h3 advert on an HTTP/1.1 response from the same site,
  - quic_listen + tls_min_version 1.2 fails closed at config validation.
Backends without QUIC TLS hooks (mbedTLS, OpenSSL < 3.5) must report
quic_tls=0 and fail closed: the probe then verifies that capability flag and
that the binary still starts a quic_listen site (transport Retry/VN paths are
covered by quic_udp_probe.py).

Usage: python3 test/quic_tls_probe.py <webserver_binary>
Prints QTLS-PASS <name> / QTLS-FAIL <name> lines; exits 0 iff all pass.
"""
import os
import shutil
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

TCP_PORT = 18170
UDP_PORT = 18171

TMP = tempfile.mkdtemp(prefix='minnow-quic-tls-')
PASS = []
FAIL = []
PROCS = []


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('QTLS-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('QTLS-FAIL ' + name + (' :: ' + detail[:200] if detail else ''), flush=True)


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
    path = os.path.join(TMP, 'srv_%d.conf' % len(os.listdir(TMP)))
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


def find_quic_client():
    cands = []
    env = os.environ.get('MF_QUIC_CLIENT')
    if env:
        cands.append(env)
    home = os.path.expanduser('~')
    cands.append(os.path.join(home, '.local', 'openssl-4.1.1', 'bin', 'openssl'))
    w = shutil.which('openssl')
    if w:
        cands.append(w)
    for c in cands:
        if not os.path.isfile(c) or not os.access(c, os.X_OK):
            continue
        prefix = os.path.dirname(os.path.dirname(c))
        env = dict(os.environ)
        libdir = os.path.join(prefix, 'lib')
        if os.path.isdir(libdir):
            old = env.get('LD_LIBRARY_PATH', '')
            env['LD_LIBRARY_PATH'] = libdir + (':' + old if old else '')
        try:
            pr = subprocess.run([c, 's_client', '-help'], capture_output=True,
                                text=True, timeout=5, env=env)
            out = (pr.stdout or '') + (pr.stderr or '')
        except Exception:
            continue
        if '-quic' in out:
            return c, env
    return None, None


def quic_connect(binpath, env):
    p = subprocess.run(
        [binpath, 's_client', '-quic', '-alpn', 'h3',
         '-connect', '127.0.0.1:%d' % UDP_PORT, '-brief'],
        stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=12, env=env)
    return p.returncode, (p.stdout + p.stderr)


def http_get(path='/'):
    s = socket.create_connection(('127.0.0.1', TCP_PORT), timeout=3)
    s.sendall(('GET %s HTTP/1.1\r\nHost: alpha.local\r\n'
               'Connection: close\r\n\r\n' % path).encode())
    buf = b''
    while True:
        try:
            d = s.recv(4096)
        except OSError:
            break
        if not d:
            break
        buf += d
        if len(buf) > 65536:
            break
    s.close()
    return buf.decode('latin1')


def main():
    features = subprocess.check_output([WS, '--tls-features'],
                                       text=True, timeout=10).strip()
    quic_tls = 'quic_tls=1' in features
    check('early-data-capability',
          ('early_data=1' in features) == quic_tls, features)
    root = os.path.join(TMP, 'root')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('<html><body>quic tls probe</body></html>\n')
    conf = ('workers 1\n'
            'server {\n'
            '    listen 127.0.0.1:%d\n'
            '    root %s\n'
            '    tls_cert %s\n'
            '    tls_key %s\n'
            '    quic_listen 127.0.0.1:%d\n'
            '    quic_idle_timeout 5\n'
            '}\n' % (TCP_PORT, root, CERT, KEY, UDP_PORT))

    # quic_listen with explicit tls_min_version 1.2 must fail closed.
    bad = os.path.join(TMP, 'bad_min12.conf')
    with open(bad, 'w') as f:
        f.write(conf.replace('    quic_idle_timeout 5\n',
                             '    quic_idle_timeout 5\n'
                             '    tls_min_version 1.2\n'))
    pb = subprocess.run([WS, bad], capture_output=True, text=True, timeout=5)
    badout = pb.stdout + pb.stderr
    check('config-quic-listen-rejects-tls12',
          pb.returncode != 0 and 'quic_listen requires TLS 1.3' in badout,
          'rc=%d out=%s' % (pb.returncode, badout[:150]))

    if not quic_tls:
        # Backend lacks RFC 9001 TLS callbacks (mbedTLS 3.6.x / OpenSSL <3.5).
        p = start_server(conf)
        try:
            body = http_get('/')
            check('backend-without-quic-tls-starts-and-serves-http',
                  ' 200 ' in body.split('\r\n', 1)[0] and
                  ('alt-svc: h3=":%d"' % UDP_PORT) in body.lower(), body[:150])
        finally:
            stop_proc(p)
        # tls_early_data 1 (QUIC 0-RTT) must fail closed at startup.
        early_conf = os.path.join(TMP, 'early_bad.conf')
        with open(early_conf, 'w') as f:
            f.write(conf.replace('    quic_idle_timeout 5\n',
                                 '    quic_idle_timeout 5\n'
                                 '    tls_early_data 1\n'))
        pe = subprocess.run([WS, early_conf], capture_output=True, text=True,
                            timeout=5)
        eout = pe.stdout + pe.stderr
        check('early-data-fails-closed-without-quic-tls',
              pe.returncode != 0 and 'tls_early_data 1' in eout, eout[:200])
        print('quic tls probe: %d passed, %d failed' %
              (len(PASS), len(FAIL)), flush=True)
        return 0 if not FAIL else 1

    binpath, env = find_quic_client()
    check('openssl-quic-client-available', binpath is not None,
          'no openssl s_client -quic found (set MF_QUIC_CLIENT)')
    if not binpath:
        print('quic tls probe: %d passed, %d failed' %
              (len(PASS), len(FAIL)), flush=True)
        return 1

    p = start_server(conf)
    try:
        rc1, out1 = quic_connect(binpath, env)
        check('handshake-quicv1-tls13',
              rc1 == 0 and 'CONNECTION ESTABLISHED' in out1 and
              'QUICv1' in out1 and 'TLS_AES_' in out1,
              'rc=%d out=%s' % (rc1, out1[:200]))
        rc2, out2 = quic_connect(binpath, env)
        check('handshake-repeat-same-listener',
              rc2 == 0 and 'CONNECTION ESTABLISHED' in out2 and
              'QUICv1' in out2, 'rc=%d out=%s' % (rc2, out2[:200]))
        body = http_get('/')
        check('alt-svc-on-quic-tls-site',
              ' 200 ' in body.split('\r\n', 1)[0] and
              ('alt-svc: h3=":%d"' % UDP_PORT) in body.lower(),
              body[:200])
        check('server-alive-after-handshakes', p.poll() is None)
    finally:
        stop_proc(p)

    print('quic tls probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    if FAIL:
        print('failed checks: ' + ', '.join(FAIL), file=sys.stderr)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
