#!/usr/bin/env python3
"""Backend DNS resolution probe (hostname routes + cached resolver).

Starts proxy and FastCGI backends on 127.0.0.1, configures Minnow routes with
`localhost:<port>` hostnames, and verifies both routes work. Also verifies an
unresolvable hostname is rejected fail-closed at config load and malformed
numeric IP literals are not treated as hostnames.

Usage: python3 test/dns_probe.py <minnow_binary>
"""
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './minnow')
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
PROXY_PORT = 18260
FCGI_PORT = 18261
HTTP_PORT = 18262

TMP = tempfile.mkdtemp(prefix='minnow-dns-')
PASS = []
FAIL = []
PROCS = []


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('DNS-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('DNS-FAIL ' + name + (' :: ' + str(detail)[:300]), flush=True)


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


def start_proc(cmd, name):
    lf = open(os.path.join(TMP, name + '.log'), 'wb')
    p = subprocess.Popen(cmd, stdout=lf, stderr=lf, start_new_session=True)
    p._lf = lf
    PROCS.append(p)
    return p


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(('127.0.0.1', port), 0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def http_get(path):
    s = socket.create_connection(('127.0.0.1', HTTP_PORT), timeout=4)
    s.sendall(('GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
               % path).encode())
    data = b''
    while True:
        try:
            d = s.recv(65536)
        except OSError:
            break
        if not d:
            break
        data += d
    s.close()
    return data


def main():
    root = os.path.join(TMP, 'root')
    os.makedirs(root)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('dns-static-ok\n')
    b_proxy = start_proc(['node', os.path.join(HERE, 'node_backend.js'),
                          str(PROXY_PORT)], 'proxy_be')
    b_fcgi = start_proc(['python3', os.path.join(HERE, 'fcgi_responder.py'),
                         '127.0.0.1:%d' % FCGI_PORT], 'fcgi_be')
    if not (wait_port(PROXY_PORT) and wait_port(FCGI_PORT)):
        check('backends-started', False)
        return 1
    check('backends-started', True)

    conf = os.path.join(TMP, 'host.conf')
    with open(conf, 'w') as f:
        f.write('workers 1\nserver {\n'
                '    listen 127.0.0.1:%d\n'
                '    root %s\n'
                '    proxy /node localhost:%d\n'
                '    fastcgi /php localhost:%d /index.php\n'
                '}\n' % (HTTP_PORT, root, PROXY_PORT, FCGI_PORT))
    srv = start_proc([WS, conf], 'srv_host')
    if not wait_port(HTTP_PORT):
        check('hostname-server-started', False,
              open(os.path.join(TMP, 'srv_host.log')).read()[:400])
        return 1
    check('hostname-server-started', True)

    r = http_get('/')
    check('static-route-still-works', b'dns-static-ok' in r)
    r = http_get('/node/hello')
    check('proxy-hostname-localhost', b'node-backend ok: /node/hello' in r,
          r[-200:])
    r = http_get('/php/demo?x=1')
    check('fastcgi-hostname-localhost',
          b'fcgi-responder ok' in r and b'script=/php/demo' in r, r[-200:])
    stop_proc(srv)

    # Unresolvable hostname fails closed with a line-numbered config error.
    bad = os.path.join(TMP, 'bad.conf')
    with open(bad, 'w') as f:
        f.write('server {\n    listen 127.0.0.1:%d\n'
                '    proxy /x no-such-backend.invalid:80\n}\n' % HTTP_PORT)
    pr = subprocess.run([WS, bad], capture_output=True, text=True, timeout=8)
    check('unresolvable-host-fails-closed',
          pr.returncode != 0 and
          ('invalid' in pr.stderr.lower() or 'host' in pr.stderr.lower()),
          pr.stderr[:300])

    # Malformed dotted-quad is rejected, not resolved as a hostname.
    bad2 = os.path.join(TMP, 'bad2.conf')
    with open(bad2, 'w') as f:
        f.write('server {\n    listen 127.0.0.1:%d\n'
                '    proxy /x 999.1.1.1:80\n}\n' % HTTP_PORT)
    pr = subprocess.run([WS, bad2], capture_output=True, text=True, timeout=8)
    check('malformed-ip-not-hostname', pr.returncode != 0, pr.stderr[:300])

    print('dns probe: %d passed, %d failed' % (len(PASS), len(FAIL)), flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    try:
        rc = main()
    finally:
        for p in list(PROCS):
            stop_proc(p)
    sys.exit(rc)
