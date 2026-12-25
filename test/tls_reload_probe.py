#!/usr/bin/env python3
"""Live TLS certificate/key/OCSP reload probe.

Starts a two-worker Minnow with a TLS site, verifies the served certificate,
reloads the config pointing at a different certificate/key pair, verifies new
connections use the new cert while an existing TLS keep-alive connection keeps
working, and checks that an invalid TLS reload is rejected without changing
the running certificate.

Usage: python3 test/tls_reload_probe.py [minnow_binary]
"""
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './minnow')
CERT_ALPHA = os.path.join(ROOT, 'test', 'tls', 'alpha.crt')
KEY_ALPHA = os.path.join(ROOT, 'test', 'tls', 'alpha.key')
CERT_BETA = os.path.join(ROOT, 'test', 'tls', 'beta.crt')
KEY_BETA = os.path.join(ROOT, 'test', 'tls', 'beta.key')
PASS = 0
FAIL = 0


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('TLSRELOAD-PASS ' + name, flush=True)
    else:
        FAIL += 1
        print('TLSRELOAD-FAIL ' + name + (': ' + str(detail) if detail else ''),
              flush=True)


def pem_der(path):
    return ssl.PEM_cert_to_DER_cert(open(path).read())


def fetch_der(port, attempts=1):
    last = None
    for _ in range(attempts):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection(('127.0.0.1', port), timeout=2)
            s = ctx.wrap_socket(raw, server_hostname='alpha.local')
            last = s.getpeercert(binary_form=True)
            s.close()
            return last
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(0.05)
    return last


def admin(sock, line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock)
    s.sendall((line + '\n').encode())
    data = b''
    while True:
        c = s.recv(4096)
        if not c:
            break
        data += c
    s.close()
    return data.decode('latin1', 'replace')


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def write_conf(path, port, admin_sock, cert, key, cache=''):
    with open(path, 'w') as f:
        f.write('''workers 2
admin_listen %s
log_level silent
tls_listen 127.0.0.1:%d
tls_cert %s
tls_key %s
root %s
log_level silent
%s''' % (admin_sock, port, cert, key, os.path.join(os.path.dirname(path), 'root'),
       cache))


def main():
    if not os.path.isfile(WS):
        print('missing minnow: ' + WS)
        return 2
    tmp = tempfile.mkdtemp(prefix='minnow-tlsreload-')
    root = os.path.join(tmp, 'root')
    os.makedirs(root)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('tls-reload-ok\n')
    port = free_port()
    admin_sock = os.path.join(tmp, 'admin.sock')
    a_conf = os.path.join(tmp, 'a.conf')
    b_conf = os.path.join(tmp, 'b.conf')
    bad_conf = os.path.join(tmp, 'bad.conf')
    write_conf(a_conf, port, admin_sock, CERT_ALPHA, KEY_ALPHA)
    write_conf(b_conf, port, admin_sock, CERT_BETA, KEY_BETA)
    write_conf(bad_conf, port, admin_sock,
                os.path.join(tmp, 'missing.crt'),
                os.path.join(tmp, 'missing.key'))
    log = open(os.path.join(tmp, 'server.log'), 'wb')
    proc = subprocess.Popen([WS, a_conf], stdout=log, stderr=log,
                             start_new_session=True)
    alpha = pem_der(CERT_ALPHA)
    beta = pem_der(CERT_BETA)
    try:
        ready = False
        for _ in range(100):
            if proc.poll() is not None:
                break
            d = fetch_der(port)
            if isinstance(d, bytes):
                ready = True
                break
            time.sleep(0.05)
        check('server-started', ready,
              open(os.path.join(tmp, 'server.log'), errors='replace').read()[-200:])
        if not ready:
            return 1
        all_alpha = True
        for _ in range(20):
            d = fetch_der(port)
            if d != alpha:
                all_alpha = False
                break
        check('initial-cert-alpha-all-workers', all_alpha)
        # Existing TLS keep-alive connection before the reload.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        old = ctx.wrap_socket(socket.create_connection(('127.0.0.1', port),
                                                       timeout=3),
                               server_hostname='alpha.local')
        old.sendall(b'GET / HTTP/1.1\r\nHost: alpha.local\r\n'
                     b'Connection: keep-alive\r\n\r\n')
        resp1 = old.recv(4096)
        check('existing-tls-conn-before-reload',
              resp1.startswith(b'HTTP/1.1 200 OK'), resp1[:60])
        rep = admin(admin_sock, 'reload ' + b_conf)
        check('reload-cert-reply', rep.startswith('OK'), rep.strip()[:120])
        time.sleep(0.4)
        all_beta = True
        for _ in range(30):
            d = fetch_der(port)
            if d != beta:
                all_beta = False
                break
        check('reloaded-cert-beta-all-workers', all_beta)
        old.sendall(b'GET / HTTP/1.1\r\nHost: alpha.local\r\n'
                     b'Connection: close\r\n\r\n')
        resp2 = b''
        old.settimeout(2)
        try:
            while True:
                c = old.recv(4096)
                if not c:
                    break
                resp2 += c
        except Exception:
            pass
        old.close()
        check('existing-tls-conn-survives-reload',
              b'HTTP/1.1 200 OK' in resp2, resp2[:80])
        rep = admin(admin_sock, 'reload ' + bad_conf)
        check('invalid-cert-reload-rejected', rep.startswith('ERR'),
              rep.strip()[:120])
        time.sleep(0.3)
        still_beta = all(fetch_der(port) == beta for _ in range(10))
        check('cert-unchanged-after-failed-reload', still_beta)
        # Repeated reloads must not leak/break the retired-context lifecycle.
        for i in range(3):
            c = a_conf if i % 2 == 0 else b_conf
            rep = admin(admin_sock, 'reload ' + c)
            if not rep.startswith('OK'):
                check('repeat-reload-%d' % i, False, rep[:120])
                break
            time.sleep(0.2)
            want = alpha if i % 2 == 0 else beta
            if fetch_der(port) != want:
                check('repeat-reload-%d' % i, False, 'cert mismatch')
                break
        else:
            check('repeat-reload-alpha-beta-cycle', True)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        log.close()
        subprocess.run(['fuser', '-k', '%d/tcp' % port],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print('tls reload probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
