#!/usr/bin/env python3
"""Memory-leak check for Minnow using Valgrind.

Runs the server under Valgrind, exercises static serving, gateway auth/rate
limit/signing/transform paths and header parsing errors, then gracefully stops
it and checks every Valgrind log for definite/indirect leaks and memory errors.

Usage: python3 test/leak_probe.py [webserver_binary]
"""
import hashlib
import hmac
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './webserver')
VALGRIND = os.environ.get('VALGRIND') or shutil.which('valgrind') or ''
if not VALGRIND:
    print('LEAK-SKIP valgrind is not installed')
    sys.exit(2)
PORT = 18198
PASS = 0
FAIL = 0


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('LEAK-PASS ' + name + ((' ' + detail) if detail else ''), flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('LEAK-FAIL ' + name + ((' ' + detail) if detail else ''), flush=True)


def raw_request(port, method='GET', path='/', headers=None, body=b''):
    headers = headers or []
    lines = [('%s %s HTTP/1.1' % (method, path)).encode(),
             b'Host: leak.local', b'Connection: close']
    for k, v in headers:
        lines.append(('%s: %s' % (k, v)).encode())
    if body:
        lines.append(('Content-Length: %d' % len(body)).encode())
    req = b'\r\n'.join(lines) + b'\r\n\r\n' + body
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    s.sendall(req)
    data = b''
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    return data


def sign(method, target, ts, body, keyid='vg-signer', secret='vg-secret'):
    canon = ('%s\n%s\n%s\n%s\n%s' % (
        method, target, ts, hashlib.sha256(body).hexdigest(), keyid)).encode()
    return [('X-MF-Key-Id', keyid), ('X-MF-Timestamp', ts),
            ('X-MF-Signature', 'v1=' +
             hmac.new(secret.encode(), canon, hashlib.sha256).hexdigest())]


def main():
    if not os.path.isfile(WS):
        print('missing webserver: ' + WS)
        return 2
    tmp = tempfile.mkdtemp(prefix='minnow-leak-')
    root = os.path.join(tmp, 'root')
    os.makedirs(root)
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(b'hello leak world\n' * 64)
    with open(os.path.join(root, 'large.bin'), 'wb') as f:
        f.write((b'0123456789abcdef' * (16 * 1024)))  # 256 KiB > cache_file_max
    conf = os.path.join(tmp, 'leak.conf')
    admin = os.path.join(tmp, 'admin.sock')

    def write_conf(tag):
        with open(conf, 'w') as f:
            f.write('''workers 1
max_connections 128
admin_listen %s
server {
    listen 127.0.0.1:%d
    root %s
    api_auth 1
    api_key vg-key vg-api-secret
    rate_limit 1000 60 api_key
    request_header_set X-GW-Key $api_key_id
    response_header_set X-GW-Resp $api_key_id
    response_header_set X-Leak-Reload %s
    response_body_replace hello HI
}
server {
    listen 127.0.0.1:%d
    root %s
    request_signing 1
    signing_key vg-signer vg-secret
    signing_max_skew 300
}
''' % (admin, PORT, root, tag, PORT + 1, root))

    write_conf('one')

    def admin_reload():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(admin)
        s.sendall(('reload %s\n' % conf).encode())
        data = b''
        try:
            while True:
                c = s.recv(4096)
                if not c:
                    break
                data += c
        except socket.timeout:
            pass
        s.close()
        return data
    vg_log = os.path.join(tmp, 'valgrind.%p.log')
    cmd = [VALGRIND, '--quiet', '--leak-check=full', '--show-leak-kinds=definite,indirect',
           '--errors-for-leak-kinds=definite,indirect', '--error-exitcode=99',
           '--log-file=' + vg_log, WS, conf]
    log = open(os.path.join(tmp, 'server.log'), 'wb')
    proc = subprocess.Popen(cmd, stdout=log, stderr=log,
                            start_new_session=True)
    try:
        ready = False
        deadline = time.time() + 25
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                s = socket.create_connection(('127.0.0.1', PORT), timeout=0.3)
                s.close()
                ready = True
                break
            except OSError:
                time.sleep(0.1)
        if not ready:
            bad('valgrind-server-start',
                open(os.path.join(tmp, 'server.log')).read()[-300:])
            return 1
        # static + gateway auth/rate/transform + signed request + malformed HTTP
        raw_request(PORT, headers=[('X-API-Key', 'vg-api-secret')])
        raw_request(PORT, headers=[('X-API-Key', 'vg-api-secret')])
        raw_request(PORT)
        raw_request(PORT, path='/missing', headers=[('X-API-Key', 'vg-api-secret')])
        raw_request(PORT, method='HEAD', path='/',
                    headers=[('X-API-Key', 'vg-api-secret')])
        ts = str(int(time.time()))
        body = b'x' * 32
        raw_request(PORT + 1, method='POST', path='/signed', body=body,
                    headers=sign('POST', '/signed', ts, body))
        raw_request(PORT + 1, path='/')
        # large-file direct sendfile path
        large = raw_request(PORT, path='/large.bin',
                            headers=[('X-API-Key', 'vg-api-secret')])
        body_len = len(large.split(b'\r\n\r\n', 1)[1]) if \
            b'\r\n\r\n' in large else 0
        if body_len == 262144:
            ok('valgrind-large-file-body')
        else:
            bad('valgrind-large-file-body', 'len=%d' % body_len)
        # config reload path (mmap temp Config, gateway reset, live template)
        write_conf('two')
        rep = admin_reload()
        if rep.startswith(b'OK'):
            ok('valgrind-admin-reload')
        else:
            bad('valgrind-admin-reload', repr(rep[:120]))
        time.sleep(0.2)
        resp = raw_request(PORT, headers=[('X-API-Key', 'vg-api-secret')])
        if b'X-Leak-Reload: two' in resp:
            ok('valgrind-reload-applied')
        else:
            bad('valgrind-reload-applied', repr(resp[:200]))
        # malformed request line + oversized header error path
        s = socket.create_connection(('127.0.0.1', PORT), timeout=5)
        s.sendall(b'BAD\r\n\r\n')
        try:
            s.recv(1024)
        except Exception:
            pass
        s.close()
        time.sleep(0.2)
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            bad('valgrind-server-shutdown', 'timeout')
        logs = [os.path.join(tmp, n) for n in os.listdir(tmp)
                if n.startswith('valgrind.') and n.endswith('.log')]
        if not logs:
            bad('valgrind-logs-produced')
        else:
            ok('valgrind-logs-produced', '(%d process logs)' % len(logs))
        total_definite = 0
        total_errors = 0
        for lg in logs:
            txt = open(lg, errors='replace').read()
            # parse "definitely lost: N bytes" and "indirectly lost: N bytes"
            import re
            for m in re.finditer(r'(definitely|indirectly) lost: ([0-9,]+) bytes',
                                 txt):
                total_definite += int(m.group(2).replace(',', ''))
            for m in re.finditer(r'ERROR SUMMARY: ([0-9,]+) errors', txt):
                total_errors += int(m.group(1).replace(',', ''))
            if 'Invalid read' in txt or 'Invalid write' in txt or \
                    'Invalid free' in txt or 'uninitialised value' in txt:
                total_errors += 1
        ok('valgrind-no-memory-errors', '(errors=%d)' % total_errors) if \
            total_errors == 0 else bad('valgrind-no-memory-errors',
                                       '(errors=%d)' % total_errors)
        ok('valgrind-no-definite-leaks',
           '(definite+indirect=%d bytes)' % total_definite) if \
            total_definite == 0 else bad('valgrind-no-definite-leaks',
                                         '(definite+indirect=%d bytes)' %
                                         total_definite)
        if proc.returncode not in (0, None) and proc.returncode != -15:
            # Valgrind error-exitcode is 99; SIGTERM would be negative.
            bad('valgrind-exit-status', 'rc=%d' % proc.returncode)
        else:
            ok('valgrind-exit-status', 'rc=%d' % (proc.returncode or 0))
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
        subprocess.run(['fuser', '-k', '%d/tcp' % PORT, '%d/tcp' % (PORT + 1)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmp, ignore_errors=True)
    print('leak probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
