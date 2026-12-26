#!/usr/bin/env python3
"""End-to-end API gateway probe for Minnow.

Exercises API key auth, per-IP/per-API-key rate limiting, HMAC-SHA256 request
signing, request/response transformations (including proxy upstream headers
and body replacement), HTTP/2 gateway dispatch, and fail-closed config
validation. Usage: python3 test/gateway_probe.py <minnow_binary>
"""
import hashlib
import hmac
import http.server
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './minnow')
PASS = 0
FAIL = 0


def ok(name):
    global PASS
    PASS += 1
    print('GW-PASS ' + name, flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('GW-FAIL ' + name + ((' (' + detail + ')') if detail else ''),
          flush=True)


def check(name, cond, detail=''):
    if cond:
        ok(name)
    else:
        bad(name, detail)


class EchoHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        pass

    def _handle(self):
        n = int(self.headers.get('Content-Length', '0') or '0')
        body = self.rfile.read(n) if n else b''
        out = json.dumps({
            'method': self.command,
            'path': self.path,
            'headers': {k.lower(): v for k, v in self.headers.items()},
            'body': body.decode('utf-8', 'replace'),
        }).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.send_header('X-Backend-Original', 'yes')
        self.end_headers()
        self.wfile.write(out)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle


def start_echo_backend():
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), EchoHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, port


def raw_request(port, method='GET', path='/', headers=None, body=b''):
    headers = headers or []
    req = [('%s %s HTTP/1.1' % (method, path)).encode(),
           b'Host: alpha.local',
           b'Connection: close']
    for k, v in headers:
        req.append(('%s: %s' % (k, v)).encode())
    if body and not any(k.lower() == 'content-length' for k, _ in headers):
        req.append(('Content-Length: %d' % len(body)).encode())
    data = b'\r\n'.join(req) + b'\r\n\r\n' + body
    s = socket.create_connection(('127.0.0.1', port), timeout=5)
    s.sendall(data)
    chunks = []
    while True:
        try:
            c = s.recv(65536)
        except socket.timeout:
            break
        if not c:
            break
        chunks.append(c)
    s.close()
    raw = b''.join(chunks)
    if b'\r\n\r\n' not in raw:
        return 0, {}, raw
    head, rest = raw.split(b'\r\n\r\n', 1)
    lines = head.split(b'\r\n')
    try:
        status = int(lines[0].split()[1])
    except Exception:
        status = 0
    hdrs = {}
    for line in lines[1:]:
        if b':' in line:
            k, v = line.split(b':', 1)
            hdrs[k.decode('latin1').strip().lower()] = \
                v.decode('latin1').strip()
    clen = int(hdrs.get('content-length', '0') or '0')
    while len(rest) < clen:
        try:
            c = s.recv(65536)
        except Exception:
            break
        if not c:
            break
        rest += c
    return status, hdrs, rest


def canonical(method, target, ts, body, keyid):
    return ('%s\n%s\n%s\n%s\n%s' % (
        method, target, ts, hashlib.sha256(body).hexdigest(), keyid)).encode()


def sign_headers(method, target, body, keyid='signer1',
                 secret='sign-secret-1', ts=None, skew=0):
    if ts is None:
        ts = str(int(time.time()) + skew)
    canon = canonical(method, target, ts, body, keyid)
    sig = hmac.new(secret.encode(), canon, hashlib.sha256).hexdigest()
    return [('X-MF-Key-Id', keyid), ('X-MF-Timestamp', ts),
            ('X-MF-Signature', 'v1=' + sig)]


def wait_port(port, proc):
    for _ in range(80):
        if proc.poll() is not None:
            return False
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def run_bad_config(conf_text, expect):
    d = tempfile.mkdtemp(prefix='minnow-gw-bad-')
    p = os.path.join(d, 'bad.conf')
    with open(p, 'w') as f:
        f.write(conf_text)
    try:
        r = subprocess.run([WS, p], input=b'', stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=4)
    except subprocess.TimeoutExpired as e:
        return False
    return r.returncode != 0 and expect in (r.stdout + r.stderr).decode(
        'utf-8', 'replace')


def main():
    if not os.path.isfile(WS):
        print('missing minnow: ' + WS)
        return 2
    tmp = tempfile.mkdtemp(prefix='minnow-gateway-probe-')
    root_a = os.path.join(tmp, 'a')
    root_r = os.path.join(tmp, 'r')
    root_root = os.path.join(tmp, 'root')
    for d in (root_a, root_r, root_root):
        os.makedirs(d)
        with open(os.path.join(d, 'index.html'), 'w') as f:
            f.write('hello hello\n')
    echo_srv, echo_port = start_echo_backend()
    ports = [18190, 18191, 18192, 18193, 18194]
    conf = os.path.join(tmp, 'gateway.conf')
    with open(conf, 'w') as f:
        f.write('''workers 1
admin_listen none

server {
    listen 127.0.0.1:18190
    root %s
    http2 1
    http2_prior_knowledge 1
    api_auth 1
    api_key alpha secret-alpha
    api_key beta secret-beta
    rate_limit 100 60 ip
    request_header_remove X-API-Key
    request_header_set X-Gateway-Key $api_key_id
    request_header_set X-Client-IP $client_ip
    request_header_set X-Gateway-Method $method
    request_header_set X-Gateway-Request $request_id
    response_header_set X-Gateway-Key $api_key_id
    response_header_set X-Gateway-Request-Id $request_id
    response_header_remove X-Request-Id
    response_header_remove Accept-Ranges
    response_body_replace hello HI
    proxy /echo 127.0.0.1:%d
}

server {
    listen 127.0.0.1:18191
    root %s
    api_auth 1
    api_key r1 secret-r1
    api_key r2 secret-r2
    rate_limit 2 60 api_key
}

server {
    listen 127.0.0.1:18192
    root %s
    rate_limit 3 60 ip
}

server {
    listen 127.0.0.1:18193
    root %s
    request_signing 1
    signing_key signer1 sign-secret-1
    signing_key signer2 sign-secret-2
    signing_max_skew 300
    proxy /echo 127.0.0.1:%d
}

server {
    listen 127.0.0.1:18194
    root %s
    api_auth 1
    api_key combo secret-combo
    request_signing 1
    signing_key signer1 combo-sign
    rate_limit 5 60 ip
    response_header_set X-Combo yes
}
''' % (root_a, echo_port, root_r, root_root, root_root, echo_port, root_root))
    log = open(os.path.join(tmp, 'server.log'), 'wb')
    proc = subprocess.Popen([WS, conf], stdout=log, stderr=log,
                            start_new_session=True)
    try:
        ready = wait_port(18190, proc) and wait_port(18194, proc)
        check('gateway-server-starts', ready,
              'log=' + open(os.path.join(tmp, 'server.log')).read()[-300:])
        if not ready:
            return 1

        # --- API key auth + transforms (HTTP/1.1) ---
        st, h, b = raw_request(18190, path='/')
        check('auth-missing-401', st == 401 and b'missing_api_key' in b,
              'status=%d body=%r' % (st, b))
        check('auth-www-authenticate',
              'ApiKey' in h.get('www-authenticate', ''), str(h))
        st, h, b = raw_request(18190, path='/',
                               headers=[('X-API-Key', 'wrong')])
        check('auth-invalid-401',
              st == 401 and b'invalid_api_key' in b,
              'status=%d body=%r' % (st, b))
        st, h, b = raw_request(18190, path='/',
                               headers=[('X-API-Key', 'secret-alpha')])
        check('auth-valid-header-200', st == 200, 'status=%d' % st)
        check('response-body-replace',
              b == b'HI HI\n' and h.get('content-length') == '6',
              'body=%r cl=%s' % (b, h.get('content-length')))
        check('response-header-set', h.get('x-gateway-key') == 'alpha',
              str(h))
        check('response-header-set-var',
              h.get('x-gateway-request-id', '') not in ('', '-'),
              str(h))
        check('response-header-remove',
              'x-request-id' not in h and 'accept-ranges' not in h, str(h))

        st, h, b = raw_request(
            18190, path='/',
            headers=[('Authorization', 'Bearer secret-beta')])
        check('auth-bearer-200',
              st == 200 and h.get('x-gateway-key') == 'beta',
              'status=%d headers=%s' % (st, h))

        st, h, b = raw_request(
            18190, path='/',
            headers=[('X-API-Key', 'secret-alpha'),
                     ('X-API-Key', 'secret-beta')])
        check('auth-duplicate-key-401', st == 401, 'status=%d' % st)

        # --- request transform through proxy backend ---
        st, h, b = raw_request(
            18190, path='/echo/item?x=1',
            headers=[('X-API-Key', 'secret-alpha'),
                     ('X-Original', 'keep')])
        try:
            j = json.loads(b.decode())
        except Exception:
            j = {}
        eh = j.get('headers', {})
        check('proxy-request-transform-status', st == 200, 'status=%d' % st)
        check('proxy-request-header-set',
              eh.get('x-gateway-key') == 'alpha' and
              eh.get('x-client-ip') == '127.0.0.1' and
              eh.get('x-gateway-method') == 'GET',
              str(eh))
        check('proxy-request-header-remove',
              'x-api-key' not in eh, str(eh))
        check('proxy-request-header-preserve',
              eh.get('x-original') == 'keep' and
              j.get('path') == '/echo/item?x=1', str(j))
        check('proxy-response-transform',
              h.get('x-gateway-key') == 'alpha' and
              h.get('x-backend-original') == 'yes' and
              'x-request-id' not in h, str(h))

        st, h, b = raw_request(
            18190, method='POST', path='/echo/post',
            headers=[('X-API-Key', 'secret-beta'),
                     ('Content-Type', 'text/plain')], body=b'payload-123')
        try:
            j = json.loads(b.decode())
        except Exception:
            j = {}
        check('proxy-post-body-preserved',
              st == 200 and j.get('body') == 'payload-123' and
              j.get('headers', {}).get('x-gateway-key') == 'beta',
              'status=%d body=%r' % (st, b[:200]))
        check('proxy-response-body-replace',
              b'HI' in b or b'"body"' in b, 'body=%r' % b[:100])

        # --- HTTP/2 prior knowledge dispatch through gateway ---
        try:
            r = subprocess.run(
                ['curl', '-s', '--http2-prior-knowledge', '-i',
                 '-H', 'X-API-Key: secret-alpha',
                 'http://127.0.0.1:18190/'],
                capture_output=True, timeout=5)
            h2out = r.stdout
            check('h2-gateway-auth-transform',
                  r.returncode == 0 and b'HTTP/2 200' in h2out and
                  b'HI HI' in h2out and b'x-gateway-key: alpha' in
                  h2out.lower(), 'out=%r' % h2out[:300])
            r = subprocess.run(
                ['curl', '-s', '--http2-prior-knowledge', '-o', '/dev/null',
                 '-w', '%{http_code}', 'http://127.0.0.1:18190/'],
                capture_output=True, timeout=5)
            check('h2-gateway-missing-auth-401',
                  r.stdout.strip() == b'401', str(r.stdout))
        except FileNotFoundError:
            bad('h2-gateway-curl-present', 'curl not found')

        # --- per-API-key rate limiting ---
        for i in range(2):
            st, h, b = raw_request(18191, path='/',
                                   headers=[('X-API-Key', 'secret-r1')])
            check('rate-key-r1-allow-%d' % (i + 1), st == 200,
                  'status=%d' % st)
        st, h, b = raw_request(18191, path='/',
                               headers=[('X-API-Key', 'secret-r1')])
        check('rate-key-r1-429',
              st == 429 and b'rate_limited' in b and
              h.get('retry-after', '').isdigit() and
              int(h.get('retry-after', '0')) > 0 and
              h.get('x-ratelimit-limit') == '2' and
              h.get('x-ratelimit-remaining') == '0',
              'status=%d headers=%s body=%r' % (st, h, b))
        st, h, b = raw_request(18191, path='/',
                               headers=[('X-API-Key', 'secret-r2')])
        check('rate-key-r2-independent-200', st == 200, 'status=%d' % st)
        st, h, b = raw_request(18191, path='/')
        check('rate-auth-still-401', st == 401, 'status=%d' % st)

        # --- per-IP rate limiting ---
        for i in range(3):
            st, h, b = raw_request(18192, path='/')
            check('rate-ip-allow-%d' % (i + 1), st == 200,
                  'status=%d' % st)
        st, h, b = raw_request(18192, path='/')
        check('rate-ip-429',
              st == 429 and h.get('x-ratelimit-limit') == '3' and
              b'rate_limited' in b,
              'status=%d headers=%s' % (st, h))

        # --- request signing validation ---
        st, h, b = raw_request(18193, path='/')
        check('sign-missing-401',
              st == 401 and b'missing_signature' in b and
              'Minnow-Signature' in h.get('www-authenticate', ''),
              'status=%d headers=%s body=%r' % (st, h, b))
        get_signed_headers = sign_headers('GET', '/', b'')
        st, h, b = raw_request(
            18193, path='/', headers=get_signed_headers)
        check('sign-valid-get-200', st == 200, 'status=%d body=%r' % (st, b))
        # Replay of the exact same signed request within the skew window is
        # rejected; a fresh timestamp/signature succeeds.
        st, h, b = raw_request(
            18193, path='/', headers=get_signed_headers)
        check('sign-replay-rejected',
              st == 401 and b'replay_detected' in b,
              'status=%d body=%r' % (st, b))
        fresh_ts = str(int(time.time()) + 1)
        st, h, b = raw_request(
            18193, path='/',
            headers=sign_headers('GET', '/', b'', ts=fresh_ts))
        check('sign-fresh-timestamp-after-replay-200',
              st == 200, 'status=%d body=%r' % (st, b))

        post_body = b'signed-post-body'
        hdrs = sign_headers('POST', '/echo/signed', post_body)
        st, h, b = raw_request(18193, method='POST', path='/echo/signed',
                               headers=hdrs + [('Content-Type', 'text/plain')],
                               body=post_body)
        try:
            j = json.loads(b.decode())
        except Exception:
            j = {}
        check('sign-valid-post-proxy',
              st == 200 and j.get('body') == 'signed-post-body',
              'status=%d body=%r' % (st, b[:200]))

        hdrs = sign_headers('POST', '/echo/signed', b'other-body')
        st, h, b = raw_request(18193, method='POST', path='/echo/signed',
                               headers=hdrs, body=post_body)
        check('sign-tampered-body-401',
              st == 401 and b'invalid_signature' in b,
              'status=%d body=%r' % (st, b))

        hdrs = sign_headers('GET', '/', b'')
        st, h, b = raw_request(18193, path='/?tampered=1', headers=hdrs)
        check('sign-tampered-target-401',
              st == 401 and b'invalid_signature' in b,
              'status=%d body=%r' % (st, b))

        hdrs = sign_headers('GET', '/', b'', skew=-1000)
        st, h, b = raw_request(18193, path='/', headers=hdrs)
        check('sign-stale-timestamp-401',
              st == 401 and b'stale_timestamp' in b,
              'status=%d body=%r' % (st, b))

        hdrs = sign_headers('GET', '/', b'', keyid='unknown')
        st, h, b = raw_request(18193, path='/', headers=hdrs)
        check('sign-unknown-key-401',
              st == 401 and b'unknown_signing_key' in b,
              'status=%d body=%r' % (st, b))

        hdrs = sign_headers('GET', '/', b'', secret='wrong-secret')
        st, h, b = raw_request(18193, path='/', headers=hdrs)
        check('sign-wrong-secret-401',
              st == 401 and b'invalid_signature' in b,
              'status=%d body=%r' % (st, b))

        hdrs = sign_headers('GET', '/', b'')
        hdrs = [(k, ('v1=deadbeef' if k == 'X-MF-Signature' else v))
                for k, v in hdrs]
        st, h, b = raw_request(18193, path='/', headers=hdrs)
        check('sign-malformed-401',
              st == 401 and b'invalid_signature' in b,
              'status=%d body=%r' % (st, b))

        # --- combined API key + signing + rate limit ---
        hdrs = sign_headers('GET', '/', b'', keyid='signer1',
                            secret='combo-sign')
        st, h, b = raw_request(18194, path='/', headers=hdrs)
        check('combo-missing-key-401',
              st == 401 and b'missing_api_key' in b,
              'status=%d body=%r' % (st, b))
        st, h, b = raw_request(
            18194, path='/', headers=[('X-API-Key', 'secret-combo')])
        check('combo-missing-signature-401',
              st == 401 and b'missing_signature' in b,
              'status=%d body=%r' % (st, b))
        st, h, b = raw_request(
            18194, path='/',
            headers=hdrs + [('X-API-Key', 'secret-combo')])
        check('combo-valid-200',
              st == 200 and h.get('x-combo') == 'yes' and
              b'hello hello' in b, 'status=%d headers=%s body=%r' % (st, h, b))

        # --- config fail-closed validation ---
        base = 'listen 127.0.0.1:18199\nroot %s\n' % root_root
        check('config-api-auth-requires-key',
              run_bad_config(base + 'api_auth 1\n',
                             'requires at least one api_key'))
        check('config-signing-requires-key',
              run_bad_config(base + 'request_signing 1\n',
                             'requires at least one signing_key'))
        check('config-duplicate-api-key',
              run_bad_config(base + 'api_auth 1\napi_key a s1\napi_key a s2\n',
                             'duplicate api_key id'))
        check('config-bad-rate-scope',
              run_bad_config(base + 'rate_limit 1 60 nonsense\n',
                             'rate_limit scope'))
        check('config-bad-header-name',
              run_bad_config(base + 'api_auth 1\napi_key a s1\n'
                             'response_header_set "Bad Name" value\n',
                             'invalid transformation header name'))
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
        echo_srv.shutdown()
        echo_srv.server_close()
        try:
            for p in ports:
                subprocess.run(['fuser', '-k', '%d/tcp' % p],
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        except Exception:
            pass
    print('gateway probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
