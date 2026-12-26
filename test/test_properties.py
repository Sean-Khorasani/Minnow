#!/usr/bin/env python3
"""Property-based tests for Minnow using Hypothesis.

Usage: python3 test/test_properties.py [minnow_binary]
Exercises URL percent-decoding/serving, traversal safety, HTTP/1 response
framing and API gateway HMAC request signing against a live server.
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
import urllib.parse

try:
    from hypothesis import given, settings, strategies as st
except ImportError:
    print("PROP-SKIP hypothesis is not installed "
          "(pip install -r test/requirements-qa.txt)")
    sys.exit(2)

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './minnow')
MAX_EXAMPLES = int(os.environ.get('MF_PROP_EXAMPLES', '50'))
TMP = tempfile.mkdtemp(prefix='minnow-props-')
ROOT = os.path.join(TMP, 'root')
os.makedirs(ROOT)
with open(os.path.join(ROOT, 'index.html'), 'wb') as f:
    f.write(b'property-index\n')
with open(os.path.join(TMP, 'outside-secret.txt'), 'wb') as f:
    f.write(b'TOP_SECRET_OUTSIDE_ROOT')
PORT_AUTH = 18195
PORT_SIGN = 18196
PASS = 0
FAIL = 0


def ok(name):
    global PASS
    PASS += 1
    print('PROP-PASS ' + name, flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('PROP-FAIL ' + name + (': ' + detail if detail else ''), flush=True)


def raw_request(port, method='GET', path='/', headers=None, body=b''):
    headers = headers or []
    lines = [('%s %s HTTP/1.1' % (method, path)).encode(),
             b'Host: prop.local', b'Connection: close']
    for k, v in headers:
        lines.append(('%s: %s' % (k, v)).encode())
    if body:
        lines.append(('Content-Length: %d' % len(body)).encode())
    req = b'\r\n'.join(lines) + b'\r\n\r\n' + body
    s = socket.create_connection(('127.0.0.1', port), timeout=5)
    s.sendall(req)
    data = b''
    while True:
        try:
            c = s.recv(65536)
        except socket.timeout:
            break
        if not c:
            break
        data += c
    s.close()
    if b'\r\n\r\n' not in data:
        return 0, {}, data
    head, rest = data.split(b'\r\n\r\n', 1)
    hl = head.split(b'\r\n')
    try:
        status = int(hl[0].split()[1])
    except Exception:
        status = 0
    hdrs = {}
    for line in hl[1:]:
        if b':' in line:
            k, v = line.split(b':', 1)
            hdrs[k.decode('latin1').strip().lower()] = \
                v.decode('latin1').strip()
    return status, hdrs, rest


def sign_headers(method, target, body, ts=None, keyid='prop-signer',
                 secret='prop-secret'):
    if ts is None:
        ts = str(int(time.time()))
    canon = ('%s\n%s\n%s\n%s\n%s' % (
        method, target, ts, hashlib.sha256(body).hexdigest(), keyid)).encode()
    sig = hmac.new(secret.encode(), canon, hashlib.sha256).hexdigest()
    return [('X-MF-Key-Id', keyid), ('X-MF-Timestamp', ts),
            ('X-MF-Signature', 'v1=' + sig)]


def wait_ports(proc):
    for _ in range(80):
        if proc.poll() is not None:
            return False
        try:
            for p in (PORT_AUTH, PORT_SIGN):
                s = socket.create_connection(('127.0.0.1', p), timeout=0.2)
                s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def main():
    conf = os.path.join(TMP, 'props.conf')
    with open(conf, 'w') as f:
        f.write('''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    root %s
    api_auth 1
    api_key prop secret-prop
    rate_limit 100000 60 ip
    response_header_set X-Gateway-Key $api_key_id
}
server {
    listen 127.0.0.1:%d
    root %s
    request_signing 1
    signing_key prop-signer prop-secret
    signing_max_skew 300
    rate_limit 100000 60 ip
}
''' % (PORT_AUTH, ROOT, PORT_SIGN, ROOT))
    log = open(os.path.join(TMP, 'server.log'), 'wb')
    proc = subprocess.Popen([WS, conf], stdout=log, stderr=log,
                            start_new_session=True)
    auth = [('X-API-Key', 'secret-prop')]
    try:
        if not wait_ports(proc):
            bad('server-start', open(os.path.join(TMP, 'server.log')).read()[-300:])
            return 1
        ok('server-start')

        @settings(max_examples=MAX_EXAMPLES, deadline=None)
        @given(st.text(alphabet='abcdefghijklmnopqrstuvwxyz0123456789._-',
                       min_size=1, max_size=24),
               st.data())
        def prop_percent_roundtrip(name, data):
            if name.startswith('.') or '..' in name:
                return
            content = ('body:' + name).encode()
            fp = os.path.join(ROOT, name)
            try:
                with open(fp, 'wb') as f:
                    f.write(content)
                # Randomly percent-encode characters in the file name.
                enc = []
                for ch in name:
                    if data.draw(st.booleans()):
                        enc.append('%%%02x' % ord(ch))
                    else:
                        enc.append(ch)
                path = '/' + ''.join(enc)
                stt, hdr, body = raw_request(
                    PORT_AUTH, path=path, headers=auth)
                assert stt == 200, (path, stt, body[:100])
                assert body == content, (path, body, content)
                assert hdr.get('content-length') == str(len(content))
                assert hdr.get('x-gateway-key') == 'prop'
            finally:
                try:
                    os.unlink(fp)
                except OSError:
                    pass

        try:
            prop_percent_roundtrip()
            ok('hypothesis-percent-decode-roundtrip')
        except Exception as e:
            bad('hypothesis-percent-decode-roundtrip', repr(e)[:300])

        @settings(max_examples=MAX_EXAMPLES, deadline=None)
        @given(st.lists(st.sampled_from(['..', '.', 'safe', 'index.html',
                                         '%2e%2e', '%2f', '%5c', 'a']),
                        min_size=1, max_size=6))
        def prop_traversal_safe(parts):
            path = '/' + '/'.join(parts)
            stt, hdr, body = raw_request(PORT_AUTH, path=path, headers=auth)
            assert 200 <= stt < 500, (path, stt)
            assert b'TOP_SECRET_OUTSIDE_ROOT' not in body, path
            assert stt != 500, path

        try:
            prop_traversal_safe()
            ok('hypothesis-traversal-safety')
        except Exception as e:
            bad('hypothesis-traversal-safety', repr(e)[:300])

        @settings(max_examples=MAX_EXAMPLES, deadline=None)
        @given(st.sampled_from(['GET', 'HEAD', 'POST', 'PUT', 'DELETE']),
               st.lists(st.sampled_from(['a', 'b', 'c', '.', '-', '_', '%20',
                                         '%2f']), min_size=0, max_size=10),
               st.lists(st.text(alphabet='abcdefghijklmnopqrstuvwxyz0123456789-_',
                                min_size=1, max_size=10),
                        min_size=0, max_size=4))
        def prop_http_framing(method, path_parts, extra_headers):
            path = '/' + '/'.join(path_parts)
            headers = list(auth)
            for i, hv in enumerate(extra_headers):
                headers.append(('X-Prop-%d' % i, hv))
            stt, hdr, body = raw_request(PORT_AUTH, method=method, path=path,
                                         headers=headers)
            assert 200 <= stt < 500, (method, path, stt)
            if method == 'HEAD':
                assert len(body) == 0, (path, body[:50])
            elif 'content-length' in hdr:
                assert int(hdr['content-length']) == len(body), \
                    (method, path, hdr.get('content-length'), len(body))

        try:
            prop_http_framing()
            ok('hypothesis-http-response-framing')
        except Exception as e:
            bad('hypothesis-http-response-framing', repr(e)[:300])

        signing_seq = [0]

        @settings(max_examples=max(15, MAX_EXAMPLES // 2), deadline=None)
        @given(st.text(alphabet='abcdefghijklmnopqrstuvwxyz0123456789?&=-_.',
                       max_size=40),
               st.text(alphabet='abcdefghijklmnopqrstuvwxyz0123456789_.',
                       max_size=30))
        def prop_signing(target_suffix, body_text):
            signing_seq[0] += 1
            nonce = signing_seq[0]
            target = ('/' + target_suffix +
                      ('&' if '?' in target_suffix else '?') +
                      'pn=%d' % nonce)
            body = body_text.encode()
            hdrs = sign_headers('GET', target, b'')
            stt, hdr, rbody = raw_request(PORT_SIGN, path=target, headers=hdrs)
            assert 200 <= stt < 500 and stt != 401, (target, stt, rbody[:100])
            # Tampering with target with the same signature must be rejected.
            bad_target = target + ('&tamper=1' if '?' in target else '?tamper=1')
            stt2, hdr2, b2 = raw_request(PORT_SIGN, path=bad_target, headers=hdrs)
            assert stt2 == 401 and b'invalid_signature' in b2, \
                (bad_target, stt2, b2[:100])
            # Signed POST with arbitrary body is accepted and body-sensitive.
            post_target = '/__signed?pn=%d' % nonce
            sh = sign_headers('POST', post_target, body)
            stt3, hdr3, b3 = raw_request(PORT_SIGN, method='POST',
                                         path=post_target, headers=sh, body=body)
            assert stt3 == 405, (body_text, stt3, b3[:100])
            stt4, hdr4, b4 = raw_request(PORT_SIGN, method='POST',
                                         path=post_target, headers=sh,
                                         body=body + b'x')
            assert stt4 == 401 and b'invalid_signature' in b4, \
                (body_text, stt4, b4[:100])

        try:
            prop_signing()
            ok('hypothesis-gateway-signing')
        except Exception as e:
            bad('hypothesis-gateway-signing', repr(e)[:300])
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
        for p in (PORT_AUTH, PORT_SIGN):
            subprocess.run(['fuser', '-k', '%d/tcp' % p],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        shutil.rmtree(TMP, ignore_errors=True)
    print('property probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
