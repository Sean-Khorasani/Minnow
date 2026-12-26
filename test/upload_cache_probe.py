#!/usr/bin/env python3
"""Expect: 100-continue, chunked Transfer-Encoding, smuggling and Cache-Control tests.

Usage:
    python3 test/upload_cache_probe.py <body_port> <cache_port>

<body_port> must proxy /node to test/node_backend.js (:3000), FastCGI /php to
:9000 and serve static root. <cache_port> must serve its root with
`cache_revalidate 0`, `cache_max_age 30`, `cache_file_max 64k` (cc.txt lives in
that root dir; path derived via /proc not needed — pass CC_DIR as argv[3]).
Prints UC-PASS <name> per passing check; exits nonzero if any check fails.
"""
import json
import os
import socket
import subprocess
import sys
import time

PORT = sys.argv[1]
CPORT = sys.argv[2]
CC_DIR = sys.argv[3]
PASS = []
FAIL = []


def check(name, cond):
    if cond:
        PASS.append(name)
        print('UC-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('UC-FAIL ' + name, flush=True)


def raw(port, data, timeout=1.5):
    s = socket.create_connection(('127.0.0.1', int(port)), timeout=timeout)
    s.sendall(data)
    out = b''
    closed = False
    s.settimeout(timeout)
    try:
        while True:
            c = s.recv(65536)
            if not c:
                closed = True
                break
            out += c
    except socket.timeout:
        pass
    s.close()
    return out, closed


def body_of(resp):
    return resp.split(b'\r\n\r\n', 1)[1] if b'\r\n\r\n' in resp else b''


def status_of(resp):
    line = resp.split(b'\r\n', 1)[0]
    parts = line.split(b' ')
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0


def run():
    # 1. Expect 100-continue: 100 must arrive BEFORE client sends body.
    s = socket.create_connection(('127.0.0.1', int(PORT)), timeout=3)
    s.sendall(b'POST /node/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 11\r\n'
              b'Expect: 100-continue\r\nConnection: close\r\n\r\n')
    s.settimeout(2)
    first = s.recv(4096)
    got100 = (b'HTTP/1.1 100 Continue' in first and b' 200 ' not in first)
    s.sendall(b'hello-body!')
    rest = b''
    s.settimeout(2)
    try:
        while True:
            c = s.recv(4096)
            if not c:
                break
            rest += c
    except socket.timeout:
        pass
    s.close()
    check('expect-100-interim-before-body',
          got100 and b'HTTP/1.1 200 OK' in rest and b'"content-length":"11"' in rest)

    # 2. curl POST with Expect: 100-continue header (libcurl interop).
    r = subprocess.run(['curl', '-s', '-X', 'POST', '-H', 'Expect: 100-continue',
                        '--data-binary', 'curl-expect-body',
                        '-w', '\n%{http_code} %{http_version}', '-m', '5',
                        f'http://127.0.0.1:{PORT}/node/echo'],
                       capture_output=True, text=True, timeout=8)
    tail = r.stdout.strip().splitlines()[-1].split()
    exp_cl = '"content-length":"%d"' % len('curl-expect-body')
    ok = (tail and tail[0] == '200' and len(tail) > 1 and tail[1] == '1.1' and
          exp_cl in r.stdout)
    check('expect-100-curl-libcurl-post', ok)

    # 3. Body already in first write -> final response directly (no extra 100).
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n'
                       b'Expect: 100-continue\r\nConnection: close\r\n\r\nabcd')
    check('expect-100-omitted-when-body-arrived',
          out.startswith(b'HTTP/1.1 200 OK') and b'"body":"abcd"' in out)

    # 4. Unsupported expectation -> 417.
    out, closed = raw(PORT, b'POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n'
                            b'Expect: 200-ok\r\nConnection: close\r\n\r\nabc')
    check('expect-unsupported-417', status_of(out) == 417 and closed)

    # 5. Expect 100-continue with oversized Content-Length -> 413 immediately, no 100.
    s = socket.create_connection(('127.0.0.1', int(PORT)), timeout=2)
    s.sendall(b'POST /node/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n'
              b'Expect: 100-continue\r\nConnection: close\r\n\r\n')
    first = s.recv(4096)
    s.close()
    check('expect-oversize-cl-413-no-100',
          status_of(first) == 413 and b'100 Continue' not in first)

    # 5b. Oversized Content-Length and chunked bodies are rejected at the
    # bounded request-body cap (max_body 1m in this test server). The server
    # answers before reading the body, so send only the declared framing and
    # read the response (a full body write may race the close/reset).
    def framing_response(head):
        s = socket.create_connection(('127.0.0.1', int(PORT)), timeout=3)
        s.sendall(head)
        out = b''
        try:
            while True:
                c = s.recv(4096)
                if not c:
                    break
                out += c
        except (socket.timeout, ConnectionResetError):
            pass
        s.close()
        return out
    out = framing_response(b'POST /node/echo HTTP/1.1\r\nHost: x\r\n'
                           b'Content-Length: 1048577\r\nConnection: close\r\n\r\n')
    check('oversize-content-length-413', status_of(out) == 413)
    out = framing_response(b'POST /node/echo HTTP/1.1\r\nHost: x\r\n'
                           b'Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n'
                           b'100001\r\n')
    check('oversize-chunked-413', status_of(out) == 413)

    # 6. Expect 100-continue with Transfer-Encoding: chunked.
    s = socket.create_connection(('127.0.0.1', int(PORT)), timeout=3)
    s.sendall(b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
              b'Expect: 100-continue\r\nConnection: close\r\n\r\n')
    first = s.recv(4096)
    s.sendall(b'5\r\nhello\r\n6\r\nchunk!\r\n0\r\n\r\n')
    out = b''
    s.settimeout(2)
    try:
        while True:
            c = s.recv(4096)
            if not c:
                break
            out += c
    except socket.timeout:
        pass
    s.close()
    check('expect-100-chunked-body',
          b'100 Continue' in first and status_of(out) == 200 and
          b'"body":"hellochunk!"' in out and b'"content-length":"11"' in out)

    # 7. Basic chunked decode.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                       b'Connection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n')
    check('chunked-basic-decoded',
          status_of(out) == 200 and b'"body":"hello world"' in out and
          b'"content-length":"11"' in out)

    # 8. Chunk extensions and uppercase hex sizes.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                       b'Connection: close\r\n\r\n4;foo=bar\r\nabcd\r\nA ; ext\r\n0123456789\r\n0\r\n\r\n')
    check('chunked-extensions-and-uppercase-hex',
          status_of(out) == 200 and b'"body":"abcd0123456789"' in out)

    # 9. Chunked trailers forwarded to upstream Node req.trailers.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                       b'Connection: close\r\n\r\n4\r\ntest\r\n3\r\n-42\r\n'
                       b'0\r\nX-Chunk-Trace: abc123\r\nx-2nd: ok\r\n\r\n')
    check('chunked-trailers-forwarded-upstream',
          status_of(out) == 200 and b'"x-chunk-trace":"abc123"' in out and
          b'"x-2nd":"ok"' in out)

    # 10. Forbidden framing trailer (Content-Length) -> 400.
    out, closed = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                            b'Connection: close\r\n\r\n1\r\na\r\n0\r\nContent-Length: 5\r\n\r\n')
    check('chunked-forbidden-trailer-400', status_of(out) == 400 and closed)

    # 11. TE+CL smuggling -> 400 and connection closes (no second response to smuggled GET).
    sm = (b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n'
          b'\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n')
    out, closed = raw(PORT, sm)
    check('te-cl-smuggling-400-and-close',
          status_of(out) == 400 and closed and out.count(b'HTTP/1.1 ') == 1)

    # 12. Duplicate Transfer-Encoding headers -> 400.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                       b'Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n')
    check('duplicate-transfer-encoding-400', status_of(out) == 400)

    # 13. Comma-separated Transfer-Encoding list -> 400.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, chunked\r\n'
                       b'Connection: close\r\n\r\n0\r\n\r\n')
    check('transfer-encoding-list-400', status_of(out) == 400)

    # 14. Non-chunked transfer coding -> 501.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n'
                       b'Connection: close\r\n\r\nxxxx')
    check('non-chunked-transfer-coding-501', status_of(out) == 501)

    # 15. Non-hex chunk size -> 400.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                       b'Connection: close\r\n\r\nZZZ\r\nhello\r\n0\r\n\r\n')
    check('chunked-invalid-hex-size-400', status_of(out) == 400)

    # 16. Bad CRLF after chunk data -> 400.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                       b'Connection: close\r\n\r\n3\r\nabcXX0\r\n\r\n')
    check('chunked-bad-data-terminator-400', status_of(out) == 400)

    # 17. Obs-fold / leading space in trailer -> 400.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                       b'Connection: close\r\n\r\n1\r\na\r\n0\r\n folded: yes\r\n\r\n')
    check('chunked-trailer-obs-fold-400', status_of(out) == 400)

    # 18. Chunked FastCGI body decoded before FastCGI STDIN records.
    out, _ = raw(PORT, b'POST /php/x.php HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                       b'Connection: close\r\n\r\nA\r\n0123456789\r\n5\r\nabcde\r\n0\r\n\r\n')
    check('chunked-fastcgi-body-decoded',
          status_of(out) == 200 and b'body_len=15' in out)

    # 19. Pipelined chunked request followed immediately by HTTP/1.1 GET.
    out, _ = raw(PORT, b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n'
                       b'3\r\nabc\r\n0\r\n\r\n'
                       b'GET /index.html HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n', timeout=2.0)
    check('pipelined-after-chunked-body-wire-offset',
          out.count(b'HTTP/1.1 200 OK') == 2 and b'"body":"abc"' in out and b'"method"' in out)

    # 20. Chunked request + 100 + trailers fragmented across TCP segments.
    s = socket.create_connection(('127.0.0.1', int(PORT)), timeout=3)
    s.sendall(b'POST /node/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
              b'Expect: 100-continue\r\nConnection: close\r\n\r\n1')
    p100 = s.recv(4096)
    for part in (b'5\r\nfragm', b'ented-', b'body-bytes\r\n1\r\n!\r\n0\r\nx-t', b'rail: yes\r\n\r\n'):
        s.sendall(part)
        time.sleep(0.015)
    out = b''
    s.settimeout(2)
    try:
        while True:
            c = s.recv(4096)
            if not c:
                break
            out += c
    except socket.timeout:
        pass
    s.close()
    check('fragmented-chunked-100-and-trailers',
          b'100 Continue' in p100 and status_of(out) == 200 and
          b'"body":"fragmented-body-bytes!"' in out and b'"x-trail":"yes"' in out)

    # --- Cache-Control no-cache / stale handling (cache_revalidate 0) ---
    ccfile = os.path.join(CC_DIR, 'cc.txt')

    def cget(hdrs):
        hs = b''.join((h + '\r\n').encode() for h in hdrs)
        out, _ = raw(CPORT, b'GET /cc.txt HTTP/1.1\r\nHost: x\r\n' + hs +
                             b'Connection: close\r\n\r\n')
        return out, body_of(out)

    open(ccfile, 'wb').write(b'cache-v1\n')
    out, b1 = cget([])
    open(ccfile, 'wb').write(b'cache-v2-longer-value\n')
    _, stale1 = cget([])
    out_nc, b_nc = cget(['Cache-Control: no-cache'])
    check('cache-no-cache-forces-origin-revalidate',
          b'cache-v1' in stale1 and b'cache-v2-longer-value' in b_nc and
          b'max-age=30' in out_nc)

    open(ccfile, 'wb').write(b'cache-v3-for-max-age-zero\n')
    _, stale2 = cget([])
    _, b_ma = cget(['Cache-Control: max-age=0'])
    _, b_maq = cget(['Cache-Control: max-age="0"'])
    check('cache-max-age-zero-and-quoted-forces-revalidate',
          b'cache-v2' in stale2 and b'cache-v3-for-max-age-zero' in b_ma and
          b'cache-v3-for-max-age-zero' in b_maq)

    open(ccfile, 'wb').write(b'cache-v4-no-store\n')
    _, b_ns = cget(['Cache-Control: no-store'])
    open(ccfile, 'wb').write(b'cache-v5-pragma\n')
    _, b_pr = cget(['Pragma: no-cache'])
    check('cache-no-store-and-pragma-fallback-revalidate',
          b'cache-v4-no-store' in b_ns and b'cache-v5-pragma' in b_pr)

    # Pragma ignored when Cache-Control present (RFC 9111 §5.4); cache currently v5.
    open(ccfile, 'wb').write(b'cache-v6-hidden-behind-maxage60\n')
    _, b_prcc = cget(['Pragma: no-cache', 'Cache-Control: max-age=60'])
    _, b_quote = cget(['Cache-Control: custom="no-cache"'])
    check('cache-pragma-with-cc-ignored-and-quoted-safe',
          b'cache-v5-pragma' in b_prcc and b'cache-v5-pragma' in b_quote and
          b'cache-v6' not in b_quote)

    # After no-cache revalidation Content-Length must match refreshed body length.
    _, fresh = cget(['Cache-Control: no-cache'])
    check('cache-refresh-updates-body-and-length',
          b'cache-v6-hidden-behind-maxage60' in fresh and len(fresh) == len(b'cache-v6-hidden-behind-maxage60\n'))
    # Cleanup cache file left fresh for repeat runs.
    open(ccfile, 'wb').write(b'cache-v1\n')
    cget(['Cache-Control: no-cache'])

    return len(FAIL) == 0


if __name__ == '__main__':
    sys.exit(0 if run() else 1)
