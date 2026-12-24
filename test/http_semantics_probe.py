#!/usr/bin/env python3
"""RFC 9110 precondition + byte-range semantics probe driven by curl.

Usage:
    python3 test/http_semantics_probe.py <plain_port> <h2_port> <tls_h2_port> <range_file> <big_file>

<plain_port> serves <range_file> (1000 bytes) and <big_file> (300000 bytes)
over HTTP/1.1. <h2_port> serves the same root over h2c prior knowledge.
<tls_h2_port> serves the same root over HTTPS ALPN (curl -k --http2).

Prints HSEM-PASS <name> per passing check; exits nonzero if any check fails.
"""
import os
import subprocess
import sys
import time

PLAIN_PORT = sys.argv[1]
H2_PORT = sys.argv[2]
TLS_PORT = sys.argv[3]
RFILE = sys.argv[4]
BFILE = sys.argv[5]
RDATA = open(RFILE, 'rb').read()
BDATA = open(BFILE, 'rb').read()

TMPH = '/tmp/minnow-hsem-hdr.txt'
TMPB = '/tmp/minnow-hsem-body.bin'
PASS = []
FAIL = []


def fetch(port, path, hdrs=(), tls=False, mode='http1'):
    url = ('https://' if tls else 'http://') + '127.0.0.1:' + port + path
    cmd = ['curl', '-s']
    if tls:
        cmd.append('-k')
    if mode == 'h2':
        cmd += ['--http2-prior-knowledge']
    elif mode == 'tls-h2':
        cmd += ['--http2']
    else:
        cmd += ['--http1.1']
    cmd += ['-D', TMPH, '-o', TMPB, '-w', '%{http_code} %{http_version}', '-m', '5']
    for h in hdrs:
        cmd += ['-H', h]
    cmd.append(url)
    # curl -o leaves a pre-existing file untouched on empty/304 responses;
    # remove stale temp files so zero-body responses read back as b"".
    for p in (TMPH, TMPB):
        if os.path.exists(p):
            os.unlink(p)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
    code_str = r.stdout.strip().split()
    code = int(code_str[0]) if code_str and code_str[0].isdigit() else 0
    ver = code_str[1] if len(code_str) > 1 else '0'
    headers = {}
    if os.path.exists(TMPH):
        raw = open(TMPH, 'rb').read().decode('latin1', 'replace')
        # With 1xx interim responses curl writes multiple header blocks: take last.
        blocks = [b for b in raw.split('\r\n\r\n') if b.strip()]
        last = blocks[-1] if blocks else raw
        for ln in last.splitlines()[1:]:
            if ':' in ln:
                k, v = ln.split(':', 1)
                headers[k.strip().lower()] = v.strip()
    body = open(TMPB, 'rb').read() if os.path.exists(TMPB) else b''
    return code, ver, headers, body


def http_date(epoch):
    return time.strftime('%a, %d %b %Y %H:%M:%S GMT', time.gmtime(epoch))


def check(name, cond):
    if cond:
        PASS.append(name)
        print('HSEM-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('HSEM-FAIL ' + name, flush=True)


def run():
    # --- Range requests ---
    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: bytes=10-19'])
    check('range-single-small',
          c == 206 and h.get('content-range') == 'bytes 10-19/1000' and b == RDATA[10:20])

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: bytes=-100'])
    check('range-suffix-100',
          c == 206 and h.get('content-range') == 'bytes 900-999/1000' and b == RDATA[-100:])

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: bytes=950-'])
    check('range-open-ended',
          c == 206 and h.get('content-range') == 'bytes 950-999/1000' and b == RDATA[950:])

    c, v, h, b = fetch(PLAIN_PORT, '/big.bin', ['Range: bytes=100000-109999'])
    check('range-large-stream-sendfile',
          c == 206 and h.get('content-range') == 'bytes 100000-109999/300000' and
          b == BDATA[100000:110000])

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: bytes=0-4,100-109'])
    ct = h.get('content-type', '')
    check('range-multiple-multipart',
          c == 206 and ct.startswith('multipart/byteranges; boundary=') and
          b'Content-Range: bytes 0-4/1000' in b and b'Content-Range: bytes 100-109/1000' in b and
          RDATA[0:5] in b and RDATA[100:110] in b)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: bytes=0-10,5-20'])
    check('range-overlap-coalesce',
          c == 206 and h.get('content-range') == 'bytes 0-20/1000' and b == RDATA[0:21])

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: bytes=5000-6000'])
    check('range-unsatisfiable-416',
          c == 416 and h.get('content-range') == 'bytes */1000')

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: bytes=abc'])
    check('range-malformed-ignored-200',
          c == 200 and 'content-range' not in h and b == RDATA)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: bytes=50-20'])
    check('range-inverted-ignored-200',
          c == 200 and 'content-range' not in h and b == RDATA)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['Range: items=0-10'])
    check('range-unknown-unit-ignored-200',
          c == 200 and b == RDATA)

    c, v, h, b = fetch(H2_PORT, '/range.txt', ['Range: bytes=10-19'], mode='h2')
    check('range-over-http2-h2c',
          c == 206 and v == '2' and h.get('content-range') == 'bytes 10-19/1000' and
          b == RDATA[10:20])

    c, v, h, b = fetch(TLS_PORT, '/big.bin', ['Range: bytes=100000-109999'],
                       tls=True, mode='tls-h2')
    check('range-large-over-tls-http2',
          c == 206 and v == '2' and b == BDATA[100000:110000])

    # --- Conditionals (RFC 9110 §13) ---
    c, v, h, b = fetch(PLAIN_PORT, '/range.txt')
    etag = h.get('etag', '')
    lm = h.get('last-modified', '')
    check('etag-and-last-modified-present', c == 200 and bool(etag) and bool(lm))

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-None-Match: ' + etag])
    check('if-none-match-304-empty', c == 304 and len(b) == 0 and h.get('etag') == etag)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-None-Match: "no-such-tag"'])
    check('if-none-match-miss-200', c == 200 and b == RDATA)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-None-Match: W/' + etag])
    check('if-none-match-weak-comparison', c == 304 and len(b) == 0)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-None-Match: *'])
    check('if-none-match-star-304', c == 304 and len(b) == 0)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Match: ' + etag])
    check('if-match-true-200', c == 200 and b == RDATA)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Match: "wrong-tag"'])
    check('if-match-false-412', c == 412 and len(b) > 0)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Match: W/' + etag])
    check('if-match-strong-rejects-weak', c == 412)

    future = http_date(int(time.time()) + 7200)
    past = http_date(int(time.time()) - 86400)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Modified-Since: ' + future])
    check('if-modified-since-future-304', c == 304 and len(b) == 0)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Modified-Since: ' + past])
    check('if-modified-since-old-200', c == 200 and b == RDATA)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Modified-Since: Mon, 99 Zzz 9999 99:99:99 GMT'])
    check('if-modified-since-invalid-ignored', c == 200 and b == RDATA)

    # Obsolete RFC 850 format must parse (RFC 9110 §5.6.7 recipient tolerance).
    rfc850 = time.strftime('%A, %d-%b-%y %H:%M:%S GMT', time.gmtime(int(time.time()) + 7200))
    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Modified-Since: ' + rfc850])
    check('if-modified-since-rfc850-date-304', c == 304)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Unmodified-Since: ' + future])
    check('if-unmodified-since-future-200', c == 200 and b == RDATA)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt', ['If-Unmodified-Since: ' + past])
    check('if-unmodified-since-old-412', c == 412)

    # Precedence order (RFC 9110 §13.2.2).
    c, v, h, b = fetch(PLAIN_PORT, '/range.txt',
                       ['If-None-Match: ' + etag, 'If-Modified-Since: ' + past])
    check('precedence-if-none-match-beats-ims', c == 304)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt',
                       ['If-Match: "wrong-tag"', 'If-None-Match: ' + etag])
    check('precedence-if-match-beats-if-none-match', c == 412)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt',
                       ['If-Match: ' + etag, 'If-Unmodified-Since: ' + past])
    check('precedence-if-match-beats-ius', c == 200 and b == RDATA)

    # If-Range evaluation.
    c, v, h, b = fetch(PLAIN_PORT, '/range.txt',
                       ['Range: bytes=10-19', 'If-Range: ' + etag])
    check('if-range-etag-match-206',
          c == 206 and b == RDATA[10:20] and h.get('content-range') == 'bytes 10-19/1000')

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt',
                       ['Range: bytes=10-19', 'If-Range: "stale-etag"'])
    check('if-range-mismatch-200-full',
          c == 200 and 'content-range' not in h and b == RDATA)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt',
                       ['Range: bytes=10-19', 'If-Range: W/' + etag])
    check('if-range-weak-etag-not-allowed', c == 200 and b == RDATA)

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt',
                       ['Range: bytes=10-19', 'If-Range: ' + lm])
    check('if-range-date-exact-match-206', c == 206 and b == RDATA[10:20])

    c, v, h, b = fetch(PLAIN_PORT, '/range.txt',
                       ['Range: bytes=10-19', 'If-Range: ' + past])
    check('if-range-date-mismatch-200-full', c == 200 and b == RDATA)

    return len(FAIL) == 0


if __name__ == '__main__':
    sys.exit(0 if run() else 1)
