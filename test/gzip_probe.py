#!/usr/bin/env python3
"""Phase 5 compression probe: dynamic gzip, Accept-Encoding negotiation,
precompressed .br/.zst/.gz sidecars, variant ETags/Vary/304/Range/HEAD, HTTP/2
and TLS HTTP/2 compression, and dynamic gzip of proxied / FastCGI bodies.

Usage:
    python3 test/gzip_probe.py <root> <main_port> <alt_port> <off_port> <tls_port>

Expected site config on <root>:
  main_port: http2 1, http2_prior_knowledge 1, gzip 1, gzip_min_size 128,
             gzip_max_size 512k, precompressed 1, prefer_precompressed 1,
             cache_file_max 64k, cache_revalidate 1; proxy /node -> :3000,
             fastcgi /php -> :9000 /index.php, proxy /up -> :18132 (started here).
  alt_port:  same root, prefer_precompressed 0 (dynamic preferred over .gz).
  off_port:  same root, gzip 0, precompressed 0.
  tls_port:  TLS + ALPN h2,http/1.1 on same root.
Also uses Node on 127.0.0.1:3000 and FastCGI responder on 127.0.0.1:9000.

Prints GZ-PASS <name> per passing check; exits nonzero if any fail.
"""
import ctypes
import gzip
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import zlib

ROOT = sys.argv[1]
MPORT = int(sys.argv[2])
APORT = int(sys.argv[3])
OPORT = int(sys.argv[4])
TPORT = int(sys.argv[5])
UP_PORT = 18132

PASS = []
FAIL = []

# --- Official C library bindings for generating/decoding .br and .zst -------
_be = ctypes.CDLL('libbrotlienc.so.1')
_bd = ctypes.CDLL('libbrotlidec.so.1')
_zs = ctypes.CDLL('libzstd.so.1')

_be.BrotliEncoderCompress.argtypes = [
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p]
_be.BrotliEncoderCompress.restype = ctypes.c_int
_bd.BrotliDecoderDecompress.argtypes = [
    ctypes.c_size_t, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
    ctypes.c_void_p]
_bd.BrotliDecoderDecompress.restype = ctypes.c_int
_zs.ZSTD_compress.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.c_int]
_zs.ZSTD_compress.restype = ctypes.c_size_t
_zs.ZSTD_decompress.argtypes = [
    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
_zs.ZSTD_decompress.restype = ctypes.c_size_t
_zs.ZSTD_isError.argtypes = [ctypes.c_size_t]
_zs.ZSTD_isError.restype = ctypes.c_uint


def brotli_encode(data, quality=9):
    cap = len(data) + len(data) // 3 + 4096
    out = (ctypes.c_ubyte * cap)()
    osz = ctypes.c_size_t(cap)
    r = _be.BrotliEncoderCompress(quality, 22, 0, len(data), data,
                                  ctypes.byref(osz), out)
    if r != 1:
        raise RuntimeError('BrotliEncoderCompress failed')
    return bytes(out[:osz.value])


def brotli_decode(data, expected_len):
    out = (ctypes.c_ubyte * (expected_len + 64))()
    dsz = ctypes.c_size_t(len(out))
    r = _bd.BrotliDecoderDecompress(len(data), data, ctypes.byref(dsz), out)
    if r != 1:
        raise RuntimeError('BrotliDecoderDecompress failed r=%d' % r)
    return bytes(out[:dsz.value])


def zstd_encode(data, level=19):
    cap = len(data) * 2 + 65536
    out = (ctypes.c_ubyte * cap)()
    n = _zs.ZSTD_compress(out, cap, data, len(data), level)
    if _zs.ZSTD_isError(n):
        raise RuntimeError('ZSTD_compress error')
    return bytes(out[:n])


def zstd_decode(data, expected_len):
    out = (ctypes.c_ubyte * (expected_len + 64))()
    n = _zs.ZSTD_decompress(out, len(out), data, len(data))
    if _zs.ZSTD_isError(n):
        raise RuntimeError('ZSTD_decompress error')
    return bytes(out[:n])


def gz_decode(data):
    # gzip.decompress verifies CRC32 and ISIZE via zlib internally.
    return gzip.decompress(data)


def check(name, cond):
    if cond:
        PASS.append(name)
        print('GZ-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('GZ-FAIL ' + name, flush=True)


def raw(port, data, timeout=4.0, tls=False):
    s = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    if tls:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname='localhost')
    s.sendall(data)
    out = b''
    s.settimeout(timeout)
    try:
        while True:
            c = s.recv(65536)
            if not c:
                break
            out += c
    except socket.timeout:
        pass
    s.close()
    return parse_http1(out)


def parse_http1(raw_bytes):
    sep = raw_bytes.find(b'\r\n\r\n')
    if sep < 0:
        return {'status': 0, 'headers': {}, 'body': b'', 'raw': raw_bytes}
    head = raw_bytes[:sep]
    body = raw_bytes[sep + 4:]
    lines = head.split(b'\r\n')
    parts = lines[0].split(b' ')
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    hdrs = {}
    for ln in lines[1:]:
        if b':' not in ln:
            continue
        k, v = ln.split(b':', 1)
        key = k.decode('latin1').strip().lower()
        val = v.decode('latin1').strip()
        if key in hdrs:
            hdrs[key] = hdrs[key] + ', ' + val
        else:
            hdrs[key] = val
    return {'status': status, 'headers': hdrs, 'body': body, 'raw': raw_bytes}


def req_http(port, method, path, headers=None, body=b'', tls=False):
    hs = [('Host', 'localhost'), ('Connection', 'close')]
    if headers:
        for k, v in headers.items():
            hs.append((k, v))
    if body and not any(k.lower() == 'content-length' for k, _ in hs):
        hs.append(('Content-Length', str(len(body))))
    hb = ''.join('%s: %s\r\n' % (k, v) for k, v in hs).encode('latin1')
    req = ('%s %s HTTP/1.1\r\n' % (method, path)).encode('latin1') + hb + b'\r\n' + body
    return raw(port, req, tls=tls)


CURL_N = [0]


def curl_req(port, path, accept_encoding=None, method='GET', data=None,
             mode='h2c', tls=False, extra=None, compressed=False):
    CURL_N[0] += 1
    hp = '/tmp/minnow-gz-curl-%d.hdr' % CURL_N[0]
    bp = '/tmp/minnow-gz-curl-%d.body' % CURL_N[0]
    for p in (hp, bp):
        try:
            os.unlink(p)
        except OSError:
            pass
    cmd = ['curl', '-sS', '-D', hp, '-o', bp, '-w', '%{http_code} %{http_version}',
           '-m', '10', '-X', method]
    if tls:
        cmd += ['-k']
        scheme = 'https'
    else:
        scheme = 'http'
    if mode == 'h2c':
        cmd += ['--http2-prior-knowledge']
    elif mode == 'h2':
        cmd += ['--http2']
    elif mode == 'h1':
        cmd += ['--http1.1']
    if compressed:
        cmd += ['--compressed']
    elif accept_encoding is not None:
        cmd += ['-H', 'Accept-Encoding: ' + accept_encoding]
    if extra:
        for h in extra:
            cmd += ['-H', h]
    if data is not None:
        cmd += ['--data-binary', data if isinstance(data, str) else data.decode('latin1')]
    cmd.append('%s://127.0.0.1:%d%s' % (scheme, port, path))
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    tail = (r.stdout or '').strip().split()
    code = int(tail[0]) if tail and tail[0].isdigit() else 0
    ver = tail[1] if len(tail) > 1 else ''
    hdr_raw = open(hp, 'rb').read() if os.path.exists(hp) else b''
    body = open(bp, 'rb').read() if os.path.exists(bp) else b''
    for p in (hp, bp):
        try:
            os.unlink(p)
        except OSError:
            pass
    # Use the last HTTP/ header block (handles informational blocks safely).
    blocks = [b for b in hdr_raw.split(b'\r\n\r\n') if b.startswith(b'HTTP/')]
    hdrs = {}
    if blocks:
        for ln in blocks[-1].split(b'\r\n')[1:]:
            if b':' in ln:
                k, v = ln.split(b':', 1)
                key = k.decode('latin1').strip().lower()
                val = v.decode('latin1').strip()
                hdrs[key] = (hdrs[key] + ', ' + val) if key in hdrs else val
    return {'status': code, 'version': ver, 'headers': hdrs, 'body': body}


# --- Test upstream HTTP server for exact proxy response controls -----------
UP_BODY = b'The quick brown fox jumps over the lazy dog 0123456789\n' * 320


class UpHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def _send(self, code, ctype, payload, extra=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Connection', 'close')
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(payload)

    def do_GET(self):
        if self.path.startswith('/up/plain'):
            self._send(200, 'text/plain; charset=utf-8', UP_BODY,
                       {'ETag': '"up-strong-1"', 'Vary': 'Origin'})
        elif self.path.startswith('/up/notransform'):
            self._send(200, 'text/plain', UP_BODY,
                       {'Cache-Control': 'public, no-transform'})
        elif self.path.startswith('/up/preencoded'):
            self._send(200, 'text/plain', gzip.compress(UP_BODY, mtime=0),
                       {'Content-Encoding': 'gzip'})
        elif self.path.startswith('/up/small'):
            self._send(200, 'text/plain', b'tiny upstream body\n')
        elif self.path.startswith('/up/binary'):
            self._send(200, 'application/octet-stream', b'Z' * 8192)
        elif self.path.startswith('/up/status404'):
            self._send(404, 'text/plain', b'not found body block\n' * 300)
        else:
            self._send(200, 'text/plain', b'ok\n')


def main():
    # Prepare static corpus & sidecars in ROOT.
    TEXT_BODY = (b'<section class="doc"><h1>Minnow compression</h1>'
                 b'<p>Fast zero-dependency gzip content negotiation.</p></section>\n' * 300)
    TEXT_V2 = (b'<section class="doc-v2"><h2>Minnow updated compression</h2>'
               b'<p>Fresh gzip variant after revalidation.</p></section>\n' * 300)
    TINY_BODY = b'tiny file under gzip_min_size\n' * 2  # 64 bytes < 128
    PNG_BODY = os.urandom(8192)
    RANDOM_BODY = os.urandom(32768)
    HUGE_BODY = (b'Huge compressible text line for gzip_max_size test 0123456789\n' * 12000)  # ~744KB > 512k
    BUNDLE_BODY = (b'export function renderItem(id, label) { '
                   b'return "<div class=\\"item\\">" + id + ":" + label + "</div>"; }\n' * 220)
    ONLYGZ_BODY = b'only gz sidecar body content line alpha beta gamma delta\n' * 200
    BIG_BODY = os.urandom(200000)  # > 64 KiB cache_file_max once gzipped

    files = {
        'text.txt': TEXT_BODY,
        'tiny.txt': TINY_BODY,
        'image.png': PNG_BODY,
        'random.txt': RANDOM_BODY,
        'huge.txt': HUGE_BODY,
        'bundle.js': BUNDLE_BODY,
        'onlygz.txt': ONLYGZ_BODY,
        'big.bin': BIG_BODY,
    }
    for name, data in files.items():
        with open(os.path.join(ROOT, name), 'wb') as f:
            f.write(data)
    gz_bundle = gzip.compress(BUNDLE_BODY, mtime=0)
    br_bundle = brotli_encode(BUNDLE_BODY, 9)
    zst_bundle = zstd_encode(BUNDLE_BODY, 19)
    for ext, blob in (('.gz', gz_bundle), ('.br', br_bundle), ('.zst', zst_bundle)):
        with open(os.path.join(ROOT, 'bundle.js' + ext), 'wb') as f:
            f.write(blob)
    gz_only = gzip.compress(ONLYGZ_BODY, mtime=0)
    with open(os.path.join(ROOT, 'onlygz.txt.gz'), 'wb') as f:
        f.write(gz_only)
    gz_big = gzip.compress(BIG_BODY, mtime=0)
    with open(os.path.join(ROOT, 'big.bin.gz'), 'wb') as f:
        f.write(gz_big)
    assert len(gz_big) > 65536, 'big.bin.gz must exceed cache_file_max (64k)'

    # Start in-process upstream on 18132.
    httpd = http.server.ThreadingHTTPServer(('127.0.0.1', UP_PORT), UpHandler)
    httpd.daemon_threads = True
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        # 1. Basic dynamic gzip + headers + real zlib decode.
        r = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'gzip'})
        gz_etag = r['headers'].get('etag', '')
        cl_ok = int(r['headers'].get('content-length', '-1')) == len(r['body'])
        ok = (r['status'] == 200 and r['headers'].get('content-encoding') == 'gzip' and
              'accept-encoding' in r['headers'].get('vary', '').lower() and cl_ok and
              gz_decode(r['body']) == TEXT_BODY and len(r['body']) < len(TEXT_BODY) // 5)
        check('static-gzip-encoding-vary-length-zlib-decode', ok)

        # 2. No Accept-Encoding -> identity with Vary.
        r_id = req_http(MPORT, 'GET', '/text.txt')
        id_etag = r_id['headers'].get('etag', '')
        check('static-no-accept-encoding-identity-vary',
              r_id['status'] == 200 and 'content-encoding' not in r_id['headers'] and
              r_id['body'] == TEXT_BODY and id_etag != gz_etag and
              'accept-encoding' in r_id['headers'].get('vary', '').lower())

        # 3. Case-insensitivity and x-gzip alias.
        r_case = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'GZIP'})
        r_xgz = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'x-gzip'})
        check('static-accept-encoding-case-and-x-gzip',
              r_case['headers'].get('content-encoding') == 'gzip' and
              r_xgz['headers'].get('content-encoding') == 'gzip' and
              gz_decode(r_xgz['body']) == TEXT_BODY)

        # 4. q-values: gzip q=0 rejected even when preferred overall; br missing -> gzip.
        r_q1 = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'br;q=0.9, gzip;q=0.3'})
        r_q0 = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'gzip;q=0, br;q=0.8'})
        check('static-qvalue-zero-rejects-coding-and-fallback',
              r_q1['headers'].get('content-encoding') == 'gzip' and
              r_q0['status'] == 200 and 'content-encoding' not in r_q0['headers'] and
              r_q0['body'] == TEXT_BODY)

        # 5. Empty Accept-Encoding field value -> only identity.
        r_emp = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': ''})
        check('static-empty-accept-encoding-only-identity',
              r_emp['status'] == 200 and 'content-encoding' not in r_emp['headers'] and
              r_emp['body'] == TEXT_BODY)

        # 6. Wildcard, identity;q=0, and 406 Not Acceptable matrix.
        r_star = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': '*'})
        r_izero = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'identity;q=0'})
        r_istar = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'identity;q=0, *;q=0.8'})
        r_406a = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'identity;q=0, gzip;q=0'})
        r_406b = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'gzip;q=0, *;q=0'})
        check('static-wildcard-identity-zero-and-406-matrix',
              r_star['headers'].get('content-encoding') == 'gzip' and
              r_izero['status'] == 406 and
              r_istar['status'] == 200 and r_istar['headers'].get('content-encoding') == 'gzip' and
              r_406a['status'] == 406 and r_406b['status'] == 406)

        # 7. Explicit identity beats *;q=0 (RFC 9110 §12.5.3).
        r_expid = req_http(MPORT, 'GET', '/text.txt',
                       {'Accept-Encoding': '*;q=0, identity;q=1'})
        check('static-explicit-identity-overrides-star-q0',
              r_expid['status'] == 200 and 'content-encoding' not in r_expid['headers'] and
              r_expid['body'] == TEXT_BODY)

        # 8. MIME filter skips image/png.
        r_png = req_http(MPORT, 'GET', '/image.png', {'Accept-Encoding': 'gzip'})
        check('static-mime-filter-skips-image-png',
              r_png['status'] == 200 and 'content-encoding' not in r_png['headers'] and
              r_png['body'] == PNG_BODY)

        # 9. min_size threshold.
        r_tiny = req_http(MPORT, 'GET', '/tiny.txt', {'Accept-Encoding': 'gzip'})
        check('static-gzip-min-size-threshold',
              r_tiny['status'] == 200 and 'content-encoding' not in r_tiny['headers'] and
              r_tiny['body'] == TINY_BODY)

        # 10. Incompressible .txt falls back to identity (twice: cold + negative cache).
        r_rnd1 = req_http(MPORT, 'GET', '/random.txt', {'Accept-Encoding': 'gzip'})
        r_rnd2 = req_http(MPORT, 'GET', '/random.txt', {'Accept-Encoding': 'gzip'})
        check('static-incompressible-falls-back-identity-twice',
              r_rnd1['status'] == 200 and r_rnd2['status'] == 200 and
              'content-encoding' not in r_rnd1['headers'] and
              'content-encoding' not in r_rnd2['headers'] and
              r_rnd2['body'] == RANDOM_BODY)

        # 11. gzip_max_size bound.
        r_huge = req_http(MPORT, 'GET', '/huge.txt', {'Accept-Encoding': 'gzip'})
        check('static-gzip-max-size-bound',
              r_huge['status'] == 200 and 'content-encoding' not in r_huge['headers'] and
              r_huge['body'] == HUGE_BODY)

        # 12. HEAD carries Content-Encoding and compressed Content-Length, no body.
        r_head = req_http(MPORT, 'HEAD', '/text.txt', {'Accept-Encoding': 'gzip'})
        get_gz_len = len(req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'gzip'})['body'])
        check('static-head-gzip-headers-match-get-no-body',
              r_head['status'] == 200 and
              r_head['headers'].get('content-encoding') == 'gzip' and
              int(r_head['headers'].get('content-length', '-1')) == get_gz_len and
              r_head['body'] == b'')

        # 13. Range with Accept-Encoding serves identity partial content.
        r_rng = req_http(MPORT, 'GET', '/text.txt',
                     {'Accept-Encoding': 'gzip', 'Range': 'bytes=10-109'})
        check('static-range-over-identity-with-accept-encoding',
              r_rng['status'] == 206 and 'content-encoding' not in r_rng['headers'] and
              r_rng['body'] == TEXT_BODY[10:110] and
              r_rng['headers'].get('content-range', '').startswith('bytes 10-109/'))

        # 14. 304 on gzip ETag includes Content-Encoding and Vary, empty body.
        r_304 = req_http(MPORT, 'GET', '/text.txt',
                     {'Accept-Encoding': 'gzip', 'If-None-Match': gz_etag})
        check('static-gzip-etag-304-carries-encoding-vary',
              r_304['status'] == 304 and r_304['body'] == b'' and
              r_304['headers'].get('etag') == gz_etag and
              r_304['headers'].get('content-encoding') == 'gzip' and
              'accept-encoding' in r_304['headers'].get('vary', '').lower())

        # 15. Variant ETags do not cross-match identity <-> gzip.
        r_cross1 = req_http(MPORT, 'GET', '/text.txt', {'If-None-Match': gz_etag})
        r_cross2 = req_http(MPORT, 'GET', '/text.txt',
                        {'If-None-Match': id_etag, 'Accept-Encoding': 'gzip'})
        check('static-variant-etag-no-cross-representation-304',
              r_cross1['status'] == 200 and 'content-encoding' not in r_cross1['headers'] and
              r_cross2['status'] == 200 and r_cross2['headers'].get('content-encoding') == 'gzip')

        # 16. Strong If-Match evaluated against selected variant.
        r_im1 = req_http(MPORT, 'GET', '/text.txt',
                     {'If-Match': id_etag, 'Accept-Encoding': 'gzip'})
        r_im2 = req_http(MPORT, 'GET', '/text.txt',
                     {'If-Match': gz_etag, 'Accept-Encoding': 'gzip'})
        check('static-if-match-selected-variant-strict',
              r_im1['status'] == 412 and r_im2['status'] == 200 and
              r_im2['headers'].get('content-encoding') == 'gzip')

        # 17. File change refreshes cached gzip body & ETag.
        open(os.path.join(ROOT, 'text.txt'), 'wb').write(TEXT_V2)
        r_new = req_http(MPORT, 'GET', '/text.txt',
                     {'Accept-Encoding': 'gzip', 'Cache-Control': 'no-cache'})
        open(os.path.join(ROOT, 'text.txt'), 'wb').write(TEXT_BODY)
        r_back = req_http(MPORT, 'GET', '/text.txt',
                      {'Accept-Encoding': 'gzip', 'Cache-Control': 'no-cache'})
        check('static-gzip-cache-refreshes-on-file-change',
              r_new['status'] == 200 and gz_decode(r_new['body']) == TEXT_V2 and
              r_new['headers'].get('etag') not in ('', gz_etag) and
              gz_decode(r_back['body']) == TEXT_BODY)

        # 18. gzip 0 & precompressed 0 disable all compression.
        r_off = req_http(OPORT, 'GET', '/text.txt', {'Accept-Encoding': 'gzip, br'})
        check('static-gzip-0-precompressed-0-disabled',
              r_off['status'] == 200 and 'content-encoding' not in r_off['headers'] and
              r_off['body'] == TEXT_BODY)

        # 19. .br sidecar selected and decodes via real libbrotli; Content-Type preserved.
        r_br = req_http(MPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'br, gzip'})
        br_ok = False
        try:
            br_ok = brotli_decode(r_br['body'], len(BUNDLE_BODY)) == BUNDLE_BODY
        except Exception:
            pass
        check('sidecar-br-preferred-real-brotli-decode-mime-preserved',
              r_br['status'] == 200 and r_br['headers'].get('content-encoding') == 'br' and
              r_br['headers'].get('content-type', '').startswith('text/javascript') and
              'accept-encoding' in r_br['headers'].get('vary', '').lower() and br_ok and
              int(r_br['headers'].get('content-length', '-1')) == len(r_br['body']))

        # 20. .zst sidecar + client q-value ordering across all three sidecars.
        r_zst = req_http(MPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'zstd, br, gzip'})
        r_brpri = req_http(MPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'br;q=0.9, zstd;q=0.1'})
        r_gzpri = req_http(MPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'br;q=0.2, gzip;q=0.9'})
        zst_ok = False
        try:
            zst_ok = zstd_decode(r_zst['body'], len(BUNDLE_BODY)) == BUNDLE_BODY
        except Exception:
            pass
        check('sidecar-zstd-decode-and-client-q-priority',
              r_zst['headers'].get('content-encoding') == 'zstd' and zst_ok and
              r_brpri['headers'].get('content-encoding') == 'br' and
              r_gzpri['headers'].get('content-encoding') == 'gzip' and
              r_gzpri['body'] == gz_bundle and gz_decode(r_gzpri['body']) == BUNDLE_BODY)

        # 21. Sidecar ETags distinct per coding, 304 carries coding.
        r_bri = req_http(MPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'br'})
        r_zsi = req_http(MPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'zstd'})
        r_gzi = req_http(MPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'gzip'})
        r_basei = req_http(MPORT, 'GET', '/bundle.js')
        br_et = r_bri['headers'].get('etag', 'a')
        zst_et = r_zsi['headers'].get('etag', 'b')
        gz_et = r_gzi['headers'].get('etag', 'c')
        base_et = r_basei['headers'].get('etag', 'd')
        r_b304 = req_http(MPORT, 'GET', '/bundle.js',
                      {'Accept-Encoding': 'br', 'If-None-Match': br_et})
        r_bmiss = req_http(MPORT, 'GET', '/bundle.js',
                       {'Accept-Encoding': 'gzip', 'If-None-Match': br_et})
        check('sidecar-distinct-etags-and-conditional-304',
              len({br_et, zst_et, gz_et, base_et}) == 4 and
              r_b304['status'] == 304 and r_b304['headers'].get('content-encoding') == 'br' and
              r_bmiss['status'] == 200 and r_bmiss['headers'].get('content-encoding') == 'gzip')

        # 22. q=0 prevents sidecar selection.
        r_no_br = req_http(MPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'br;q=0, gzip;q=0.5'})
        check('sidecar-q-zero-not-served',
              r_no_br['headers'].get('content-encoding') == 'gzip' and
              r_no_br['body'] != br_bundle)

        # 23. prefer_precompressed 1 vs 0 on .gz sidecar.
        r_pref1 = req_http(MPORT, 'GET', '/onlygz.txt', {'Accept-Encoding': 'gzip'})
        r_pref0 = req_http(APORT, 'GET', '/onlygz.txt', {'Accept-Encoding': 'gzip'})
        check('prefer-precompressed-1-sidecar-vs-0-dynamic',
              r_pref1['body'] == gz_only and
              r_pref0['headers'].get('content-encoding') == 'gzip' and
              r_pref0['body'] != gz_only and
              gz_decode(r_pref0['body']) == ONLYGZ_BODY)

        # 24. precompressed 0 ignores all sidecars on bundle.js.
        r_nopre = req_http(OPORT, 'GET', '/bundle.js', {'Accept-Encoding': 'br, zstd, gzip'})
        check('precompressed-0-ignores-br-zst-gz-sidecars',
              r_nopre['status'] == 200 and 'content-encoding' not in r_nopre['headers'] and
              r_nopre['body'] == BUNDLE_BODY)

        # 25. Large .gz sidecar (> cache_file_max) streamed via sendfile on HTTP/1.1.
        r_big1 = req_http(MPORT, 'GET', '/big.bin', {'Accept-Encoding': 'gzip'})
        check('sidecar-large-streaming-http1-sendfile',
              r_big1['status'] == 200 and r_big1['headers'].get('content-encoding') == 'gzip' and
              r_big1['body'] == gz_big and gz_decode(r_big1['body']) == BIG_BODY and
              int(r_big1['headers'].get('content-length', '-1')) == len(gz_big))

        # 26. h2c prior-knowledge dynamic gzip.
        c1 = curl_req(MPORT, '/text.txt', accept_encoding='gzip', mode='h2c')
        check('h2c-prior-knowledge-dynamic-gzip',
              c1['status'] == 200 and c1['version'].startswith('2') and
              c1['headers'].get('content-encoding') == 'gzip' and
              gz_decode(c1['body']) == TEXT_BODY)

        # 27. h2c .br sidecar.
        c2 = curl_req(MPORT, '/bundle.js', accept_encoding='br', mode='h2c')
        c2_ok = False
        try:
            c2_ok = brotli_decode(c2['body'], len(BUNDLE_BODY)) == BUNDLE_BODY
        except Exception:
            pass
        check('h2c-prior-knowledge-br-sidecar',
              c2['status'] == 200 and c2['version'].startswith('2') and
              c2['headers'].get('content-encoding') == 'br' and c2_ok)

        # 28. h2c large sidecar streaming via h2 pread pump.
        c3 = curl_req(MPORT, '/big.bin', accept_encoding='gzip', mode='h2c')
        check('h2c-large-sidecar-pread-streaming',
              c3['status'] == 200 and c3['headers'].get('content-encoding') == 'gzip' and
              gz_decode(c3['body']) == BIG_BODY)

        # 29. TLS HTTP/2 ALPN dynamic gzip.
        c4 = curl_req(TPORT, '/text.txt', accept_encoding='gzip', mode='h2', tls=True)
        check('tls-h2-alpn-dynamic-gzip',
              c4['status'] == 200 and c4['version'].startswith('2') and
              c4['headers'].get('content-encoding') == 'gzip' and
              gz_decode(c4['body']) == TEXT_BODY)

        # 30. TLS HTTP/1.1 large sidecar streamed via pread over TLS.
        c5 = curl_req(TPORT, '/big.bin', accept_encoding='gzip', mode='h1', tls=True)
        check('tls-http11-large-sidecar-pread-stream',
              c5['status'] == 200 and c5['headers'].get('content-encoding') == 'gzip' and
              gz_decode(c5['body']) == BIG_BODY)

        # 31. libcurl --compressed native interop.
        c6 = curl_req(MPORT, '/text.txt', mode='h1', compressed=True)
        check('curl-libcurl-compressed-interop',
              c6['status'] == 200 and c6['headers'].get('content-encoding') == 'gzip' and
              c6['body'] == TEXT_BODY)

        # 32. Node proxy JSON gzip.
        node_payload = ('compressible-json-field-0123456789' * 20).encode()
        r_nj = req_http(MPORT, 'POST', '/node/echo', {'Accept-Encoding': 'gzip'}, node_payload)
        nj_ok = False
        try:
            j = json.loads(gz_decode(r_nj['body']))
            nj_ok = (j.get('body') == node_payload[:256].decode() and
                     j.get('headers', {}).get('content-length') == str(len(node_payload)))
        except Exception:
            pass
        check('proxy-node-json-dynamic-gzip',
              r_nj['status'] == 200 and r_nj['headers'].get('content-encoding') == 'gzip' and nj_ok)

        # 33. Custom upstream ETag -gzip suffix and Vary merge.
        r_up = req_http(MPORT, 'GET', '/up/plain', {'Accept-Encoding': 'gzip'})
        up_cl_ok = int(r_up['headers'].get('content-length', '-1')) == len(r_up['body'])
        up_vary = r_up['headers'].get('vary', '').lower()
        check('proxy-gzip-etag-suffix-vary-merge-length',
              r_up['status'] == 200 and r_up['headers'].get('content-encoding') == 'gzip' and
              gz_decode(r_up['body']) == UP_BODY and up_cl_ok and
              'up-strong-1-gzip' in r_up['headers'].get('etag', '') and
              'origin' in up_vary and 'accept-encoding' in up_vary)

        # 34. Upstream Cache-Control: no-transform respected.
        r_nt = req_http(MPORT, 'GET', '/up/notransform', {'Accept-Encoding': 'gzip'})
        check('proxy-cache-control-no-transform-skips-gzip',
              r_nt['status'] == 200 and 'content-encoding' not in r_nt['headers'] and
              r_nt['body'] == UP_BODY)

        # 35. Upstream already Content-Encoding: gzip passes through (no double gzip).
        r_pe = req_http(MPORT, 'GET', '/up/preencoded', {'Accept-Encoding': 'gzip'})
        pe_single = False
        try:
            pe_single = gz_decode(r_pe['body']) == UP_BODY
        except Exception:
            pass
        check('proxy-already-encoded-pass-through-no-double-gzip',
              r_pe['status'] == 200 and r_pe['headers'].get('content-encoding') == 'gzip' and
              pe_single)

        # 36. Non-200 / small / binary MIME upstream bodies skipped.
        r_404 = req_http(MPORT, 'GET', '/up/status404', {'Accept-Encoding': 'gzip'})
        r_sm = req_http(MPORT, 'GET', '/up/small', {'Accept-Encoding': 'gzip'})
        r_bin = req_http(MPORT, 'GET', '/up/binary', {'Accept-Encoding': 'gzip'})
        check('proxy-non200-small-binary-mime-not-compressed',
              r_404['status'] == 404 and 'content-encoding' not in r_404['headers'] and
              r_sm['status'] == 200 and 'content-encoding' not in r_sm['headers'] and
              r_bin['status'] == 200 and 'content-encoding' not in r_bin['headers'] and
              r_bin['body'] == b'Z' * 8192)

        # 37. FastCGI dynamic gzip of text/plain body.
        fcgi_body = (b'fastcgi-compress-body-' * 120)[:2048]
        r_fc = req_http(MPORT, 'POST', '/php/x.php', {'Accept-Encoding': 'gzip'}, fcgi_body)
        fc_ok = False
        try:
            d = gz_decode(r_fc['body'])
            fc_ok = b'body_len=2048' in d and fcgi_body in d
        except Exception:
            pass
        check('fastcgi-dynamic-gzip-decoded-body-intact',
              r_fc['status'] == 200 and r_fc['headers'].get('content-encoding') == 'gzip' and fc_ok)

        # 38. Upstream without Accept-Encoding stays uncompressed.
        r_upid = req_http(MPORT, 'GET', '/up/plain')
        check('proxy-no-accept-encoding-upstream-identity-preserved',
              r_upid['status'] == 200 and 'content-encoding' not in r_upid['headers'] and
              r_upid['body'] == UP_BODY)

        # 39. Proxy gzip over h2c (tests handle_backend_done + h2 HEADERS conversion).
        c_up = curl_req(MPORT, '/up/plain', accept_encoding='gzip', mode='h2c')
        check('h2c-proxy-dynamic-gzip',
              c_up['status'] == 200 and c_up['version'].startswith('2') and
              c_up['headers'].get('content-encoding') == 'gzip' and
              gz_decode(c_up['body']) == UP_BODY)

        # 40. Python zlib.decompress(wbits=31) on raw gzip from server (independent zlib check).
        r_z = req_http(MPORT, 'GET', '/text.txt', {'Accept-Encoding': 'gzip'})
        z_ok = zlib.decompress(r_z['body'], 31) == TEXT_BODY
        # CRC32 trailer cross-check explicitly.
        crc_ok = int.from_bytes(r_z['body'][-8:-4], 'little') == (zlib.crc32(TEXT_BODY) & 0xffffffff)
        check('raw-gzip-trailer-crc32-and-zlib-wbits31',
              z_ok and crc_ok)

    finally:
        httpd.shutdown()
        httpd.server_close()

    print('gzip probe: %d passed, %d failed' % (len(PASS), len(FAIL)), flush=True)
    if FAIL:
        print('failed checks: ' + ', '.join(FAIL), file=sys.stderr)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
