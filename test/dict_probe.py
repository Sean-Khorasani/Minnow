#!/usr/bin/env python3
"""RFC 9842 Compression Dictionary Transport probe (dcb, dcz, Use-As-Dictionary,
Available-Dictionary, Dictionary-ID, Link rel=compression-dictionary, Vary).

Usage:
    python3 test/dict_probe.py <root> <main_port> <tls_port> [norule_port]

<main_port> serves HTTP/1.1 and h2 (prior knowledge) with:
    use_as_dictionary /dicts/app-v1.js /app/*.js dict-v1-abc
    use_as_dictionary /dicts/noid-v1.txt /plain/*.txt
    use_as_dictionary /dicts/esc-v1.bin /esc/* "id-\"q\"-back\\slash"
    use_as_dictionary /dicts/exact-v1.txt /exact-only.txt
    gzip 1, gzip_min_size 128, precompressed 1, http2 1, http2_prior_knowledge 1
<tls_port> serves TLS ALPN h2 on same root/rules.

Sidecars <file>.dcb and <file>.dcz on disk hold the full RFC 9842 wire format
(36-byte / 40-byte header including SHA-256 of raw dictionary + compressed stream),
encoded here using system libbrotlienc (Shared Brotli prefix dictionary) and
libzstd (ZSTD_compress_usingDict raw dictionary) via ctypes and verified by
decoding with libbrotlidec (BrotliDecoderAttachDictionary) and libzstd
(ZSTD_decompress_usingDict) — never by re-parsing server output ourselves.

Prints DICT-PASS <name> per passing check; exits nonzero on any failure.
"""
import base64
import ctypes
import gzip
import hashlib
import os
import socket
import ssl
import subprocess
import sys

ROOT = sys.argv[1]
MPORT = int(sys.argv[2])
TPORT = int(sys.argv[3])
NPORT = int(sys.argv[4]) if len(sys.argv) > 4 else 0

PASS = []
FAIL = []

be = ctypes.CDLL('libbrotlienc.so.1')
bd = ctypes.CDLL('libbrotlidec.so.1')
zs = ctypes.CDLL('libzstd.so.1')

be.BrotliEncoderCreateInstance.argtypes = [ctypes.c_void_p] * 3
be.BrotliEncoderCreateInstance.restype = ctypes.c_void_p
be.BrotliEncoderDestroyInstance.argtypes = [ctypes.c_void_p]
be.BrotliEncoderSetParameter.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
be.BrotliEncoderSetParameter.restype = ctypes.c_int
be.BrotliEncoderPrepareDictionary.argtypes = [
    ctypes.c_int, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int,
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
be.BrotliEncoderPrepareDictionary.restype = ctypes.c_void_p
be.BrotliEncoderAttachPreparedDictionary.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
be.BrotliEncoderAttachPreparedDictionary.restype = ctypes.c_int
be.BrotliEncoderDestroyPreparedDictionary.argtypes = [ctypes.c_void_p]
be.BrotliEncoderCompressStream.argtypes = [
    ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
be.BrotliEncoderCompressStream.restype = ctypes.c_int

bd.BrotliDecoderCreateInstance.argtypes = [ctypes.c_void_p] * 3
bd.BrotliDecoderCreateInstance.restype = ctypes.c_void_p
bd.BrotliDecoderDestroyInstance.argtypes = [ctypes.c_void_p]
bd.BrotliDecoderAttachDictionary.argtypes = [
    ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t, ctypes.c_void_p]
bd.BrotliDecoderAttachDictionary.restype = ctypes.c_int
bd.BrotliDecoderDecompressStream.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
bd.BrotliDecoderDecompressStream.restype = ctypes.c_int

zs.ZSTD_createCCtx.restype = ctypes.c_void_p
zs.ZSTD_freeCCtx.argtypes = [ctypes.c_void_p]
zs.ZSTD_createDCtx.restype = ctypes.c_void_p
zs.ZSTD_freeDCtx.argtypes = [ctypes.c_void_p]
zs.ZSTD_compress_usingDict.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
zs.ZSTD_compress_usingDict.restype = ctypes.c_size_t
zs.ZSTD_decompress_usingDict.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
zs.ZSTD_decompress_usingDict.restype = ctypes.c_size_t
zs.ZSTD_isError.argtypes = [ctypes.c_size_t]
zs.ZSTD_isError.restype = ctypes.c_uint

DCB_MAGIC = bytes([0xff, 0x44, 0x43, 0x42])
DCZ_MAGIC = bytes([0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00])


def sha_b64(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode('ascii')


def make_dcb_bytes(dict_bytes, target_bytes):
    st = be.BrotliEncoderCreateInstance(None, None, None)
    if not st:
        raise RuntimeError('BrotliEncoderCreateInstance failed')
    be.BrotliEncoderSetParameter(st, 1, 10)  # BROTLI_PARAM_QUALITY = 1
    be.BrotliEncoderSetParameter(st, 2, 24)  # BROTLI_PARAM_LGWIN = 2 (16 MiB max window)
    pd = be.BrotliEncoderPrepareDictionary(0, len(dict_bytes), dict_bytes, 10,
                                           None, None, None)
    if not pd:
        be.BrotliEncoderDestroyInstance(st)
        raise RuntimeError('BrotliEncoderPrepareDictionary failed')
    if be.BrotliEncoderAttachPreparedDictionary(st, pd) != 1:
        be.BrotliEncoderDestroyPreparedDictionary(pd)
        be.BrotliEncoderDestroyInstance(st)
        raise RuntimeError('BrotliEncoderAttachPreparedDictionary failed')
    out = (ctypes.c_ubyte * (len(target_bytes) * 2 + 65536))()
    avail_out = ctypes.c_size_t(len(out))
    next_out = ctypes.c_void_p(ctypes.addressof(out))
    total_out = ctypes.c_size_t(0)
    inb = ctypes.create_string_buffer(target_bytes)
    avail_in = ctypes.c_size_t(len(target_bytes))
    next_in = ctypes.c_void_p(ctypes.addressof(inb))
    ok = be.BrotliEncoderCompressStream(
        st, 2, ctypes.byref(avail_in), ctypes.byref(next_in),
        ctypes.byref(avail_out), ctypes.byref(next_out), ctypes.byref(total_out))
    be.BrotliEncoderDestroyPreparedDictionary(pd)
    be.BrotliEncoderDestroyInstance(st)
    if ok != 1:
        raise RuntimeError('BrotliEncoderCompressStream FINISH failed')
    return DCB_MAGIC + hashlib.sha256(dict_bytes).digest() + bytes(out[:total_out.value])


def decode_dcb(dcb_bytes, dict_bytes):
    if dcb_bytes[:4] != DCB_MAGIC:
        raise RuntimeError('bad dcb magic')
    if dcb_bytes[4:36] != hashlib.sha256(dict_bytes).digest():
        raise RuntimeError('dcb embedded hash does not match dictionary!')
    stream = dcb_bytes[36:]
    st = bd.BrotliDecoderCreateInstance(None, None, None)
    if bd.BrotliDecoderAttachDictionary(st, 0, len(dict_bytes), dict_bytes) != 1:
        bd.BrotliDecoderDestroyInstance(st)
        raise RuntimeError('BrotliDecoderAttachDictionary failed')
    out = (ctypes.c_ubyte * (len(dict_bytes) * 4 + 4194304))()
    avail_out = ctypes.c_size_t(len(out))
    next_out = ctypes.c_void_p(ctypes.addressof(out))
    total_out = ctypes.c_size_t(0)
    inb = ctypes.create_string_buffer(stream)
    avail_in = ctypes.c_size_t(len(stream))
    next_in = ctypes.c_void_p(ctypes.addressof(inb))
    res = bd.BrotliDecoderDecompressStream(
        st, ctypes.byref(avail_in), ctypes.byref(next_in),
        ctypes.byref(avail_out), ctypes.byref(next_out), ctypes.byref(total_out))
    bd.BrotliDecoderDestroyInstance(st)
    if res != 1:  # BROTLI_DECODER_RESULT_SUCCESS
        raise RuntimeError('BrotliDecoderDecompressStream failed result=%d' % res)
    return bytes(out[:total_out.value])


def make_dcz_bytes(dict_bytes, target_bytes):
    cctx = zs.ZSTD_createCCtx()
    out = (ctypes.c_ubyte * (len(target_bytes) * 2 + 65536))()
    n = zs.ZSTD_compress_usingDict(cctx, out, len(out), target_bytes,
                                   len(target_bytes), dict_bytes,
                                   len(dict_bytes), 19)
    zs.ZSTD_freeCCtx(cctx)
    if zs.ZSTD_isError(n):
        raise RuntimeError('ZSTD_compress_usingDict failed')
    return DCZ_MAGIC + hashlib.sha256(dict_bytes).digest() + bytes(out[:n])


def decode_dcz(dcz_bytes, dict_bytes, verify_embedded_hash=True):
    if dcz_bytes[:8] != DCZ_MAGIC:
        raise RuntimeError('bad dcz magic')
    if verify_embedded_hash and dcz_bytes[8:40] != hashlib.sha256(dict_bytes).digest():
        raise RuntimeError('dcz embedded hash mismatch')
    # libzstd natively skips the 40-byte skippable frame when decoding whole dcz.
    dctx = zs.ZSTD_createDCtx()
    out = (ctypes.c_ubyte * (len(dict_bytes) * 4 + 8 * 1024 * 1024))()
    n = zs.ZSTD_decompress_usingDict(dctx, out, len(out), dcz_bytes,
                                     len(dcz_bytes), dict_bytes, len(dict_bytes))
    zs.ZSTD_freeDCtx(dctx)
    if zs.ZSTD_isError(n):
        raise RuntimeError('ZSTD_decompress_usingDict failed')
    return bytes(out[:n])


def brotli_plain_decode(data):
    bd.BrotliDecoderDecompress.argtypes = [
        ctypes.c_size_t, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p]
    bd.BrotliDecoderDecompress.restype = ctypes.c_int
    out = (ctypes.c_ubyte * 4194304)()
    sz = ctypes.c_size_t(len(out))
    r = bd.BrotliDecoderDecompress(len(data), data, ctypes.byref(sz), out)
    if r != 1:
        raise RuntimeError('plain brotli decode failed')
    return bytes(out[:sz.value])


def check(name, cond):
    if cond:
        PASS.append(name)
        print('DICT-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('DICT-FAIL ' + name, flush=True)


def parse_http1(raw_bytes):
    sep = raw_bytes.find(b'\r\n\r\n')
    if sep < 0:
        return {'status': 0, 'headers': {}, 'body': b''}
    lines = raw_bytes[:sep].split(b'\r\n')
    parts = lines[0].split(b' ')
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    hdrs = {}
    for ln in lines[1:]:
        if b':' not in ln:
            continue
        k, v = ln.split(b':', 1)
        key = k.decode('latin1').strip().lower()
        val = v.decode('latin1').strip()
        hdrs[key] = (hdrs[key] + ', ' + val) if key in hdrs else val
    return {'status': status, 'headers': hdrs, 'body': raw_bytes[sep + 4:]}


def req(port, method, path, headers=None, tls=False):
    hs = [('Host', 'localhost'), ('Connection', 'close')]
    for k, v in (headers or {}).items():
        hs.append((k, v))
    hb = ''.join('%s: %s\r\n' % (k, v) for k, v in hs).encode('latin1')
    wire = ('%s %s HTTP/1.1\r\n' % (method, path)).encode('latin1') + hb + b'\r\n'
    s = socket.create_connection(('127.0.0.1', port), timeout=4)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname='localhost')
    s.sendall(wire)
    out = b''
    s.settimeout(4)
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


def decode_any(r, dict_for_delta, expected):
    """Verify response body equals expected regardless of chosen fallback coding."""
    enc = r['headers'].get('content-encoding', '')
    try:
        if enc == 'dcb':
            return decode_dcb(r['body'], dict_for_delta) == expected
        if enc == 'dcz':
            return decode_dcz(r['body'], dict_for_delta) == expected
        if enc == 'gzip':
            return gzip.decompress(r['body']) == expected
        if enc == 'br':
            return brotli_plain_decode(r['body']) == expected
        if enc == '':
            return r['body'] == expected
    except Exception:
        return False
    return False


CURL_N = [0]


def curl_h2(url, headers, tls=False):
    CURL_N[0] += 1
    hp = '/tmp/minnow-dict-h-%d.txt' % CURL_N[0]
    bp = '/tmp/minnow-dict-b-%d.bin' % CURL_N[0]
    for p in (hp, bp):
        if os.path.exists(p):
            os.unlink(p)
    cmd = ['curl', '-sS', '-D', hp, '-o', bp, '-w', '%{http_code} %{http_version}',
           '-m', '10', '--http2'] if tls else [
        'curl', '-sS', '-D', hp, '-o', bp, '-w', '%{http_code} %{http_version}',
        '-m', '10', '--http2-prior-knowledge']
    if tls:
        cmd.append('-k')
    for k, v in headers.items():
        cmd += ['-H', '%s: %s' % (k, v)]
    cmd.append(url)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    tail = (r.stdout or '').strip().split()
    ver = tail[1] if len(tail) > 1 else ''
    hdr_raw = open(hp, 'rb').read() if os.path.exists(hp) else b''
    body = open(bp, 'rb').read() if os.path.exists(bp) else b''
    for p in (hp, bp):
        if os.path.exists(p):
            os.unlink(p)
    blocks = [b for b in hdr_raw.split(b'\r\n\r\n') if b.startswith(b'HTTP/')]
    hdrs = {}
    if blocks:
        for ln in blocks[-1].split(b'\r\n')[1:]:
            if b':' in ln:
                k, v = ln.split(b':', 1)
                key = k.decode('latin1').strip().lower()
                val = v.decode('latin1').strip()
                hdrs[key] = (hdrs[key] + ', ' + val) if key in hdrs else val
    return {'status': int(tail[0]) if tail and tail[0].isdigit() else 0,
            'version': ver, 'headers': hdrs, 'body': body}


def write_pair(name, dict_bytes, target_bytes):
    with open(os.path.join(ROOT, name), 'wb') as f:
        f.write(target_bytes)
    with open(os.path.join(ROOT, name + '.dcb'), 'wb') as f:
        f.write(make_dcb_bytes(dict_bytes, target_bytes))
    with open(os.path.join(ROOT, name + '.dcz'), 'wb') as f:
        f.write(make_dcz_bytes(dict_bytes, target_bytes))


def main():
    DICT_V1 = (b'function renderDashboard(userId, options) { const cfg = buildDefaultConfig(options); '
               b'logTelemetry("dashboard.render", userId); return mountComponent("#root", cfg); }\n') * 120
    JS_V2 = DICT_V1.replace(b'buildDefaultConfig(options)', b'buildV2DefaultConfig(options, true)') + \
        b'// v2 extra export const version = "2.0.0";\n'

    DICT_NOID = (b'def common_helper_alpha_beta_gamma(value):\n'
                 b'    result = compute_common_pipeline(value, mode="legacy")\n'
                 b'    return normalize_common_result(result)\n') * 150
    TXT_V2 = DICT_NOID.replace(b'mode="legacy"', b'mode="modern", strict=True') + \
        b'# modern pipeline release 2.0\n'

    DICT_ESC = (b'escape-dictionary-payload-block-abcdef-0123456789-' * 200)
    ESC_V2 = DICT_ESC.replace(b'abcdef', b'uvwxyz') + b'escape-dictionary-tail\n'

    EXACT_DICT = b'exact-pattern-dictionary-content-' * 200
    EXACT_V2 = EXACT_DICT.replace(b'content', b'release-two-content') + b'end\n'

    OUTSIDE_DICT = b'outside-dictionary-bytes-9876543210-' * 200
    OUTSIDE_V2 = OUTSIDE_DICT + b'outside-v2-tail\n'

    RFC_DICT = b'rfc-example-hash-dictionary-content-' * 50
    RFC_V2 = RFC_DICT + b'updated-for-rfc-vector-check\n'

    os.makedirs(os.path.join(ROOT, 'dicts'), exist_ok=True)
    os.makedirs(os.path.join(ROOT, 'app'), exist_ok=True)
    os.makedirs(os.path.join(ROOT, 'plain'), exist_ok=True)
    os.makedirs(os.path.join(ROOT, 'esc'), exist_ok=True)

    dict_files = {
        'dicts/app-v1.js': DICT_V1,
        'dicts/noid-v1.txt': DICT_NOID,
        'dicts/esc-v1.bin': DICT_ESC,
        'dicts/exact-v1.txt': EXACT_DICT,
    }
    for name, data in dict_files.items():
        with open(os.path.join(ROOT, name), 'wb') as f:
            f.write(data)

    write_pair('app/app-v2.js', DICT_V1, JS_V2)
    write_pair('plain/common-v2.txt', DICT_NOID, TXT_V2)
    write_pair('esc/resource1', DICT_ESC, ESC_V2)
    write_pair('exact-only.txt', EXACT_DICT, EXACT_V2)
    # Rogue .dcb sidecars placed outside matching URL patterns to prove gating.
    write_pair('outside.txt', OUTSIDE_DICT, OUTSIDE_V2)
    # .br sidecar on app-v2.js so mismatched/missing ID falls back to .br cleanly.
    be.BrotliEncoderCompress.argtypes = [
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p]
    be.BrotliEncoderCompress.restype = ctypes.c_int
    br_out = (ctypes.c_ubyte * (len(JS_V2) * 2 + 4096))()
    br_sz = ctypes.c_size_t(len(br_out))
    assert be.BrotliEncoderCompress(6, 22, 0, len(JS_V2), JS_V2, ctypes.byref(br_sz), br_out) == 1
    with open(os.path.join(ROOT, 'app', 'app-v2.js.br'), 'wb') as f:
        f.write(bytes(br_out[:br_sz.value]))

    # Craft a .dcz whose embedded hash is literally the RFC 9842 §2.2 example
    # hash bytes (base64 'pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=').
    rfc_example_hash_b64 = 'pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4='
    rfc_example_hash_raw = base64.b64decode(rfc_example_hash_b64)
    assert len(rfc_example_hash_raw) == 32
    cctx = zs.ZSTD_createCCtx()
    ztmp = (ctypes.c_ubyte * 65536)()
    zn = zs.ZSTD_compress_usingDict(cctx, ztmp, len(ztmp), RFC_V2, len(RFC_V2),
                                    RFC_DICT, len(RFC_DICT), 19)
    zs.ZSTD_freeCCtx(cctx)
    assert not zs.ZSTD_isError(zn)
    with open(os.path.join(ROOT, 'plain', 'rfcvec.txt.dcz'), 'wb') as f:
        f.write(DCZ_MAGIC + rfc_example_hash_raw + bytes(ztmp[:zn]))
    with open(os.path.join(ROOT, 'plain', 'rfcvec.txt'), 'wb') as f:
        f.write(RFC_V2)

    # 1. Dictionary resource fetch: Use-As-Dictionary + freshness + Link absent on dict itself.
    r_d1 = req(MPORT, 'GET', '/dicts/app-v1.js')
    r_d2 = req(MPORT, 'GET', '/dicts/noid-v1.txt')
    check('dict-resource-use-as-dictionary-header-and-fresh-cache',
          r_d1['status'] == 200 and r_d1['body'] == DICT_V1 and
          r_d1['headers'].get('use-as-dictionary') == 'match="/app/*.js", id="dict-v1-abc"' and
          'max-age=' in r_d1['headers'].get('cache-control', '') and
          'rel="compression-dictionary"' not in r_d1['headers'].get('link', '') and
          r_d2['headers'].get('use-as-dictionary') == 'match="/plain/*.txt"')

    # 2. Target Link + Vary discovery headers (with and without Dictionary-ID in Vary).
    r_t1 = req(MPORT, 'GET', '/app/app-v2.js')
    r_t2 = req(MPORT, 'GET', '/plain/common-v2.txt')
    v1 = r_t1['headers'].get('vary', '').lower()
    v2 = r_t2['headers'].get('vary', '').lower()
    check('target-link-rel-and-vary-available-dictionary',
          r_t1['status'] == 200 and
          r_t1['headers'].get('link') == '</dicts/app-v1.js>; rel="compression-dictionary"' and
          'accept-encoding' in v1 and 'available-dictionary' in v1 and 'dictionary-id' in v1 and
          r_t2['headers'].get('link') == '</dicts/noid-v1.txt>; rel="compression-dictionary"' and
          'available-dictionary' in v2 and 'dictionary-id' not in v2)

    # 3. Happy path dcb on no-id rule: equal q prefers dcb (RFC Fig. 1), real libbrotli decode.
    ad_noid = {'Available-Dictionary': ':' + sha_b64(DICT_NOID) + ':',
               'Accept-Encoding': 'gzip, br, zstd, dcb, dcz'}
    r_dcb = req(MPORT, 'GET', '/plain/common-v2.txt', ad_noid)
    dcb_dec_ok = False
    try:
        dcb_dec_ok = decode_dcb(r_dcb['body'], DICT_NOID) == TXT_V2
    except Exception as e:
        print('dcb decode err:', e)
    cl_ok = int(r_dcb['headers'].get('content-length', '-1')) == len(r_dcb['body'])
    check('dcb-equal-q-preferred-decodes-with-libbrotli-and-sha-header',
          r_dcb['status'] == 200 and r_dcb['headers'].get('content-encoding') == 'dcb' and
          r_dcb['headers'].get('content-type', '').startswith('text/plain') and
          dcb_dec_ok and cl_ok and len(r_dcb['body']) < len(TXT_V2) // 20 and
          'available-dictionary' in r_dcb['headers'].get('vary', '').lower() and
          '-dcb-' in r_dcb['headers'].get('etag', ''))

    # 4. Happy path dcz on no-id rule: libzstd decode of whole stream including skippable frame.
    ad_dcz = {'Available-Dictionary': ':' + sha_b64(DICT_NOID) + ':',
              'Accept-Encoding': 'dcz, gzip'}
    r_dcz = req(MPORT, 'GET', '/plain/common-v2.txt', ad_dcz)
    dcz_dec_ok = False
    try:
        dcz_dec_ok = decode_dcz(r_dcz['body'], DICT_NOID) == TXT_V2
    except Exception as e:
        print('dcz decode err:', e)
    check('dcz-preferred-and-decodes-with-libzstd-skippable-header-intact',
          r_dcz['status'] == 200 and r_dcz['headers'].get('content-encoding') == 'dcz' and
          dcz_dec_ok and '-dcz-' in r_dcz['headers'].get('etag', '') and
          int(r_dcz['headers'].get('content-length', '-1')) == len(r_dcz['body']))

    # 5. RFC 9842 §2.2 exact example Available-Dictionary string accepted (32-byte hash match).
    r_rfc = req(MPORT, 'GET', '/plain/rfcvec.txt',
                {'Available-Dictionary': ':' + rfc_example_hash_b64 + ':',
                 'Accept-Encoding': 'dcz'})
    rfc_hdr_ok = r_rfc['headers'].get('content-encoding') == 'dcz'
    # Decrypt/decompress stream part after 40B header with RFC_DICT to confirm valid zstd frame.
    rfc_body_ok = False
    if rfc_hdr_ok:
        dctx = zs.ZSTD_createDCtx()
        out = (ctypes.c_ubyte * (len(RFC_V2) + 64))()
        n = zs.ZSTD_decompress_usingDict(dctx, out, len(out), r_rfc['body'][40:],
                                         len(r_rfc['body']) - 40, RFC_DICT, len(RFC_DICT))
        zs.ZSTD_freeDCtx(dctx)
        rfc_body_ok = (not zs.ZSTD_isError(n)) and bytes(out[:n]) == RFC_V2
    check('rfc-9842-example-available-dictionary-base64-parses-exact-32-bytes',
          rfc_hdr_ok and rfc_body_ok)

    # 6. Dictionary-ID required when rule has id: missing -> fallback; matching -> dcb/dcz.
    ad_v1 = {'Available-Dictionary': ':' + sha_b64(DICT_V1) + ':'}
    h_missing = dict(ad_v1, **{'Accept-Encoding': 'dcb, br, gzip'})
    r_miss = req(MPORT, 'GET', '/app/app-v2.js', h_missing)
    h_match = dict(ad_v1, **{'Accept-Encoding': 'dcb, br, gzip',
                             'Dictionary-ID': '"dict-v1-abc"'})
    r_ok = req(MPORT, 'GET', '/app/app-v2.js', h_match)
    check('dictionary-id-required-when-rule-has-id-and-matching-id-accepted',
          r_miss['status'] == 200 and
          r_miss['headers'].get('content-encoding') not in ('dcb', 'dcz') and
          decode_any(r_miss, DICT_V1, JS_V2) and
          r_ok['headers'].get('content-encoding') == 'dcb' and
          decode_dcb(r_ok['body'], DICT_V1) == JS_V2)

    # 7. Wrong and malformed Dictionary-ID rejected (fallback to non-delta variant).
    bad_ids = ['"wrong-id"', 'dict-v1-abc', '"dict-v1-abc', '"dict-v1-abc\\q"',
               '"dict-v1-abc" extra', '"dict-v1-abc', '"dict-v1-abc\\"', '']
    all_rejected = True
    for bid in bad_ids:
        hh = dict(ad_v1, **{'Accept-Encoding': 'dcb, dcz, br, gzip', 'Dictionary-ID': bid})
        rr = req(MPORT, 'GET', '/app/app-v2.js', hh)
        if rr['status'] != 200 or rr['headers'].get('content-encoding') in ('dcb', 'dcz') or \
                not decode_any(rr, DICT_V1, JS_V2):
            all_rejected = False
            print('bad Dictionary-ID unexpectedly accepted:', repr(bid),
                  rr['status'], rr['headers'].get('content-encoding'))
    check('dictionary-id-mismatch-malformed-escapes-and-quotes-rejected', all_rejected)

    # 8. Escaped SF String id in Use-As-Dictionary and Dictionary-ID round-trips.
    esc_id_wire = '"id-\\"q\\"-back\\\\slash"'
    r_escdict = req(MPORT, 'GET', '/dicts/esc-v1.bin')
    uad_esc = r_escdict['headers'].get('use-as-dictionary', '')
    r_esc_ok = req(MPORT, 'GET', '/esc/resource1',
                   {'Accept-Encoding': 'dcb',
                    'Available-Dictionary': ':' + sha_b64(DICT_ESC) + ':',
                    'Dictionary-ID': esc_id_wire})
    check('sf-string-escaped-id-use-as-dictionary-and-dictionary-id-roundtrip',
          'id="id-\\"q\\"-back\\\\slash"' in uad_esc and
          r_esc_ok['headers'].get('content-encoding') == 'dcb' and
          decode_dcb(r_esc_ok['body'], DICT_ESC) == ESC_V2)

    # 9. Wrong dictionary hash -> never serve dcb/dcz; falls back to .br / gzip / identity.
    wrong_ad = {'Available-Dictionary': ':' + sha_b64(b'completely-different-dictionary') + ':',
                'Accept-Encoding': 'dcb, dcz, br, gzip', 'Dictionary-ID': '"dict-v1-abc"'}
    r_wrong = req(MPORT, 'GET', '/app/app-v2.js', wrong_ad)
    wrong_ad_406 = {'Available-Dictionary': ':' + sha_b64(b'wrong-dict-2') + ':',
                    'Accept-Encoding': 'dcb, dcz, identity;q=0',
                    'Dictionary-ID': '"dict-v1-abc"'}
    r_wrong_406 = req(MPORT, 'GET', '/app/app-v2.js', wrong_ad_406)
    # Also without any Available-Dictionary header at all -> never serve dcb/dcz.
    r_noad = req(MPORT, 'GET', '/plain/common-v2.txt',
                 {'Accept-Encoding': 'dcb, dcz, br, gzip'})
    check('dictionary-hash-mismatch-or-missing-never-serves-wrong-delta',
          r_wrong['status'] == 200 and
          r_wrong['headers'].get('content-encoding') not in ('dcb', 'dcz') and
          decode_any(r_wrong, DICT_V1, JS_V2) and
          r_wrong_406['status'] == 406 and
          r_noad['headers'].get('content-encoding') not in ('dcb', 'dcz'))

    # 10. Malformed Available-Dictionary SF Byte Sequences ignored safely.
    good_b64 = sha_b64(DICT_NOID)
    # Corrupt pad bits: last significant char before '=' -> OR 1 into its value.
    raw_alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    last_idx = raw_alpha.index(good_b64[-2])
    bad_pad_b64 = good_b64[:-2] + raw_alpha[last_idx ^ 1] + good_b64[-1]
    assert bad_pad_b64 != good_b64
    malformed_ads = [
        ':c2hvcnQ=:',                       # valid base64 but 5 bytes, not 32
        'pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=',  # missing colons
        ':' + good_b64,                     # missing closing colon
        ':' + good_b64 + ':, :' + good_b64 + ':',  # list of two hashes
        ':' + good_b64[:-1] + ':',          # truncated base64
        ':' + bad_pad_b64 + ':',            # non-zero pad bits
        ':' + ('A' * 2000) + ':',           # oversized garbage
        '::',
        '',
        ':abc$def=:',
    ]
    mal_ok = True
    for ma in malformed_ads:
        rr = req(MPORT, 'GET', '/plain/common-v2.txt',
                 {'Accept-Encoding': 'dcb, dcz, gzip', 'Available-Dictionary': ma})
        if rr['status'] != 200 or rr['headers'].get('content-encoding') in ('dcb', 'dcz') or \
                not decode_any(rr, DICT_NOID, TXT_V2):
            mal_ok = False
            print('malformed AD accepted:', repr(ma), rr['status'], rr['headers'])
    check('malformed-available-dictionary-byte-sequences-all-ignored', mal_ok)

    # 11. Client q-values rank dcb/dcz together with gzip/br.
    rq1 = req(MPORT, 'GET', '/plain/common-v2.txt',
              {'Available-Dictionary': ':' + sha_b64(DICT_NOID) + ':',
               'Accept-Encoding': 'gzip;q=0.9, dcb;q=0.5, dcz;q=0.4'})
    rq2 = req(MPORT, 'GET', '/plain/common-v2.txt',
              {'Available-Dictionary': ':' + sha_b64(DICT_NOID) + ':',
               'Accept-Encoding': 'dcb;q=0, dcz;q=0.8, gzip;q=0.1'})
    check('dictionary-codings-respect-client-q-values',
          rq1['headers'].get('content-encoding') == 'gzip' and
          decode_any(rq1, DICT_NOID, TXT_V2) and
          rq2['headers'].get('content-encoding') == 'dcz' and
          decode_any(rq2, DICT_NOID, TXT_V2))

    # 12. Sidecar isolation outside matching URL patterns.
    r_out = req(MPORT, 'GET', '/outside.txt',
                {'Accept-Encoding': 'dcb, dcz',
                 'Available-Dictionary': ':' + sha_b64(OUTSIDE_DICT) + ':'})
    check('rogue-sidecar-outside-dictionary-match-never-served',
          r_out['status'] == 200 and r_out['headers'].get('content-encoding') not in ('dcb', 'dcz') and
          decode_any(r_out, OUTSIDE_DICT, OUTSIDE_V2))

    # 13. Exact URL pattern match vs non-matching suffix.
    r_ex = req(MPORT, 'GET', '/exact-only.txt',
               {'Accept-Encoding': 'dcb',
                'Available-Dictionary': ':' + sha_b64(EXACT_DICT) + ':'})
    with open(os.path.join(ROOT, 'exact-only.txt.bak'), 'wb') as f:
        f.write(EXACT_V2)
    r_exbak = req(MPORT, 'GET', '/exact-only.txt.bak',
                  {'Accept-Encoding': 'dcb',
                   'Available-Dictionary': ':' + sha_b64(EXACT_DICT) + ':'})
    check('exact-url-pattern-match-boundaries-respected',
          r_ex['headers'].get('content-encoding') == 'dcb' and
          decode_dcb(r_ex['body'], EXACT_DICT) == EXACT_V2 and
          r_exbak['headers'].get('link', '') == '' and
          r_exbak['headers'].get('content-encoding') != 'dcb')

    # 14. Conditional 304 on dcb representation includes Content-Encoding, Vary, Link.
    dcb_et = r_dcb['headers'].get('etag', '')
    r_304 = req(MPORT, 'GET', '/plain/common-v2.txt',
                {'Accept-Encoding': 'dcb',
                 'Available-Dictionary': ':' + sha_b64(DICT_NOID) + ':',
                 'If-None-Match': dcb_et})
    r_304_cross = req(MPORT, 'GET', '/plain/common-v2.txt',
                      {'Accept-Encoding': 'gzip', 'If-None-Match': dcb_et})
    check('dcb-304-carries-encoding-vary-link-and-no-cross-304',
          r_304['status'] == 304 and r_304['body'] == b'' and
          r_304['headers'].get('content-encoding') == 'dcb' and
          r_304['headers'].get('etag') == dcb_et and
          'available-dictionary' in r_304['headers'].get('vary', '').lower() and
          'rel="compression-dictionary"' in r_304['headers'].get('link', '') and
          r_304_cross['status'] == 200)

    # 15. Mismatched Dictionary-ID cannot trigger false 304 from another client's dcb ETag.
    r_dcb_id = req(MPORT, 'GET', '/app/app-v2.js',
                   {'Accept-Encoding': 'dcb',
                    'Available-Dictionary': ':' + sha_b64(DICT_V1) + ':',
                    'Dictionary-ID': '"dict-v1-abc"'})
    et_id_dcb = r_dcb_id['headers'].get('etag', '')
    r_false304 = req(MPORT, 'GET', '/app/app-v2.js',
                     {'Accept-Encoding': 'dcb, br',
                      'Available-Dictionary': ':' + sha_b64(DICT_V1) + ':',
                      'Dictionary-ID': '"wrong-id"',
                      'If-None-Match': et_id_dcb})
    check('mismatched-dictionary-id-cannot-reuse-304-from-other-dictionary-id',
          r_dcb_id['status'] == 200 and r_dcb_id['headers'].get('content-encoding') == 'dcb' and
          r_false304['status'] == 200 and r_false304['headers'].get('content-encoding') != 'dcb' and
          decode_any(r_false304, DICT_V1, JS_V2))

    # 16. Range over identity and HEAD with dcb Content-Length / no body.
    r_rng = req(MPORT, 'GET', '/plain/common-v2.txt',
                {'Accept-Encoding': 'dcb', 'Range': 'bytes=0-99',
                 'Available-Dictionary': ':' + sha_b64(DICT_NOID) + ':'})
    r_head = req(MPORT, 'HEAD', '/plain/common-v2.txt',
                 {'Accept-Encoding': 'dcb',
                  'Available-Dictionary': ':' + sha_b64(DICT_NOID) + ':'})
    check('dictionary-target-range-over-identity-and-head-metadata',
          r_rng['status'] == 206 and 'content-encoding' not in r_rng['headers'] and
          r_rng['body'] == TXT_V2[:100] and
          'available-dictionary' in r_rng['headers'].get('vary', '').lower() and
          r_head['status'] == 200 and r_head['headers'].get('content-encoding') == 'dcb' and
          int(r_head['headers'].get('content-length', '-1')) == len(r_dcb['body']) and
          r_head['body'] == b'')

    # 17. Dictionary negotiation disabled per site when no rules configured (port 18137? Use TLS same rules vs main only). Use h2 instead.
    ch_dcb = curl_h2('http://127.0.0.1:%d/plain/common-v2.txt' % MPORT, ad_noid)
    ch_dcz = curl_h2('http://127.0.0.1:%d/plain/common-v2.txt' % MPORT, ad_dcz)
    ch_dcb_ok = False
    ch_dcz_ok = False
    try:
        ch_dcb_ok = decode_dcb(ch_dcb['body'], DICT_NOID) == TXT_V2
        ch_dcz_ok = decode_dcz(ch_dcz['body'], DICT_NOID) == TXT_V2
    except Exception as e:
        print('h2 dict decode err:', e)
    check('http2-h2c-dcb-and-dcz-sidecars-negotiated-and-decode',
          ch_dcb['status'] == 200 and ch_dcb['version'].startswith('2') and
          ch_dcb['headers'].get('content-encoding') == 'dcb' and ch_dcb_ok and
          ch_dcz['headers'].get('content-encoding') == 'dcz' and ch_dcz_ok)

    # 18. TLS HTTP/2 ALPN dcb + TLS HTTP/1.1 dcz.
    ct_dcb = curl_h2('https://127.0.0.1:%d/plain/common-v2.txt' % TPORT, ad_noid, tls=True)
    r_tls_h1_dcz = req(TPORT, 'GET', '/plain/common-v2.txt', ad_dcz, tls=True)
    ct_ok = False
    try:
        ct_ok = decode_dcb(ct_dcb['body'], DICT_NOID) == TXT_V2
    except Exception:
        pass
    check('tls-h2-alpn-dcb-and-tls-http11-dcz-decode',
          ct_dcb['status'] == 200 and ct_dcb['version'].startswith('2') and
          ct_dcb['headers'].get('content-encoding') == 'dcb' and ct_ok and
          r_tls_h1_dcz['headers'].get('content-encoding') == 'dcz' and
          decode_dcz(r_tls_h1_dcz['body'], DICT_NOID) == TXT_V2)

    # 19. Large dcb/dcz streaming sidecar (> cache_file_max) streams full bytes.
    big_dict = b'large-delta-base-dictionary-line-content-abcdefgh-987654\n' * 3000
    big_v2 = big_dict.replace(b'abcdefgh', b'ABCDEFGH-UPDATED') + b'large tail line\n'
    with open(os.path.join(ROOT, 'bigdict.txt'), 'wb') as f:
        f.write(big_dict)
    # Incompressible large target? We need sidecar itself > cache_file_max (64k) -> compress random bytes + small delta from random prefix dict.
    rand_dict = os.urandom(150000)
    rand_v2 = rand_dict[:5000] + os.urandom(150000)
    # dcb of mostly new random data compresses poorly -> dcb sidecar ~150KB > 64KB cache_file_max!
    big_dcb = make_dcb_bytes(rand_dict, rand_v2)
    with open(os.path.join(ROOT, 'randdelta.bin'), 'wb') as f:
        f.write(rand_v2)
    with open(os.path.join(ROOT, 'randdelta.bin.dcb'), 'wb') as f:
        f.write(big_dcb)
    # Exact glob rule for /randdelta.bin? Rule /plain/*.txt doesn't match /randdelta.bin; place under /plain/randdelta.txt!
    with open(os.path.join(ROOT, 'plain', 'randdelta.txt'), 'wb') as f:
        f.write(rand_v2)
    with open(os.path.join(ROOT, 'plain', 'randdelta.txt.dcb'), 'wb') as f:
        f.write(big_dcb)
    os.unlink(os.path.join(ROOT, 'randdelta.bin'))
    os.unlink(os.path.join(ROOT, 'randdelta.bin.dcb'))
    r_lg = req(MPORT, 'GET', '/plain/randdelta.txt',
               {'Accept-Encoding': 'dcb',
                'Available-Dictionary': ':' + sha_b64(rand_dict) + ':'})
    check('large-dcb-sidecar-streamed-from-fd-over-http11',
          len(big_dcb) > 65536 and r_lg['status'] == 200 and
          r_lg['headers'].get('content-encoding') == 'dcb' and
          r_lg['body'] == big_dcb and decode_dcb(r_lg['body'], rand_dict) == rand_v2 and
          int(r_lg['headers'].get('content-length', '-1')) == len(big_dcb))

    if NPORT:
        # 20. Site without any use_as_dictionary rules never emits dictionary codings or headers.
        r_nr = req(NPORT, 'GET', '/plain/common-v2.txt',
                   {'Accept-Encoding': 'dcb, dcz, gzip',
                    'Available-Dictionary': ':' + sha_b64(DICT_NOID) + ':'})
        nr_ad = req(NPORT, 'GET', '/dicts/noid-v1.txt')
        check('site-without-dictionary-rules-never-serves-delta-or-uad',
              r_nr['status'] == 200 and r_nr['headers'].get('content-encoding') not in ('dcb', 'dcz') and
              decode_any(r_nr, DICT_NOID, TXT_V2) and
              'use-as-dictionary' not in nr_ad['headers'] and
              'rel="compression-dictionary"' not in nr_ad['headers'].get('link', '') and
              'available-dictionary' not in nr_ad['headers'].get('vary', '').lower())

    print('dict probe: %d passed, %d failed' % (len(PASS), len(FAIL)), flush=True)
    if FAIL:
        print('failed checks: ' + ', '.join(FAIL), file=sys.stderr)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
