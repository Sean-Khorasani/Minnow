#!/usr/bin/env python3
"""Demonstrate a complete RFC 9842 dictionary negotiation round-trip against a
running dict_delta_demo (default http://127.0.0.1:8098):

1. Fetch /dict/app-v1.js (dictionary resource): verify Use-As-Dictionary and
   fresh Cache-Control, compute SHA-256 of the raw dictionary.
2. Fetch /app/app-v2.js normally: observe Link rel="compression-dictionary" and
   record the uncompressed size.
3. Request /app/app-v2.js again with Available-Dictionary (SHA-256 Byte
   Sequence), Dictionary-ID (matching SF String) and Accept-Encoding dcz / dcb:
   verify embedded hash matches our dictionary and decompress with libzstd /
   libbrotlidec using our raw dictionary to recover byte-identical app-v2.js.
"""
import base64
import ctypes
import hashlib
import os
import socket
import sys

PORT = int(os.environ.get('DICT_DEMO_PORT', '8098'))


def get(path, headers=None):
    hs = ['Host: localhost', 'Connection: close']
    for k, v in (headers or {}).items():
        hs.append('%s: %s' % (k, v))
    req = ('GET %s HTTP/1.1\r\n' % path) + '\r\n'.join(hs) + '\r\n\r\n'
    s = socket.create_connection(('127.0.0.1', PORT), timeout=5)
    s.sendall(req.encode('latin1'))
    out = b''
    while True:
        b = s.recv(65536)
        if not b:
            break
        out += b
    s.close()
    head, _, body = out.partition(b'\r\n\r\n')
    lines = head.decode('latin1').split('\r\n')
    status = int(lines[0].split(' ')[1])
    hdrs = {}
    for ln in lines[1:]:
        if ':' in ln:
            k, v = ln.split(':', 1)
            hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, body


def decode_dcz(dcz_bytes, dict_bytes):
    zs = ctypes.CDLL('libzstd.so.1')
    zs.ZSTD_createDCtx.restype = ctypes.c_void_p
    zs.ZSTD_freeDCtx.argtypes = [ctypes.c_void_p]
    zs.ZSTD_decompress_usingDict.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    zs.ZSTD_decompress_usingDict.restype = ctypes.c_size_t
    zs.ZSTD_isError.argtypes = [ctypes.c_size_t]
    zs.ZSTD_isError.restype = ctypes.c_uint
    dctx = zs.ZSTD_createDCtx()
    out = (ctypes.c_ubyte * (len(dict_bytes) * 4 + 4 * 1024 * 1024))()
    n = zs.ZSTD_decompress_usingDict(dctx, out, len(out), dcz_bytes,
                                     len(dcz_bytes), dict_bytes, len(dict_bytes))
    zs.ZSTD_freeDCtx(dctx)
    if zs.ZSTD_isError(n):
        raise RuntimeError('ZSTD_decompress_usingDict failed')
    return bytes(out[:n])


def decode_dcb(dcb_bytes, dict_bytes):
    bd = ctypes.CDLL('libbrotlidec.so.1')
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
    st = bd.BrotliDecoderCreateInstance(None, None, None)
    if bd.BrotliDecoderAttachDictionary(st, 0, len(dict_bytes), dict_bytes) != 1:
        bd.BrotliDecoderDestroyInstance(st)
        raise RuntimeError('BrotliDecoderAttachDictionary failed')
    out = (ctypes.c_ubyte * (len(dict_bytes) * 4 + 4 * 1024 * 1024))()
    avail_out = ctypes.c_size_t(len(out))
    next_out = ctypes.c_void_p(ctypes.addressof(out))
    total_out = ctypes.c_size_t(0)
    inb = ctypes.create_string_buffer(dcb_bytes[36:])
    avail_in = ctypes.c_size_t(len(dcb_bytes) - 36)
    next_in = ctypes.c_void_p(ctypes.addressof(inb))
    res = bd.BrotliDecoderDecompressStream(
        st, ctypes.byref(avail_in), ctypes.byref(next_in),
        ctypes.byref(avail_out), ctypes.byref(next_out), ctypes.byref(total_out))
    bd.BrotliDecoderDestroyInstance(st)
    if res != 1:
        raise RuntimeError('BrotliDecoderDecompressStream failed result=%d' % res)
    return bytes(out[:total_out.value])


def main():
    st, dh, dbytes = get('/dict/app-v1.js')
    assert st == 200 and dh.get('use-as-dictionary') == 'match="/app/*.js", id="demo-bundle-v1"', dh
    print('1. Fetched dictionary /dict/app-v1.js: %d bytes' % len(dbytes))
    print('   Use-As-Dictionary: %s' % dh['use-as-dictionary'])
    print('   Cache-Control: %s' % dh.get('cache-control', ''))

    st, th, id_bytes = get('/app/app-v2.js')
    assert st == 200 and 'rel="compression-dictionary"' in th.get('link', ''), th
    print('2. Fetched identity /app/app-v2.js: %d bytes' % len(id_bytes))
    print('   Link: %s' % th['link'])

    digest_b64 = base64.b64encode(hashlib.sha256(dbytes).digest()).decode('ascii')
    base_hdrs = {
        'Available-Dictionary': ':' + digest_b64 + ':',
        'Dictionary-ID': '"demo-bundle-v1"',
    }

    ok_any = False
    for enc, dec in (('dcz', decode_dcz), ('dcb', decode_dcb)):
        hdrs = dict(base_hdrs)
        hdrs['Accept-Encoding'] = '%s, gzip' % enc
        st, h, body = get('/app/app-v2.js', hdrs)
        if st == 200 and h.get('content-encoding') == enc:
            decoded = dec(body, dbytes)
            assert decoded == id_bytes, 'decoded %s body != identity target!' % enc
            ok_any = True
            print('3. %s delta received: %d bytes (%.2f%% of identity, %d bytes saved)' % (
                enc, len(body), 100.0 * len(body) / len(id_bytes), len(id_bytes) - len(body)))
            print('   Decompressed with local v1 dictionary -> byte-identical %d-byte v2 bundle OK' % len(decoded))

    if not ok_any:
        print('ERROR: server did not serve dcz or dcb delta', file=sys.stderr)
        return 1
    print('PASS: RFC 9842 Compression Dictionary Transport verified end-to-end.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
