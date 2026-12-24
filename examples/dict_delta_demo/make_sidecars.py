#!/usr/bin/env python3
"""Generate RFC 9842 Compression Dictionary Transport sidecars offline.

Usage:
    python3 make_sidecars.py <dictionary_file> <target_file> [out_target_path]

Writes <target_file>.dcz (40-byte RFC 9842 skippable header + Zstandard raw-
dictionary frame, per RFC 9842 Section 5) and, when libbrotlienc is available,
<target_file>.dcb (36-byte \\xffDCB magic+hash header + Shared Brotli prefix-
dictionary stream, per RFC 9842 Section 4).

The server serves these sidecar files verbatim (zero runtime compression
library dependency) only when the client's Available-Dictionary SHA-256 hash
matches the embedded hash. Neither Minnow nor this script is linked into
`webserver`; ctypes calls into system libzstd/libbrotli only run offline here.

Also prints zstd --patch-from CLI equivalent for dcz streams if preferred.
"""
import ctypes
import hashlib
import os
import sys

DCB_MAGIC = bytes([0xff, 0x44, 0x43, 0x42])
DCZ_MAGIC = bytes([0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00])


def make_dcz(dict_bytes, target_bytes, level=19):
    zs = ctypes.CDLL('libzstd.so.1')
    zs.ZSTD_createCCtx.restype = ctypes.c_void_p
    zs.ZSTD_freeCCtx.argtypes = [ctypes.c_void_p]
    zs.ZSTD_compress_usingDict.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    zs.ZSTD_compress_usingDict.restype = ctypes.c_size_t
    zs.ZSTD_isError.argtypes = [ctypes.c_size_t]
    zs.ZSTD_isError.restype = ctypes.c_uint

    cap = len(target_bytes) * 2 + 65536
    out = (ctypes.c_ubyte * cap)()
    cctx = zs.ZSTD_createCCtx()
    if not cctx:
        raise RuntimeError('ZSTD_createCCtx failed')
    n = zs.ZSTD_compress_usingDict(cctx, out, cap, target_bytes,
                                   len(target_bytes), dict_bytes,
                                   len(dict_bytes), level)
    zs.ZSTD_freeCCtx(cctx)
    if zs.ZSTD_isError(n):
        raise RuntimeError('ZSTD_compress_usingDict failed')
    hdr = DCZ_MAGIC + hashlib.sha256(dict_bytes).digest()
    return hdr + bytes(out[:n])


def make_dcb(dict_bytes, target_bytes, quality=10, lgwin=24):
    """lgwin <= 24 keeps window <= 16 MiB as required by RFC 9842 Section 4."""
    be = ctypes.CDLL('libbrotlienc.so.1')
    be.BrotliEncoderCreateInstance.argtypes = [ctypes.c_void_p] * 3
    be.BrotliEncoderCreateInstance.restype = ctypes.c_void_p
    be.BrotliEncoderDestroyInstance.argtypes = [ctypes.c_void_p]
    be.BrotliEncoderSetParameter.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
    be.BrotliEncoderSetParameter.restype = ctypes.c_int
    be.BrotliEncoderPrepareDictionary.argtypes = [
        ctypes.c_int, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    be.BrotliEncoderPrepareDictionary.restype = ctypes.c_void_p
    be.BrotliEncoderAttachPreparedDictionary.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p]
    be.BrotliEncoderAttachPreparedDictionary.restype = ctypes.c_int
    be.BrotliEncoderDestroyPreparedDictionary.argtypes = [ctypes.c_void_p]
    be.BrotliEncoderCompressStream.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
    be.BrotliEncoderCompressStream.restype = ctypes.c_int

    st = be.BrotliEncoderCreateInstance(None, None, None)
    if not st:
        raise RuntimeError('BrotliEncoderCreateInstance failed')
    be.BrotliEncoderSetParameter(st, 1, quality)  # BROTLI_PARAM_QUALITY
    be.BrotliEncoderSetParameter(st, 2, lgwin)    # BROTLI_PARAM_LGWIN (<= 24)
    pd = be.BrotliEncoderPrepareDictionary(0, len(dict_bytes), dict_bytes,
                                           quality, None, None, None)
    if not pd:
        be.BrotliEncoderDestroyInstance(st)
        raise RuntimeError('BrotliEncoderPrepareDictionary failed')
    attached = be.BrotliEncoderAttachPreparedDictionary(st, pd) == 1
    out = (ctypes.c_ubyte * (len(target_bytes) * 2 + 65536))()
    avail_out = ctypes.c_size_t(len(out))
    next_out = ctypes.c_void_p(ctypes.addressof(out))
    total_out = ctypes.c_size_t(0)
    inb = ctypes.create_string_buffer(target_bytes)
    avail_in = ctypes.c_size_t(len(target_bytes))
    next_in = ctypes.c_void_p(ctypes.addressof(inb))
    ok = attached and be.BrotliEncoderCompressStream(
        st, 2, ctypes.byref(avail_in), ctypes.byref(next_in),
        ctypes.byref(avail_out), ctypes.byref(next_out),
        ctypes.byref(total_out)) == 1
    be.BrotliEncoderDestroyPreparedDictionary(pd)
    be.BrotliEncoderDestroyInstance(st)
    if not ok:
        raise RuntimeError('Shared Brotli dictionary compression failed')
    hdr = DCB_MAGIC + hashlib.sha256(dict_bytes).digest()
    return hdr + bytes(out[:total_out.value])


def main():
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    dict_path, target_path = sys.argv[1], sys.argv[2]
    out_target = sys.argv[3] if len(sys.argv) > 3 else target_path
    with open(dict_path, 'rb') as f:
        dbytes = f.read()
    with open(target_path, 'rb') as f:
        tbytes = f.read()
    wrote = []
    try:
        dcz = make_dcz(dbytes, tbytes)
        with open(out_target + '.dcz', 'wb') as f:
            f.write(dcz)
        wrote.append((out_target + '.dcz', len(dcz)))
    except Exception as e:
        print('warning: could not write .dcz (libzstd.so.1 needed): %s' % e,
              file=sys.stderr)
    try:
        dcb = make_dcb(dbytes, tbytes)
        with open(out_target + '.dcb', 'wb') as f:
            f.write(dcb)
        wrote.append((out_target + '.dcb', len(dcb)))
    except Exception as e:
        print('note: skipped .dcb (libbrotlienc.so.1 not available): %s' % e,
              file=sys.stderr)

    for path, sz in wrote:
        print('wrote %s (%d bytes vs target %d bytes, %.1f%%)'
              % (path, sz, len(tbytes), 100.0 * sz / max(1, len(tbytes))))
    return 0 if wrote else 1


if __name__ == '__main__':
    sys.exit(main())
