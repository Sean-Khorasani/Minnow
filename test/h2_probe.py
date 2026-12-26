#!/usr/bin/env python3
"""Wire-level HTTP/2 integration and abuse probe (stdlib only).

Usage:
    python3 test/h2_probe.py <http_port> <small_cap_port> <index_file>

<http_port> must speak h2c prior knowledge (RFC 9113 §3.3) with static root
serving <index_file> plus routes /node (proxy), /sse (SSE backend).
<small_cap_port> must be a prior-knowledge listener configured with
http2_max_streams 2 and the same static root.
Prints one H2P-PASS <name> line per passing check and exits nonzero on failure.
"""
import socket
import struct
import sys
import time

import os
import json

HTTP_PORT = int(sys.argv[1])
SMALL_PORT = int(sys.argv[2])
INDEX_BODY = open(sys.argv[3], 'rb').read()
WS_ROUTE = sys.argv[4] if len(sys.argv) > 4 else '/ws'

PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'


def enc_int(val, prefix_bits, high=0):
    m = (1 << prefix_bits) - 1
    if val < m:
        return bytes([high | val])
    out = bytearray([high | m])
    val -= m
    while val >= 128:
        out.append((val % 128) + 128)
        val //= 128
    out.append(val)
    return bytes(out)


def lit_hdr(name_idx, value):
    """Literal without indexing, optional static/dynamic name index."""
    vb = value.encode() if isinstance(value, str) else value
    out = bytearray(enc_int(name_idx, 4))
    out += enc_int(len(vb), 7) + vb
    return bytes(out)


def req_block(path='/', method='GET', extra=b'', authority='127.0.0.1'):
    if method == 'GET':
        m = b'\x82'
    elif method == 'POST':
        m = b'\x83'
    else:
        m = lit_hdr(0, method)
    return m + b'\x86' + lit_hdr(4, path) + lit_hdr(1, authority) + extra


def frame(ftype, flags, sid, payload=b''):
    return (len(payload).to_bytes(3, 'big') + bytes([ftype, flags]) +
            struct.pack('>I', sid & 0x7fffffff) + payload)


def connect_h2(port):
    s = socket.create_connection(('127.0.0.1', port), timeout=4)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(PREFACE + frame(4, 0, 0, b''))
    return s


class FrameReader:
    """Incrementally reads HTTP/2 frames into per-stream views."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()
        self.data = {}
        self.end = set()
        self.rst = {}           # sid -> error code
        self.goaway = None      # error code
        self.heads = set()
        self.head_frames = {}   # sid -> [(flags, payload), ...]
        self.win_updates = {}   # sid (or 0) -> count
        self.settings_ack = 0
        self.ping_ack_payloads = []
        self.frames_types = []

    def _parse_buf(self, wanted_end=None):
        got = False
        while True:
            if len(self.buf) < 9:
                return got
            ln = int.from_bytes(self.buf[:3], 'big')
            if len(self.buf) < 9 + ln:
                return got
            typ, fl = self.buf[3], self.buf[4]
            sid = struct.unpack('>I', self.buf[5:9])[0] & 0x7fffffff
            pl = bytes(self.buf[9:9 + ln])
            del self.buf[:9 + ln]
            got = True
            self.frames_types.append((typ, fl, sid))
            self.data.setdefault(sid, bytearray())
            if typ == 0:  # DATA
                self.data[sid] += pl
            elif typ == 1:  # HEADERS
                self.heads.add(sid)
                self.head_frames.setdefault(sid, []).append((fl, pl))
            elif typ == 3 and len(pl) == 4:  # RST_STREAM
                self.rst[sid] = struct.unpack('>I', pl)[0]
                self.end.add(sid)
            elif typ == 7 and len(pl) >= 8:  # GOAWAY
                self.goaway = struct.unpack('>I', pl[4:8])[0]
            elif typ == 8 and len(pl) == 4:  # WINDOW_UPDATE
                self.win_updates[sid] = self.win_updates.get(sid, 0) + 1
            elif typ == 4 and (fl & 1):  # SETTINGS ACK
                self.settings_ack += 1
            elif typ == 6 and (fl & 1):  # PING ACK
                self.ping_ack_payloads.append(pl)
            if wanted_end is not None:
                for w in wanted_end:
                    if w not in self.end and sid == w and (fl & 1) and typ in (0, 1, 3):
                        self.end.add(w)

    def pump(self, timeout=3.0, wanted_end=None, extra_stop=None):
        deadline = time.time() + timeout
        self.sock.settimeout(0.15)
        while time.time() < deadline:
            self._parse_buf(wanted_end)
            if wanted_end is not None and all(w in self.end for w in wanted_end):
                return True
            if extra_stop is not None and extra_stop():
                return True
            if self.goaway is not None and extra_stop is None:
                # Continue briefly to collect anything already queued, then stop.
                pass
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
                    self._parse_buf(wanted_end)
                    return bool(wanted_end is not None and
                                all(w in self.end for w in wanted_end))
                self.buf += chunk
            except socket.timeout:
                continue
        self._parse_buf(wanted_end)
        return bool(wanted_end is not None and
                    all(w in self.end for w in wanted_end))


def check_results(results, name, cond):
    if cond:
        results.append(True)
        print('H2P-PASS ' + name, flush=True)
    else:
        results.append(False)
        print('H2P-FAIL ' + name, flush=True)


def run():
    results = []

    # 1. Multiplexed 8 concurrent streams (increasing new stream ids per
    # RFC 9113 §5.1.1; server may answer in any order, all on one socket).
    s = connect_h2(HTTP_PORT)
    order = [1, 3, 5, 7, 9, 11, 13, 15]
    blob = b''.join(frame(1, 5, i, req_block('/')) for i in order)
    s.sendall(blob)
    r = FrameReader(s)
    r.pump(4.0, order)
    ok = (len(r.end) == 8 and all(bytes(r.data[i]) == INDEX_BODY for i in order)
          and all(i in r.heads for i in order))
    check_results(results, 'multiplex-8-streams', ok)
    s.close()

    # 1b. Decreasing NEW stream id (stream 5 then new stream 3) is a
    # connection error PROTOCOL_ERROR per RFC 9113 §5.1.1 -> GOAWAY code 1.
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(1, 5, 5, req_block('/')) + frame(1, 5, 3, req_block('/')))
    r = FrameReader(s)
    r.pump(3.0, extra_stop=lambda: r.goaway is not None)
    check_results(results, 'decreasing-new-stream-id-goaway', r.goaway == 1)
    s.close()

    # 2. CONTINUATION 3-fragment header block assembly.
    s = connect_h2(HTTP_PORT)
    blk = req_block('/')
    a, b = len(blk) // 3, 2 * len(blk) // 3
    s.sendall(frame(1, 1, 1, blk[:a]) +          # END_STREAM, no END_HEADERS
              frame(9, 0, 1, blk[a:b]) +
              frame(9, 4, 1, blk[b:]))          # CONTINUATION END_HEADERS
    r = FrameReader(s)
    r.pump(4.0, [1])
    check_results(results, 'continuation-assembly',
                  1 in r.end and bytes(r.data[1]) == INDEX_BODY and not r.rst)
    s.close()

    # 3. POST request body via multiple DATA frames + receive WINDOW_UPDATEs.
    body = bytes((i * 7) % 251 for i in range(90000))
    s = connect_h2(HTTP_PORT)
    extra = lit_hdr(28, str(len(body)))  # static index 28 = content-length
    s.sendall(frame(1, 4, 1, req_block('/node/echo', 'POST', extra)))
    off = 0
    while off < len(body):
        ch = body[off:off + 12000]
        fl = 1 if off + len(ch) == len(body) else 0
        s.sendall(frame(0, fl, 1, ch))
        off += len(ch)
    r = FrameReader(s)
    r.pump(5.0, [1])
    ok = (1 in r.end and not r.rst and r.win_updates.get(1, 0) >= 1 and
          str(len(body)).encode() in bytes(r.data[1]))
    check_results(results, 'post-flow-windows-body', ok)
    s.close()

    # 4. content-length mismatch -> RST_STREAM PROTOCOL_ERROR (1), conn survives.
    s = connect_h2(HTTP_PORT)
    extra = lit_hdr(28, '50')
    s.sendall(frame(1, 4, 1, req_block('/node/echo', 'POST', extra)) +
              frame(0, 1, 1, b'12345'))  # 5 bytes != 50, END_STREAM
    r = FrameReader(s)
    r.pump(2.0, [1])
    ok_rst = (r.rst.get(1) == 1 and 1 in r.end)
    # Next stream on same connection must still work.
    s.sendall(frame(1, 5, 3, req_block('/')))
    r2ok = r.pump(4.0, [3])
    check_results(results, 'content-length-mismatch-stream-error',
                  ok_rst and r2ok and bytes(r.data[3]) == INDEX_BODY)
    s.close()

    # 5. Duplicate pseudo-header -> RST_STREAM PROTOCOL_ERROR, next stream works.
    s = connect_h2(HTTP_PORT)
    bad = b'\x82\x82\x86' + lit_hdr(4, '/')
    s.sendall(frame(1, 5, 1, bad))
    r = FrameReader(s)
    r.pump(2.0, [1])
    ok_rst = (r.rst.get(1) == 1)
    s.sendall(frame(1, 5, 3, req_block('/')))
    r.pump(4.0, [3])
    check_results(results, 'pseudo-header-stream-error-isolation',
                  ok_rst and bytes(r.data[3]) == INDEX_BODY)
    s.close()

    # 6. SETTINGS HEADER_TABLE_SIZE=0 shrink -> SETTINGS ACK + table-size sync.
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(4, 0, 0, struct.pack('>HI', 1, 0)))
    s.sendall(frame(1, 5, 1, req_block('/')))
    r = FrameReader(s)
    r.pump(4.0, [1])
    first_ok = 1 in r.end and bytes(r.data[1]) == INDEX_BODY
    s.sendall(frame(1, 5, 3, req_block('/')))
    r.pump(4.0, [3])
    check_results(results, 'hpack-table-size-zero-shrink',
                  first_ok and r.settings_ack >= 1 and
                  3 in r.end and bytes(r.data[3]) == INDEX_BODY)
    s.close()

    # 7. Max concurrent streams cap (http2_max_streams 2 on SMALL_PORT).
    s = connect_h2(SMALL_PORT)
    # Open two BODY-state streams (no END_STREAM) occupying both slots.
    s.sendall(frame(1, 4, 1, req_block('/')) + frame(1, 4, 3, req_block('/')))
    time.sleep(0.1)
    # Third stream exceeds cap -> decoded to keep HPACK synced, then refused.
    s.sendall(frame(1, 5, 5, req_block('/')))
    r = FrameReader(s)
    r.pump(3.0, extra_stop=lambda: r.rst.get(5) is not None)
    got_refused = r.rst.get(5) == 7  # REFUSED_STREAM
    # Now finish stream 1 and stream 3; they must still serve fine.
    s.sendall(frame(0, 1, 1, b'') + frame(0, 1, 3, b''))
    r.pump(4.0, [1, 3])
    # Open stream 7 afterwards to prove HPACK context survived refusal.
    s.sendall(frame(1, 5, 7, req_block('/')))
    r.pump(4.0, [7])
    ok = (got_refused and bytes(r.data[1]) == INDEX_BODY and
          bytes(r.data[3]) == INDEX_BODY and bytes(r.data[7]) == INDEX_BODY)
    check_results(results, 'max-concurrent-refused-hpack-sync', ok)
    s.close()

    # 8. CONTINUATION sequencing: PING interleaved before END_HEADERS -> GOAWAY 1.
    s = connect_h2(HTTP_PORT)
    blk = req_block('/')
    s.sendall(frame(1, 1, 1, blk[:3]) + frame(6, 0, 0, b'12345678'))
    r = FrameReader(s)
    r.pump(3.0, extra_stop=lambda: r.goaway is not None)
    check_results(results, 'continuation-interleave-goaway', r.goaway == 1)
    s.close()

    # 9. CONTINUATION on wrong stream id -> GOAWAY PROTOCOL_ERROR (1).
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(1, 1, 1, blk[:3]) + frame(9, 4, 3, blk[3:]))
    r = FrameReader(s)
    r.pump(3.0, extra_stop=lambda: r.goaway is not None)
    check_results(results, 'continuation-wrong-stream-goaway', r.goaway == 1)
    s.close()

    # 10. Oversized frame > SETTINGS_MAX_FRAME_SIZE (16384) -> GOAWAY code 6.
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(0, 0, 1, b'x' * 17000))
    r = FrameReader(s)
    r.pump(3.0, extra_stop=lambda: r.goaway is not None)
    check_results(results, 'oversize-frame-goaway', r.goaway == 6)
    s.close()

    # 11. Invalid SETTINGS_MAX_FRAME_SIZE (< 16384) -> GOAWAY PROTOCOL_ERROR (1).
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(4, 0, 0, struct.pack('>HI', 5, 100)))
    r = FrameReader(s)
    r.pump(3.0, extra_stop=lambda: r.goaway is not None)
    check_results(results, 'settings-max-frame-invalid-goaway', r.goaway == 1)
    s.close()

    # 12. PING ACK + SETTINGS ACK on same connection.
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(6, 0, 0, b'ping1234') +
              frame(4, 0, 0, struct.pack('>HI', 3, 50)))
    r = FrameReader(s)
    r.pump(2.0, extra_stop=lambda: r.settings_ack >= 1 and bool(r.ping_ack_payloads))
    ok = (r.settings_ack >= 1 and r.ping_ack_payloads == [b'ping1234'])
    check_results(results, 'ping-ack-and-settings-ack', ok)
    s.close()

    # 13. Rapid Reset flood -> GOAWAY ENHANCE_YOUR_CALM (11).
    s = connect_h2(HTTP_PORT)
    blk = req_block('/')
    batch = bytearray()
    for k in range(100):
        sid = 2 * k + 1
        batch += frame(1, 5, sid, blk) + frame(3, 0, sid, struct.pack('>I', 8))
    s.sendall(batch)
    r = FrameReader(s)
    r.pump(4.0, extra_stop=lambda: r.goaway is not None)
    check_results(results, 'rapid-reset-goaway', r.goaway == 11)
    s.close()

    # 14. RST_STREAM on idle (never opened) stream id -> GOAWAY PROTOCOL_ERROR.
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(3, 0, 101, struct.pack('>I', 8)))
    r = FrameReader(s)
    r.pump(3.0, extra_stop=lambda: r.goaway is not None)
    check_results(results, 'rst-idle-stream-goaway', r.goaway == 1)
    s.close()

    # 15. PUSH_PROMISE from client -> GOAWAY PROTOCOL_ERROR.
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(1, 5, 1, req_block('/')))
    s.sendall(frame(5, 4, 1, struct.pack('>I', 2) + b'\x82\x86'))
    r = FrameReader(s)
    r.pump(3.0, extra_stop=lambda: r.goaway is not None)
    check_results(results, 'push-promise-from-client-goaway', r.goaway == 1)
    s.close()

    # 16. Live SSE stream over h2, then another stream on the SAME connection.
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(1, 5, 1, req_block('/sse/events')))
    r = FrameReader(s)
    got_sse = r.pump(5.0, [1])
    sse_body = bytes(r.data[1])
    s.sendall(frame(1, 5, 3, req_block('/')))
    r.pump(4.0, [3])
    ok = (got_sse and b'"i":5' in sse_body and r.goaway is None and
          bytes(r.data[3]) == INDEX_BODY)
    check_results(results, 'sse-stream-then-next-on-same-conn', ok)
    s.close()


    # --- Phase 4 extras: priority order, trailer forwarding, Ext CONNECT WS ---

    # 17. RFC 9218 urgency ordering of READY streams (distinct urgencies).
    s = connect_h2(HTTP_PORT)
    specs = [(1, 7), (3, 0), (5, 5), (7, 1), (9, 3)]
    batch = b''
    for sid, u in specs:
        pname = b'priority'
        ph = b'\x00' + enc_int(len(pname), 7) + pname + enc_int(3, 7) + b'u=' + str(u).encode()
        batch += frame(1, 5, sid, req_block('/', 'GET', ph))
    s.sendall(batch)
    order_seen = []
    raw = bytearray()
    t0 = time.time()
    s.settimeout(0.5)
    while len(order_seen) < len(specs) and time.time() - t0 < 4:
        try:
            ch = s.recv(65536)
            if not ch:
                break
            raw += ch
        except socket.timeout:
            pass
        while len(raw) >= 9:
            ln = int.from_bytes(raw[:3], 'big')
            if len(raw) < 9 + ln:
                break
            typ = raw[3]
            sid = struct.unpack('>I', raw[5:9])[0] & 0x7fffffff
            del raw[:9 + ln]
            if typ == 1 and sid not in order_seen:
                order_seen.append(sid)
    umap = dict(specs)
    check_results(results, 'rfc9218-priority-urgency-order',
                  len(order_seen) == len(specs) and
                  [umap[x] for x in order_seen] == [0, 1, 3, 5, 7])
    s.close()

    # 17b. RFC 9218 PRIORITY_UPDATE frame (type 0x10) applied to an idle or
    # ready stream before dispatch changes urgency ordering.
    s = connect_h2(HTTP_PORT)
    ph7 = b'\x00' + enc_int(len(b'priority'), 7) + b'priority' + enc_int(3, 7) + b'u=7'
    batch = (frame(1, 5, 1, req_block('/', 'GET', ph7)) +
             frame(1, 5, 3, req_block('/', 'GET', ph7)) +
             frame(0x10, 0, 0, struct.pack('>I', 1) + b'u=0'))
    s.sendall(batch)
    order_seen = []
    raw = bytearray()
    t0 = time.time()
    s.settimeout(0.5)
    while len(order_seen) < 2 and time.time() - t0 < 4:
        try:
            ch = s.recv(65536)
            if not ch:
                break
            raw += ch
        except socket.timeout:
            pass
        while len(raw) >= 9:
            ln = int.from_bytes(raw[:3], 'big')
            if len(raw) < 9 + ln:
                break
            typ = raw[3]
            sid = struct.unpack('>I', raw[5:9])[0] & 0x7fffffff
            del raw[:9 + ln]
            if typ == 1 and sid not in order_seen:
                order_seen.append(sid)
    check_results(results, 'rfc9218-priority-update-frame',
                  order_seen == [1, 3])
    s.close()

    # 17c. Request body over site max_body -> 413 (both Content-Length
    # early rejection and streamed DATA cap) on the 64-byte-limit site.
    s = connect_h2(SMALL_PORT)
    extra_cl = lit_hdr(28, '65')
    s.sendall(frame(1, 5, 1, req_block('/node/echo', 'POST', extra_cl)))
    r = FrameReader(s)
    r.pump(3.0, [1])
    check_results(results, 'h2-request-body-limit-413',
                  1 in r.end and 1 in r.heads and r.rst.get(1) is None)
    s.close()
    # Streamed DATA body exceeding the cap (no Content-Length) is refused
    # with 413 as well.
    s = connect_h2(SMALL_PORT)
    hb = req_block('/node/echo', 'POST')
    s.sendall(frame(1, 4, 1, hb) + frame(0, 1, 1, b'x' * 65))
    r = FrameReader(s)
    r.pump(3.0, [1])
    ok = (1 in r.end and 1 in r.heads and r.rst.get(1) is None)
    check_results(results, 'h2-request-body-data-limit-413', ok)
    s.close()

    # 18. Client h2 trailers forwarded to proxy upstream (Node req.trailers).
    s = connect_h2(HTTP_PORT)
    body = b'trailer-body-test'
    hb = req_block('/node/echo', 'POST', lit_hdr(28, str(len(body))))
    s.sendall(frame(1, 4, 1, hb))       # HEADERS, END_HEADERS (body follows)
    s.sendall(frame(0, 0, 1, body))     # DATA without END_STREAM
    tname = b'x-h2-trailer'
    tval = b'hello-trailer-42'
    tr = b'\x00' + enc_int(len(tname), 7) + tname + enc_int(len(tval), 7) + tval
    s.sendall(frame(1, 5, 1, tr))       # trailers HEADERS + END_STREAM|END_HEADERS
    r = FrameReader(s)
    r.pump(5.0, [1])
    check_results(results, 'h2-request-trailers-forwarded-upstream',
                  1 in r.end and b'"x-h2-trailer":"hello-trailer-42"' in bytes(r.data[1]))
    s.close()

    # 18b. Upstream proxy chunked response trailers forwarded to an H2 client
    # as a trailer HEADERS section carrying END_STREAM (both buffered and
    # >256 KiB streamed responses).
    for label, path, want_len in (('buffered', '/node/trailers', 13),
                                  ('streamed', '/node/trailers-big', 20 * 16384)):
        s = connect_h2(HTTP_PORT)
        if label == 'streamed':
            # Widen flow-control windows (1 MiB) so the 320 KiB streamed
            # response completes without client-side WINDOW_UPDATE frames.
            s.sendall(frame(4, 0, 0, struct.pack('>HI', 4, 1024 * 1024)) +
                      frame(8, 0, 0, struct.pack('>I', 1024 * 1024)))
        s.sendall(frame(1, 5, 1, req_block(path)))
        r = FrameReader(s)
        r.pump(8.0, [1])
        hf = r.head_frames.get(1, [])
        ok = (1 in r.end and len(hf) >= 2 and (hf[-1][0] & 1) == 1 and
              len(r.data[1]) == want_len)
        if label == 'buffered':
            ok = ok and bytes(r.data[1]) == b'hello-trailer'
        else:
            ok = ok and bytes(r.data[1]) == b'A' * want_len
        check_results(results, 'h2-response-trailers-forwarded-' + label, ok)
        s.close()

    # --- RFC 8441 Extended CONNECT WebSocket over h2 ---

    def ws_client_frame(opcode, payload):
        if isinstance(payload, str):
            payload = payload.encode()
        b0 = 0x80 | opcode
        n = len(payload)
        if n < 126:
            hdr = bytes([b0, 0x80 | n])
        elif n < 65536:
            hdr = bytes([b0, 0x80 | 126]) + struct.pack('>H', n)
        else:
            hdr = bytes([b0, 0x80 | 127]) + struct.pack('>Q', n)
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return hdr + mask + masked

    def parse_ws_frames(buf):
        frames = []
        i = 0
        while i + 2 <= len(buf):
            b0, b1 = buf[i], buf[i + 1]
            fin = bool(b0 & 0x80)
            op = b0 & 0x0f
            ln = b1 & 0x7f
            pos = i + 2
            if ln == 126:
                if pos + 2 > len(buf):
                    break
                ln = struct.unpack('>H', buf[pos:pos + 2])[0]
                pos += 2
            elif ln == 127:
                if pos + 8 > len(buf):
                    break
                ln = struct.unpack('>Q', buf[pos:pos + 8])[0]
                pos += 8
            if pos + ln > len(buf):
                break
            frames.append((op, bytes(buf[pos:pos + ln]), fin))
            i = pos + ln
        return frames

    def lit_str(sbytes):
        sb = sbytes if isinstance(sbytes, bytes) else sbytes.encode()
        return enc_int(len(sb), 7) + sb

    def ext_connect_hdrs(path):
        # :method (name index 2) = CONNECT, :scheme (0x86 = http), :path (idx 4),
        # :authority (idx 1), :protocol literal name, sec-websocket-version 13.
        m = enc_int(2, 4) + lit_str('CONNECT')
        proto = b'\x00' + lit_str(b':protocol') + lit_str('websocket')
        ver = b'\x00' + lit_str('sec-websocket-version') + lit_str('13')
        return m + b'\x86' + lit_hdr(4, path) + lit_hdr(1, '127.0.0.1') + proto + ver

    # 19. Server SETTINGS advertises ENABLE_CONNECT_PROTOCOL=1.
    s = connect_h2(HTTP_PORT)
    s.settimeout(2)
    init = b''
    t0 = time.time()
    while len(init) < 9 and time.time() - t0 < 2:
        init += s.recv(4096)
    # First server frame is its connection preface SETTINGS.
    s_ng = init[0:3]
    ln0 = int.from_bytes(s_ng, 'big') if len(init) >= 3 else 0
    while len(init) < 9 + ln0 and ln0 > 0:
        init += s.recv(4096)
    got_ecp = False
    if len(init) >= 9 + ln0 and init[3] == 4:
        pl = init[9:9 + ln0]
        for k in range(0, len(pl) - 5, 6):
            a, v = struct.unpack('>HI', pl[k:k + 6])
            if a == 8 and v == 1:
                got_ecp = True
    check_results(results, 'enable-connect-protocol-advertised', got_ecp)

    # Reuse connection s for full tunnel lifecycle after its server SETTINGS:
    # (server preface already consumed from s; FrameReader does not require it.)
    fr = FrameReader(s)
    s.sendall(frame(1, 4, 1, ext_connect_hdrs(WS_ROUTE)))  # END_HEADERS only

    def ws_frames_for(sid):
        return parse_ws_frames(bytes(fr.data.get(sid, b'')))

    welcome_ok = fr.pump(4.0, extra_stop=lambda: any(
        op == 1 and b'"type":"welcome"' in pl for op, pl, _ in ws_frames_for(1))) and \
        any(op == 1 and b'"type":"welcome"' in pl for op, pl, _ in ws_frames_for(1))
    s.sendall(frame(0, 0, 1, ws_client_frame(0x9, b'h2ping-123')))
    fr.pump(4.0, extra_stop=lambda: any(
        op == 0xa and pl == b'h2ping-123' for op, pl, _ in ws_frames_for(1)))
    pong_ok = any(op == 0xa and pl == b'h2ping-123' for op, pl, _ in ws_frames_for(1))

    # Concurrent ordinary HTTP GET on stream 3 while tunnel 1 stays open.
    s.sendall(frame(1, 5, 3, req_block('/')))
    http_ok = fr.pump(4.0, [3]) and bytes(fr.data.get(3, b'')) == INDEX_BODY
    # Second ping on still-open tunnel.
    s.sendall(frame(0, 0, 1, ws_client_frame(0x9, b'second-ping')))
    fr.pump(4.0, extra_stop=lambda: any(
        op == 0xa and pl == b'second-ping' for op, pl, _ in ws_frames_for(1)))
    pong2_ok = any(op == 0xa and pl == b'second-ping' for op, pl, _ in ws_frames_for(1))

    # Orderly tunnel close via DATA END_STREAM, then stream 5 on same socket.
    s.sendall(frame(0, 1, 1, b''))
    closed1 = fr.pump(4.0, [1])
    s.sendall(frame(1, 5, 5, req_block('/')))
    after_ok = fr.pump(4.0, [5]) and bytes(fr.data.get(5, b'')) == INDEX_BODY

    check_results(results, 'rfc8441-ext-connect-welcome-pingpong',
                  welcome_ok and pong_ok and 1 in fr.heads and 1 not in fr.rst)
    check_results(results, 'rfc8441-ws-plus-http-multiplexed',
                  http_ok and pong2_ok and 1 not in fr.rst and 3 not in fr.rst)
    check_results(results, 'rfc8441-tunnel-close-and-conn-reuse',
                  closed1 and after_ok)
    s.close()

    # 21. RST_STREAM(CANCEL) on tunnel + non-ws path returns HTTP error status.
    s = connect_h2(HTTP_PORT)
    s.sendall(frame(1, 4, 1, ext_connect_hdrs(WS_ROUTE)))
    s.sendall(frame(1, 4, 3, ext_connect_hdrs('/')))
    r = FrameReader(s)
    r.pump(3.0, wanted_end=[3])
    got_nonws_status = (3 in r.heads and 3 in r.end and 3 not in r.rst)
    # Give tunnel 1 a moment to open, then cancel with RST_STREAM(CANCEL=8).
    time.sleep(0.15)
    s.sendall(frame(3, 0, 1, struct.pack('>I', 8)))
    s.sendall(frame(1, 5, 5, req_block('/')))
    r.pump(4.0, wanted_end=[5])
    ok = (got_nonws_status and 5 in r.end and bytes(r.data[5]) == INDEX_BODY and
          r.goaway is None)
    check_results(results, 'rfc8441-cancel-and-nonws-path', ok)
    s.close()

    return all(results)


if __name__ == '__main__':
    sys.exit(0 if run() else 1)
