#!/usr/bin/env python3
"""End-to-end WebSocket probe through Minnow's ws tunnel.

Performs real RFC 6455 handshakes and masked client framing over raw TCP:
upgrade validation, welcome, broadcast messages, reactions, fragmented
messages, ping/pong, multiple clients in one room and setname/rename.
Prints "PASS <name>" per check; exits non-zero on failure.
Usage: ws_probe.py [host] [port] [route]
"""
import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18080
ROUTE = sys.argv[3] if len(sys.argv) > 3 else "/ws"
# MF_TLS=1 runs the same probe through a TLS listener (self-signed test cert);
# MF_SNI optionally sets the SNI server name (defaults to HOST).
TLS = os.environ.get("MF_TLS") == "1"
SNI = os.environ.get("MF_SNI", HOST)


def connect_tcp(host, port, timeout=4):
    sock = socket.create_connection((host, port), timeout=timeout)
    if TLS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        sock = ctx.wrap_socket(sock, server_hostname=SNI)
    return sock
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ok(name):
    print("PASS " + name, flush=True)


def ensure(cond, msg):
    if not cond:
        raise SystemExit("FAIL " + msg)


class WS:
    def __init__(self, target):
        self.sock = connect_tcp(HOST, PORT)
        self.sock.settimeout(4)
        self.buf = b""
        self.key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {target} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n"
            "Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
            f"Sec-WebSocket-Key: {self.key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        while b"\r\n\r\n" not in self.buf:
            d = self.sock.recv(4096)
            if not d:
                raise SystemExit("FAIL EOF during WebSocket handshake")
            self.buf += d
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin1").split("\r\n")
        ensure(lines[0].startswith("HTTP/1.1 101 "), f"handshake status {lines[0]!r}")
        self.headers = {}
        for ln in lines[1:]:
            k, _, v = ln.partition(":")
            self.headers[k.strip().lower()] = v.strip()
        expect = base64.b64encode(
            hashlib.sha1((self.key + GUID).encode()).digest()
        ).decode()
        ensure(self.headers.get("sec-websocket-accept") == expect, "bad Sec-WebSocket-Accept")
        ensure(self.headers.get("upgrade", "").lower() == "websocket", "no Upgrade: websocket")
        ensure("upgrade" in self.headers.get("connection", "").lower(), "no Connection: Upgrade")

    def send_frame(self, opcode, payload, fin=True):
        if isinstance(payload, str):
            payload = payload.encode()
        b0 = (0x80 if fin else 0) | opcode
        n = len(payload)
        if n < 126:
            hdr = bytes([b0, 0x80 | n])
        elif n < 65536:
            hdr = bytes([b0, 0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr = bytes([b0, 0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(hdr + mask + masked)

    def send_json(self, obj):
        self.send_frame(0x1, json.dumps(obj))

    def _read_exact(self, n):
        while len(self.buf) < n:
            d = self.sock.recv(65536)
            if not d:
                raise SystemExit("FAIL unexpected EOF from server")
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_frame(self):
        h = self._read_exact(2)
        opcode = h[0] & 0x0F
        masked = h[1] & 0x80
        length = h[1] & 0x7F
        if length == 126:
            length = struct.unpack(">H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", self._read_exact(8))[0]
        ensure(not masked, "server frame must not be masked")
        payload = self._read_exact(length)
        return opcode, payload

    def read_json(self, pred=None, timeout=3.0):
        end = time.monotonic() + timeout
        while True:
            remain = end - time.monotonic()
            if remain <= 0:
                raise SystemExit("FAIL timed out waiting for WebSocket message")
            self.sock.settimeout(remain)
            op, payload = self.read_frame()
            if op == 0x9:
                self.send_frame(0xA, payload)
                continue
            if op == 0xA:
                continue
            if op == 0x8:
                raise SystemExit("FAIL server closed connection unexpectedly")
            if op != 0x1:
                continue
            try:
                msg = json.loads(payload.decode())
            except Exception:
                raise SystemExit(f"FAIL non-JSON text frame {payload[:60]!r}")
            if pred is None or pred(msg):
                return msg

    def close(self):
        try:
            self.send_frame(0x8, struct.pack(">H", 1000))
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def main():
    a = WS(ROUTE + "?room=testroom&name=Tester")
    ok("handshake 101 + Sec-WebSocket-Accept")

    w = a.read_json(lambda m: m.get("type") == "welcome")
    ensure(w.get("you") == "Tester" and w.get("room") == "testroom"
           and "Tester" in w.get("users", []), f"welcome {w}")
    ok("welcome frame room/you/users")

    a.send_json({"type": "msg", "text": "hello ws tunnel"})
    m = a.read_json(lambda m: m.get("type") == "msg" and m.get("text") == "hello ws tunnel")
    ensure(isinstance(m.get("id"), int) and m.get("user") == "Tester"
           and isinstance(m.get("reactions"), dict), f"msg {m}")
    msg_id = m["id"]
    ok("masked text frame -> broadcast msg")

    a.send_json({"type": "react", "id": msg_id, "emoji": "🔥"})
    r = a.read_json(lambda m: m.get("type") == "react" and m.get("id") == msg_id)
    ensure(r.get("emoji") == "🔥" and "Tester" in r.get("users", []), f"react {r}")
    ok("reaction event")

    full = json.dumps({"type": "msg", "text": "fragmented hello"}).encode()
    cut = len(full) // 2
    a.send_frame(0x1, full[:cut], fin=False)
    a.send_frame(0x0, full[cut:], fin=True)
    m2 = a.read_json(lambda m: m.get("type") == "msg" and m.get("text") == "fragmented hello")
    ensure(m2.get("user") == "Tester", f"fragment sender {m2}")
    ok("fragmented frames reassembled")

    a.send_frame(0x9, b"hb-1")
    got_pong = False
    end = time.monotonic() + 2
    while time.monotonic() < end and not got_pong:
        op, payload = a.read_frame()
        if op == 0xA:
            ensure(payload == b"hb-1", f"pong payload {payload!r}")
            got_pong = True
    ensure(got_pong, "no pong received")
    ok("ping/pong control frames")

    b = WS(ROUTE + "?room=testroom&name=Peer")
    wb = b.read_json(lambda m: m.get("type") == "welcome")
    ensure(wb.get("you") == "Peer" and set(wb.get("users", [])) == {"Tester", "Peer"},
           f"second welcome {wb}")
    ensure(any(m.get("text") == "hello ws tunnel" for m in wb.get("history", [])),
           "history missing earlier msg")
    join = a.read_json(lambda m: m.get("type") == "presence" and m.get("event") == "join"
                       and m.get("user") == "Peer")
    ensure(join.get("count") == 2, f"join presence {join}")
    ok("second client welcome/history/presence join")

    b.send_json({"type": "msg", "text": "from B"})
    a.read_json(lambda m: m.get("type") == "msg" and m.get("text") == "from B"
                and m.get("user") == "Peer")
    b.read_json(lambda m: m.get("type") == "msg" and m.get("text") == "from B"
                and m.get("user") == "Peer")
    ok("same-room broadcast reaches both clients")

    a.send_json({"type": "setname", "name": "Tester2"})
    y = a.read_json(lambda m: m.get("type") == "you")
    ensure(y.get("user") == "Tester2", f"you event {y}")
    rn = a.read_json(lambda m: m.get("type") == "rename")
    ensure(rn.get("from") == "Tester" and rn.get("to") == "Tester2"
           and "Tester2" in rn.get("users", []), f"rename {rn}")
    ok("setname -> you + rename broadcast")

    b.close()
    lv = a.read_json(lambda m: m.get("type") == "presence" and m.get("event") == "leave"
                     and m.get("user") == "Peer", timeout=3)
    ensure(lv.get("count") == 1, f"leave presence {lv}")
    ok("disconnect -> presence leave")
    a.close()


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit(f"FAIL {exc}")
