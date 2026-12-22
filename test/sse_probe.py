#!/usr/bin/env python3
"""SSE passthrough probe: verifies the C proxy streams text/event-stream live,
strips chunked framing and closes the client connection at backend EOF.

Prints one "PASS <name>" line per check; exits non-zero on the first failure.
Usage: sse_probe.py [host] [port]
"""
import os
import socket
import ssl
import sys
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18080
PATH = "/sse/events"
# MF_TLS=1 runs the same probe through a TLS listener (self-signed test cert).
TLS = os.environ.get("MF_TLS") == "1"
SNI = os.environ.get("MF_SNI", HOST)


def main():
    sock = socket.create_connection((HOST, PORT), timeout=5)
    if TLS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        sock = ctx.wrap_socket(sock, server_hostname=SNI)
    sock.settimeout(5)
    sock.sendall(
        f"GET {PATH} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\nAccept: text/event-stream\r\n"
        f"Connection: close\r\n\r\n".encode()
    )
    buf = b""
    first_tick_at = None
    last_tick_at = None
    eof_at = None
    start = time.monotonic()
    while True:
        try:
            data = sock.recv(4096)
        except socket.timeout:
            raise SystemExit("FAIL timed out reading SSE stream")
        if not data:
            eof_at = time.monotonic()
            break
        buf += data
        now = time.monotonic()
        if first_tick_at is None and b'data: {"i":1}' in buf:
            first_tick_at = now
        if last_tick_at is None and b'data: {"i":5}' in buf:
            last_tick_at = now
    sock.close()

    if b"\r\n\r\n" not in buf:
        raise SystemExit("FAIL no complete HTTP head received")
    head_raw, body = buf.split(b"\r\n\r\n", 1)
    lines = head_raw.decode("latin1").split("\r\n")
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers[k.strip().lower()] = v.strip()

    def check(cond, name, detail=""):
        if not cond:
            raise SystemExit(f"FAIL {name}" + (f" ({detail})" if detail else ""))
        print("PASS " + name, flush=True)

    check(lines[0] == "HTTP/1.1 200 OK", "status 200 for event-stream")
    check(headers.get("content-type", "").lower().startswith("text/event-stream"),
          "Content-Type text/event-stream preserved", headers.get("content-type", ""))
    check(headers.get("cache-control", "").lower() == "no-cache",
          "Cache-Control header preserved", headers.get("cache-control", ""))
    check(headers.get("connection", "").lower() == "close",
          "streaming response ends with Connection: close", headers.get("connection", ""))
    check("transfer-encoding" not in headers,
          "chunked Transfer-Encoding stripped from client head",
          str(headers.get("transfer-encoding")))
    check("content-length" not in headers,
          "no Content-Length on streamed SSE response")

    text = body.decode("latin1")
    check(text.startswith("retry: 250\n\n"), "retry directive arrives first")
    check(text.count("event: tick\n") == 5 and 'data: {"i":5}' in text,
          "all 5 tick events arrive as raw SSE frames")
    check("\r\n0\r\n\r\n" not in text and "\r\n5\r\n" not in text,
          "chunk-size lines de-chunked away")
    check(first_tick_at is not None and last_tick_at is not None
          and eof_at is not None and last_tick_at - first_tick_at > 0.18,
          "events delivered live before backend finished",
          f"first->last {None if not (first_tick_at and last_tick_at) else round(last_tick_at - first_tick_at, 3)}s")
    check(len(text) >= 140, "stream body byte count looks complete", str(len(text)))


if __name__ == "__main__":
    main()
