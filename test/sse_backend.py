#!/usr/bin/env python3
"""Minimal streaming SSE backend for integration tests.

Sends a chunked HTTP response with Content-Type: text/event-stream and five
timed tick events, so the test proves the C proxy de-chunks and streams SSE
bytes live instead of buffering the whole response.
Usage: sse_backend.py [host] [port]
"""
import json
import socket
import sys
import threading
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 9005


def handle(conn):
    try:
        conn.settimeout(5)
        req = b""
        while b"\r\n\r\n" not in req and len(req) < 16384:
            chunk = conn.recv(4096)
            if not chunk:
                return
            req += chunk
        line = req.split(b"\r\n", 1)[0].decode("latin1", "replace")
        parts = line.split(" ")
        path = parts[1] if len(parts) >= 2 else "/"
        if path.startswith("/sse/events"):
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/event-stream\r\n"
                b"Cache-Control: no-cache\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
            )
            if "burst=" in path:
                # Fast-streaming mode for disconnect/backpressure tests.
                try:
                    count = int(path.split("burst=", 1)[1].split("&", 1)[0])
                except ValueError:
                    count = 1
                count = max(1, min(count, 2000))
                frames = []
                for i in range(1, count + 1):
                    payload = f'event: burst\ndata: {{"i":{i}}}\n\n'.encode()
                    frames.append(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
                blob = b"".join(frames)
                for off in range(0, len(blob), 4096):
                    conn.sendall(blob[off:off + 4096])
                conn.sendall(b"0\r\n\r\n")
            else:
                events = [b"retry: 250\n\n"] + [
                    f'event: tick\ndata: {{"i":{i}}}\n\n'.encode() for i in range(1, 6)
                ]
                for payload in events:
                    conn.sendall(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
                    time.sleep(0.01 if payload.startswith(b"retry") else 0.08)
                conn.sendall(b"0\r\n\r\n")
        else:
            body = json.dumps({"ok": True}).encode()
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(16)
    print(f"sse test backend on {HOST}:{PORT}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
