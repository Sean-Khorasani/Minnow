#!/usr/bin/env python3
"""Minimal FastCGI responder for exercising the fastcgi route.

Speaks just enough of the FastCGI protocol (record types per the official
spec) to answer any request: reads BEGIN_REQUEST + PARAMS + STDIN, replies
with STDOUT records and END_REQUEST. Supports keep-alive connections and
special query modes used by the integration tests:

  ?mode=big     no Content-Length, 600 KiB streamed body
  ?mode=bigcl   Content-Length, 600 KiB streamed body
  ?mode=slow    no Content-Length, sends 400 KiB + pause + 100 KiB
  ?mode=slowcl  Content-Length, sends 64 KiB + pause + remainder
  ?mode=close   respond normally then close the upstream connection
  ?mode=bighead 70 KiB payload with no CGI header block (triggers 502 cap)

Usage: python3 test/fcgi_responder.py [host:port]
"""
import socket
import sys
import threading
import time

# Record type values per the FastCGI spec / official SDK.
T_BEGIN_REQUEST = 1
T_ABORT_REQUEST = 2
T_END_REQUEST = 3
T_PARAMS = 4
T_STDIN = 5
T_STDOUT = 6
T_STDERR = 7

BIG_LEN = 600 * 1024
BIG_BODY = (b"0123456789abcdef" * (BIG_LEN // 16 + 1))[:BIG_LEN]


def rec(rec_type, req_id, content):
    """One FastCGI record: 8-byte header + content (no padding)."""
    clen = len(content)
    return bytes([1, rec_type, req_id >> 8, req_id & 0xFF,
                  clen >> 8, clen & 0xFF, 0, 0]) + content


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def parse_nvlen(params, i):
    """Decode one name-value length field; returns (length, next_i)."""
    b0 = params[i]
    i += 1
    if b0 < 128:
        return b0, i
    val = (b0 & 0x7F) << 24
    for _ in range(3):
        val |= params[i] << (8 * (2 - _))
        i += 1
    return val, i


def param_lookup(params, want):
    """Return the value of name `want` from a FastCGI params stream.

    Wire layout used by php-fpm/libfcgi: each pair is
    [name_len][value_len][name][value] — both length fields first."""
    i, n = 0, len(params)
    while i < n:
        try:
            nl, i = parse_nvlen(params, i)
            vl, i = parse_nvlen(params, i)
            name = params[i:i + nl]
            i += nl
            value = params[i:i + vl]
            i += vl
        except IndexError:
            break
        if name == want:
            return value
    return None


def query_mode(params):
    q = param_lookup(params, b"QUERY_STRING") or b""
    for part in q.split(b"&"):
        if part.startswith(b"mode="):
            return part[5:]
    return b""


def send_stdout(sock, req_id, data, chunk=16384):
    for i in range(0, len(data), chunk):
        sock.sendall(rec(T_STDOUT, req_id, data[i:i + chunk]))


def handle_request(sock, req_id, conn_id, req_seq, keep):
    params = b""
    body = b""
    content_length = 0
    while True:
        hdr = read_exact(sock, 8)
        rtype = hdr[1]
        clen = (hdr[4] << 8) | hdr[5]  # contentLength, big endian
        content = read_exact(sock, clen) if clen else b""
        if rtype == T_ABORT_REQUEST:
            return False
        if rtype == T_PARAMS:
            params += content
            if clen == 0:  # empty PARAMS record: params stream ended
                cl = param_lookup(params, b"CONTENT_LENGTH")
                content_length = int(cl) if cl else 0
        elif rtype == T_STDIN:
            body += content
            # Body ends at CONTENT_LENGTH bytes, or at the empty-record
            # marker the client sends after the last body record.
            if clen == 0 or len(body) >= content_length:
                break
    script = param_lookup(params, b"SCRIPT_NAME") or b"/"
    script_filename = param_lookup(params, b"SCRIPT_FILENAME") or b"-"
    mode = query_mode(params)
    keep_flag = keep and mode != b"close"

    if mode == b"bighead":
        out = b"X" * (70 * 1024)
        send_stdout(sock, req_id, out)
        sock.sendall(rec(T_END_REQUEST, req_id,
                         b"\x00\x00\x00\x00\x01\x00\x00\x00"))
        return keep_flag

    if mode in (b"big", b"bigcl", b"slow", b"slowcl"):
        head = b"Status: 200 OK\r\nContent-Type: text/plain\r\n"
        if mode in (b"bigcl", b"slowcl"):
            head += b"Content-Length: %d\r\n" % BIG_LEN
        head += b"\r\n"
        send_stdout(sock, req_id, head, chunk=4096)
        if mode == b"big":
            send_stdout(sock, req_id, BIG_BODY)
        elif mode == b"bigcl":
            send_stdout(sock, req_id, BIG_BODY)
        elif mode == b"slow":
            send_stdout(sock, req_id, BIG_BODY[:400 * 1024])
            time.sleep(0.8)
            send_stdout(sock, req_id, BIG_BODY[400 * 1024:])
        else:  # slowcl
            send_stdout(sock, req_id, BIG_BODY[:64 * 1024])
            time.sleep(0.8)
            send_stdout(sock, req_id, BIG_BODY[64 * 1024:])
        sock.sendall(rec(T_END_REQUEST, req_id,
                         b"\x00\x00\x00\x00\x01\x00\x00\x00"))
        return keep_flag

    out = (b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
           b"fcgi-responder ok\nscript=" + script +
           b"\nscript_filename=" + script_filename +
           b"\nbody_len=" + str(len(body)).encode() +
           b"\nbody=" + body +
           b"\nconn_id=" + str(conn_id).encode() +
           b"\nreq_seq=" + str(req_seq).encode() + b"\n")
    payload = b""
    while out:
        chunk, out = out[:16384], out[16384:]
        payload += rec(T_STDOUT, req_id, chunk)
    # END_REQUEST: appStatus=0, protocolStatus=FCGI_REQUEST_COMPLETE(1).
    payload += rec(T_END_REQUEST, req_id, b"\x00\x00\x00\x00\x01\x00\x00\x00")
    sock.sendall(payload)
    return keep_flag


def serve_connection(conn, conn_id):
    req_seq = 0
    try:
        while True:
            hdr = read_exact(conn, 8)
            clen = (hdr[4] << 8) | hdr[5]
            content = read_exact(conn, clen) if clen else b""
            if hdr[1] != T_BEGIN_REQUEST:
                continue
            req_seq += 1
            keep = bool(content[2] & 1) if len(content) >= 3 else False
            req_id = (hdr[2] << 8) | hdr[3]
            if not handle_request(conn, req_id, conn_id, req_seq, keep):
                break
    except (EOFError, ConnectionError, OSError):
        pass
    finally:
        conn.close()


def main():
    addr = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:9000"
    host, _, port = addr.rpartition(":")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port)))
    srv.listen(16)
    print("fastcgi responder listening on " + addr, flush=True)
    conn_id = 0
    while True:
        conn, _ = srv.accept()
        conn_id += 1
        threading.Thread(target=serve_connection, args=(conn, conn_id),
                         daemon=True).start()


if __name__ == "__main__":
    main()
