#!/usr/bin/env python3
"""Minimal FastCGI responder for exercising the fastcgi route.

Speaks just enough of the FastCGI protocol (record types per the official
spec) to answer any request: reads BEGIN_REQUEST + PARAMS + STDIN, replies
with STDOUT records and END_REQUEST. Supports keep-alive connections.

Usage: python3 test/fcgi_responder.py [host:port]
"""
import socket
import sys

# Record type values per the FastCGI spec / official SDK.
T_BEGIN_REQUEST = 1
T_ABORT_REQUEST = 2
T_END_REQUEST = 3
T_PARAMS = 4
T_STDIN = 5
T_STDOUT = 6
T_STDERR = 7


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


def handle_request(sock, req_id):
    params = b""
    body = b""
    content_length = 0
    params_done = False
    while True:
        hdr = read_exact(sock, 8)
        rtype = hdr[1]
        clen = (hdr[4] << 8) | hdr[5]  # contentLength, big endian
        content = read_exact(sock, clen) if clen else b""
        if rtype == T_ABORT_REQUEST:
            return
        if rtype == T_PARAMS:
            params += content
            if clen == 0:  # empty PARAMS record: params stream ended
                params_done = True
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
    out = (b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
           b"fcgi-responder ok\nscript=" + script +
           b"\nscript_filename=" + script_filename +
           b"\nbody_len=" + str(len(body)).encode() +
           b"\nbody=" + body)
    payload = b""
    while out:
        chunk, out = out[:254], out[254:]
        payload += rec(T_STDOUT, req_id, chunk)
    # END_REQUEST: appStatus=0, protocolStatus=FCGI_REQUEST_COMPLETE(1).
    payload += rec(T_END_REQUEST, req_id, b"\x00\x00\x00\x00\x01\x00\x00\x00")
    sock.sendall(payload)


def main():
    addr = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:9000"
    host, _, port = addr.rpartition(":")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port)))
    srv.listen(16)
    print("fastcgi responder listening on " + addr, flush=True)
    while True:
        conn, _ = srv.accept()
        try:
            while True:
                hdr = read_exact(conn, 8)
                if hdr[1] != T_BEGIN_REQUEST:
                    continue
                handle_request(conn, (hdr[2] << 8) | hdr[3])
        except (EOFError, ConnectionError, OSError):
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    main()