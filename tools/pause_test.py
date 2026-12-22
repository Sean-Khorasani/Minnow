#!/usr/bin/env python3
"""Manual smoke test for the runtime control plane (pause/resume/quit).

From the repository root, start a server on 127.0.0.1:18091 using any config
that has `listen 127.0.0.1:18091` (admin_listen stays at its default), then:

    python3 tools/pause_test.py

It checks that pause answers 503 on new requests while keeping established
keep-alive connections, resume restores 200, and quit shuts the server down.
"""
import socket, subprocess, sys

HOST, PORT = '127.0.0.1', 18091
fails = 0

def check(name, cond, extra=''):
    global fails
    print(('PASS' if cond else 'FAIL') + f': {name}' + (f'  -> {extra!r}' if not cond else ''))
    if not cond: fails += 1

def status(s):
    """Send one request on a keep-alive conn, return (status_line, headers_bytes).
    Drains Content-Length so the buffer is clean for the next request."""
    s.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n')
    buf = b''
    while b'\r\n\r\n' not in buf:
        d = s.recv(4096)
        if not d: raise RuntimeError('conn closed')
        buf += d
    head, _, body = buf.partition(b'\r\n\r\n')
    headers = head.split(b'\r\n')
    clen = 0
    for h in headers[1:]:
        if h.lower().startswith(b'content-length:'):
            clen = int(h.split(b':', 1)[1].strip())
    got = len(body)
    while got < clen:
        d = s.recv(65536)
        if not d: break
        got += len(d)
    return headers[0].decode(), head

s = socket.create_connection((HOST, PORT), timeout=3)
line, _ = status(s)
check('1. fresh conn -> 200', line.startswith('HTTP/1.1 200'), line)

subprocess.run(['./webserver', 'pause', '0'], check=True, capture_output=True)
out = subprocess.run(['./webserver', 'list'], capture_output=True, text=True).stdout
check('2. list shows paused', ' paused ' in out or out.strip().splitlines()[-1].split()[1] == 'paused', out.strip())

line2, head2 = status(s)
check('3. paused -> 503 on SAME keep-alive conn', line2.startswith('HTTP/1.1 503'), line2)
check('4. Retry-After header present', b'retry-after' in head2.lower(), head2.decode(errors='replace')[:200])

s2 = socket.create_connection((HOST, PORT), timeout=3)
line3, _ = status(s2)
check('5. paused -> 503 on new conn', line3.startswith('HTTP/1.1 503'), line3)

subprocess.run(['./webserver', 'resume', '0'], check=True, capture_output=True)
line4, _ = status(s)
check('6. resumed -> 200 on original conn', line4.startswith('HTTP/1.1 200'), line4)
line5, _ = status(s2)
check('7. resumed -> 200 on second conn', line5.startswith('HTTP/1.1 200'), line5)

subprocess.run(['./webserver', 'drain', '0'], check=True, capture_output=True)
out = subprocess.run(['./webserver', 'list'], capture_output=True, text=True).stdout
check('8. list shows draining', ' draining ' in out, out.strip())
line6, _ = status(s)
check('9. draining -> 503 on keep-alive conn', line6.startswith('HTTP/1.1 503'), line6)
subprocess.run(['./webserver', 'undrain', '0'], check=True, capture_output=True)
line7, _ = status(s)
check('10. undrained -> 200', line7.startswith('HTTP/1.1 200'), line7)

# 11. quit verb shuts the worker down; server should exit
q = subprocess.run(['./webserver', 'quit'], capture_output=True, text=True)
check('11. quit returns OK', q.returncode == 0 and 'OK' in q.stdout, q.stdout + q.stderr)
import time; time.sleep(1)
r = subprocess.run(['./webserver', 'ping'], capture_output=True, text=True)
check('12. ping fails after quit (server down)', r.returncode != 0 or 'ERR' in r.stdout, r.stdout + r.stderr)

print('FAILURES:', fails)
sys.exit(1 if fails else 0)
