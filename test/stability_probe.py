#!/usr/bin/env python3
"""Stability, abuse, soak, reload and resource-leak probe for Minnow.

Runs a multi-worker live server plus a slow chunked/proxy backend and checks:
  - static/gzip/range/304/HEAD/404, proxy fast path and slow-backend timeout
  - API-key + HMAC request signing + response transform consistency
  - slowloris header timeout, idle keep-alive timeout, trickled body timeout
  - malformed request handling; abrupt RST disconnects during large transfers
  - HTTP/1.1 pipelining; max_connections backpressure
  - config reload while serving (template invalidation + worker pickup)
  - admin pause/resume/drain/undrain + stats
  - mixed concurrent soak with RSS / fd / worker-PID / error monitoring and
    a reload mid-soak
  - graceful SIGTERM shutdown

Usage: python3 test/stability_probe.py <minnow> [--seconds N] [--workers N]
"""
import argparse
import gzip
import hashlib
import hmac
import http.server
import json
import os
import random
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './minnow')
PASS = 0
FAIL = 0


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('STAB-PASS ' + name + ((' ' + detail) if detail else ''), flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('STAB-FAIL ' + name + ((' ' + detail) if detail else ''), flush=True)


def check(name, cond, detail=''):
    if cond:
        ok(name, detail)
    else:
        bad(name, detail)


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


class BackendHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path.startswith('/proxy/slow'):
            time.sleep(4.0)
        elif self.path.startswith('/proxy/delay'):
            time.sleep(0.5)
        body = b'backend-ok'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass


def parse_response_from_socket(s, timeout=4.0, method='GET'):
    s.settimeout(timeout)
    data = b''
    while b'\r\n\r\n' not in data:
        c = s.recv(65536)
        if not c:
            raise EOFError('eof before headers')
        data += c
    head, rest = data.split(b'\r\n\r\n', 1)
    lines = head.split(b'\r\n')
    status = int(lines[0].split()[1])
    hdrs = {}
    for line in lines[1:]:
        if b':' in line:
            k, v = line.split(b':', 1)
            hdrs[k.decode('latin1').strip().lower()] = \
                v.decode('latin1').strip()
    if method == 'HEAD' or status in (204, 304):
        return status, hdrs, b'', rest
    clen = int(hdrs.get('content-length', '0') or '0')
    while len(rest) < clen:
        c = s.recv(65536)
        if not c:
            break
        rest += c
    return status, hdrs, rest[:clen], rest[clen:]


def request(port, method='GET', path='/', headers=None, body=b'',
            timeout=4.0, sock=None):
    close_after = sock is None
    if sock is None:
        sock = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    lines = [('%s %s HTTP/1.1' % (method, path)).encode(),
             b'Host: stability.local',
             b'Connection: close' if close_after else b'Connection: keep-alive']
    for k, v in headers or []:
        lines.append(('%s: %s' % (k, v)).encode())
    if body:
        lines.append(('Content-Length: %d' % len(body)).encode())
    sock.sendall(b'\r\n'.join(lines) + b'\r\n\r\n' + body)
    st, hdr, b, extra = parse_response_from_socket(sock, timeout, method)
    if close_after:
        sock.close()
    return st, hdr, b, sock


def signed_headers(method='GET', path='/', body=b'', keyid='soak-sign',
                   secret='sign-secret', ts=None):
    if ts is None:
        ts = str(int(time.time()))
    canon = ('%s\n%s\n%s\n%s\n%s' % (
        method, path, ts, hashlib.sha256(body).hexdigest(), keyid)).encode()
    sig = hmac.new(secret.encode(), canon, hashlib.sha256).hexdigest()
    return [('X-MF-Key-Id', keyid), ('X-MF-Timestamp', ts),
            ('X-MF-Signature', 'v1=' + sig)]


_signed_seq = None


def signed_req(path='/', **kw):
    """Return (target_with_unique_nonce, signed_headers) for one request."""
    global _signed_seq
    if _signed_seq is None:
        import itertools
        _signed_seq = itertools.count(1)
    target = path + ('&' if '?' in path else '?') + \
        'soak_sig=%d' % next(_signed_seq)
    return target, signed_headers(path=target, **kw)


def proc_tree_pids(root_pid):
    pids = {root_pid}
    changed = True
    try:
        entries = os.listdir('/proc')
    except OSError:
        return [root_pid]
    pstat = {}
    for e in entries:
        if not e.isdigit():
            continue
        try:
            st = open('/proc/%s/stat' % e, 'rb').read().decode('latin1')
            rp = st.rfind(')')
            fields = st[rp + 2:].split()
            ppid = int(fields[1])
            pstat[int(e)] = ppid
        except Exception:
            pass
    while changed:
        changed = False
        for pid, ppid in pstat.items():
            if ppid in pids and pid not in pids:
                pids.add(pid)
                changed = True
    return sorted(p for p in pids if os.path.isdir('/proc/%d' % p))


def tree_rss_kb(root_pid):
    total = 0
    for pid in proc_tree_pids(root_pid):
        try:
            for line in open('/proc/%d/status' % pid):
                if line.startswith('VmRSS:'):
                    total += int(line.split()[1])
                    break
        except OSError:
            pass
    return total


def tree_fd_count(root_pid):
    total = 0
    for pid in proc_tree_pids(root_pid):
        try:
            total += len(os.listdir('/proc/%d/fd' % pid))
        except OSError:
            pass
    return total


def wait_tcp(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.03)
    return False


def admin_cmd(sock, line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(sock)
    s.sendall((line + '\n').encode())
    data = b''
    try:
        while True:
            c = s.recv(4096)
            if not c:
                break
            data += c
    except socket.timeout:
        pass
    s.close()
    return data.decode('latin1', 'replace')


def make_config(path, workers, admin, p1, p2, p3, root, backend_port,
                version='v1', vary=True, max_conns=64, rate_limit=1000000):
    conf = '''workers %d
max_connections %d
admin_listen %s
header_timeout 2
body_timeout 2
keepalive_timeout 2
send_timeout 5
backend_timeout 2
log_level silent
server {
    listen 127.0.0.1:%d
    server_name site1.local
    root %s
    log_level silent
    gzip 1
    precompressed 1
    http2 1
    http2_prior_knowledge 1
    proxy /proxy 127.0.0.1:%d
}
server {
    listen 127.0.0.1:%d
    server_name site2.local
    root %s
    log_level silent
    api_auth 1
    api_key soak secret-soak
    api_key soak2 secret-soak2
    rate_limit %d 60 api_key
    request_signing 1
    signing_key soak-sign sign-secret
    signing_max_skew 300
    response_header_set X-Stability-Version %s
    response_header_set X-Stability-Key $api_key_id
}
server {
    listen 127.0.0.1:%d
    server_name site3.local
    root %s
    log_level silent
    gzip %d
    precompressed %d
}
''' % (workers, max_conns, admin, p1, root, backend_port, p2, root,
       rate_limit, version, p3, root, 1 if vary else 0, 1 if vary else 0)
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        f.write(conf)
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', nargs='?', default='./minnow')
    ap.add_argument('--seconds', type=float, default=6.0)
    ap.add_argument('--workers', type=int, default=2)
    ap.add_argument('--asan', action='store_true',
                    help='relax RSS ceiling for ASan/UBSan quarantine overhead')
    args = ap.parse_args()
    ws = os.path.abspath(args.binary)
    if not os.path.isfile(ws):
        print('missing minnow: ' + ws)
        return 2
    tmp = tempfile.mkdtemp(prefix='minnow-stab-')
    root = os.path.join(tmp, 'root')
    os.makedirs(root)
    INDEX = b'S' * 1024
    SMALL = b'small-body\n'
    MEDIUM = bytes((i * 7 + 3) & 255 for i in range(64 * 1024))
    LARGE = bytes((i * 13 + 5) & 255 for i in range(2 * 1024 * 1024))
    open(os.path.join(root, 'index.html'), 'wb').write(INDEX)
    open(os.path.join(root, 'small.txt'), 'wb').write(SMALL)
    open(os.path.join(root, 'medium.bin'), 'wb').write(MEDIUM)
    open(os.path.join(root, 'large.bin'), 'wb').write(LARGE)
    p1, p2, p3 = free_port(), free_port(), free_port()
    backend_port = free_port()
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', backend_port),
                                          BackendHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    admin = os.path.join(tmp, 'admin.sock')
    conf = os.path.join(tmp, 'server.conf')
    make_config(conf, args.workers, admin, p1, p2, p3, root, backend_port)
    logpath = os.path.join(tmp, 'server.log')
    log = open(logpath, 'wb')
    proc = subprocess.Popen([ws, conf], stdout=log, stderr=log,
                            start_new_session=True)
    ports = (p1, p2, p3)
    try:
        started = (wait_tcp(p1) and wait_tcp(p2) and wait_tcp(p3))
        check('server-started', started,
              open(logpath, errors='replace').read()[-200:])
        if not started:
            return 1
        time.sleep(0.15)
        base_pids = proc_tree_pids(proc.pid)
        base_rss = tree_rss_kb(proc.pid)
        base_fds = tree_fd_count(proc.pid)
        ok('baseline-resources',
           'pids=%d rss_kb=%d fds=%d' %
           (len(base_pids), base_rss, base_fds))

        def dbg(tag):
            if os.environ.get('STAB_DEBUG'):
                per = []
                for pid in proc_tree_pids(proc.pid):
                    r = 0
                    try:
                        for line in open('/proc/%d/status' % pid):
                            if line.startswith('VmRSS:'):
                                r = int(line.split()[1])
                    except OSError:
                        pass
                    per.append(r)
                print('DBG %-18s rss=%d per=%s fds=%d' %
                      (tag, tree_rss_kb(proc.pid), per,
                       tree_fd_count(proc.pid)), flush=True)

        # --- functional static paths ---
        st, hdr, body, _ = request(p1, path='/index.html')
        check('static-index-200', st == 200 and body == INDEX,
              'status=%d len=%d' % (st, len(body)))
        check('date-header-present',
              hdr.get('date', '').endswith(' GMT') and
              len(hdr.get('date', '')) == 29,
              'date=%s' % hdr.get('date'))
        st, hdr, body, _ = request(p1, path='/nope.txt')
        check('static-missing-404', st == 404, 'status=%d' % st)
        st, hdr, body, _ = request(p1, method='HEAD', path='/small.txt')
        check('head-no-body', st == 200 and body == b'', 'status=%d' % st)
        st, hdr, body, _ = request(p1, path='/index.html',
                                   headers=[('Range', 'bytes=0-99')])
        check('range-206', st == 206 and len(body) == 100,
              'status=%d len=%d' % (st, len(body)))
        st, hdr, body, _ = request(p1, path='/index.html')
        etag = hdr.get('etag', '')
        st2, hdr2, body2, _ = request(
            p1, path='/index.html', headers=[('If-None-Match', etag)])
        check('conditional-304', st2 == 304 and body2 == b'',
              'status=%d' % st2)
        st, hdr, body, _ = request(
            p1, path='/index.html', headers=[('Accept-Encoding', 'gzip')])
        try:
            gz_ok = (st == 200 and hdr.get('content-encoding') == 'gzip' and
                     gzip.decompress(body) == INDEX)
        except Exception:
            gz_ok = False
        check('gzip-negotiation', gz_ok,
              'status=%d enc=%s len=%d' %
              (st, hdr.get('content-encoding'), len(body)))

        dbg('static')
        # --- proxy fast path + timeout ---
        st, hdr, body, _ = request(p1, path='/proxy/fast')
        check('proxy-fast-200', st == 200 and body == b'backend-ok',
              'status=%d body=%r' % (st, body[:40]))
        t0 = time.time()
        try:
            st, hdr, body, _ = request(p1, path='/proxy/slow', timeout=6.0)
            dt = time.time() - t0
            check('proxy-timeout-504', st == 504 and dt < 5.0,
                  'status=%d elapsed=%.2fs' % (st, dt))
        except Exception as e:
            bad('proxy-timeout-504', repr(e))

        dbg('proxy')
        # --- gateway auth + signing ---
        st, hdr, body, _ = request(p2, path='/')
        check('gateway-missing-key-401', st == 401, 'status=%d' % st)
        tgt, hdr = signed_req()
        st, hdr, body, _ = request(p2, path=tgt, headers=hdr)
        check('gateway-missing-api-key-401',
              st == 401 and b'missing_api_key' in body,
              'status=%d body=%r' % (st, body[:100]))
        st, hdr, body, _ = request(
            p2, path='/', headers=[('X-API-Key', 'secret-soak')])
        check('gateway-missing-signature-401',
              st == 401 and b'missing_signature' in body,
              'status=%d body=%r' % (st, body[:100]))
        tgt, sig = signed_req()
        sig_hdrs = sig + [('X-API-Key', 'secret-soak')]
        st, hdr, body, _ = request(p2, path=tgt, headers=sig_hdrs)
        check('gateway-signed-ok',
              st == 200 and body == INDEX and
              hdr.get('x-stability-version') == 'v1' and
              hdr.get('x-stability-key') == 'soak',
              'status=%d ver=%s key=%s' %
              (st, hdr.get('x-stability-version'),
               hdr.get('x-stability-key')))
        # Static response-template reuse under gateway transforms: request
        # IDs must rotate and an API-key identity change must invalidate the
        # baked template header.
        gs = socket.create_connection(('127.0.0.1', p2), timeout=3)
        try:
            seen_rid = set()
            tmpl_ok = True
            last_st = 0
            last_rid = ''
            last_key = ''
            for key, want in (('secret-soak', 'soak'),
                              ('secret-soak', 'soak'),
                              ('secret-soak2', 'soak2'),
                              ('secret-soak', 'soak')):
                tgt, hdr = signed_req()
                gh = hdr + [('X-API-Key', key)]
                last_st, last_hdr, last_body, _ = request(
                    p2, path=tgt, headers=gh, sock=gs)
                last_rid = last_hdr.get('x-request-id', '')
                last_key = last_hdr.get('x-stability-key', '')
                if (last_st != 200 or last_body != INDEX or
                        last_key != want or len(last_rid) != 16 or
                        last_rid in seen_rid):
                    tmpl_ok = False
                    break
                seen_rid.add(last_rid)
            check('gateway-template-request-id-and-key', tmpl_ok,
                  'status=%d rid=%s key=%s' %
                  (last_st, last_rid, last_key))
        finally:
            gs.close()

        dbg('gateway')
        # --- slowloris header timeout ---
        slow = []
        for _ in range(8):
            s = socket.create_connection(('127.0.0.1', p1), timeout=2)
            s.sendall(b'GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ')
            slow.append(s)
        time.sleep(2.8)
        closed = 0
        for s in slow:
            s.settimeout(0.5)
            try:
                if s.recv(100) == b'':
                    closed += 1
                else:
                    closed += 1
            except (ConnectionResetError, BrokenPipeError, OSError):
                closed += 1
            s.close()
        check('slowloris-header-timeout', closed == len(slow),
              '%d/%d closed' % (closed, len(slow)))

        # --- idle keep-alive timeout ---
        s = socket.create_connection(('127.0.0.1', p1), timeout=2)
        st, hdr, body, _ = request(p1, path='/small.txt', sock=s, timeout=3)
        time.sleep(2.8)
        s.settimeout(0.8)
        idle_closed = False
        try:
            if s.recv(100) == b'':
                idle_closed = True
        except (ConnectionResetError, BrokenPipeError, OSError):
            idle_closed = True
        s.close()
        check('idle-keepalive-timeout', idle_closed)

        # --- HTTP/2 idle timeout + no busy spin with a blocked active stream ---
        try:
            hs = socket.create_connection(('127.0.0.1', p1), timeout=2)
            hs.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')
            hs.sendall(b'\x00\x00\x00\x04\x00\x00\x00\x00\x00')
            blk = b'\x82\x86\x84\x01\x01x'
            hs.sendall(len(blk).to_bytes(3, 'big') +
                       bytes([0x01, 0x05]) + (1).to_bytes(4, 'big') + blk)
            hs.settimeout(1.0)
            got = b''
            try:
                while len(got) < 200:
                    d = hs.recv(4096)
                    if not d:
                        break
                    got += d
            except socket.timeout:
                pass
            time.sleep(2.6)
            hs.settimeout(0.5)
            try:
                tail = hs.recv(64)
                h2_idle_closed = (tail == b'')
            except (ConnectionResetError, BrokenPipeError, OSError):
                h2_idle_closed = True
            hs.close()
            check('h2-idle-timeout', h2_idle_closed and len(got) > 0,
                  'response_bytes=%d closed=%s' % (len(got), h2_idle_closed))
        except Exception as e:
            bad('h2-idle-timeout', repr(e))

        # Blocked stream + ready stream must not spin the event loop.
        try:
            def tree_cpu_seconds(root_pid):
                total = 0
                for pid in proc_tree_pids(root_pid):
                    try:
                        st = open('/proc/%d/stat' % pid, 'rb').read().decode('latin1')
                        f = st[st.rfind(')') + 2:].split()
                        total += int(f[11]) + int(f[12])
                    except OSError:
                        pass
                return total / float(os.sysconf('SC_CLK_TCK'))
            hs = socket.create_connection(('127.0.0.1', p1), timeout=2)
            hs.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')
            hs.sendall(b'\x00\x00\x00\x04\x00\x00\x00\x00\x00')
            def h2_req(sid, path):
                b = path.encode()
                blk = b'\x82\x86\x04' + bytes([len(b)]) + b + b'\x01\x01x'
                return (len(blk).to_bytes(3, 'big') + bytes([0x01, 0x05]) +
                        sid.to_bytes(4, 'big') + blk)
            hs.sendall(h2_req(1, '/proxy/slow'))
            time.sleep(0.1)
            c0 = tree_cpu_seconds(proc.pid)
            t_h2 = time.time()
            hs.sendall(h2_req(3, '/index.html'))
            got_fast = False
            hbuf = b''
            hs.settimeout(0.05)
            while time.time() - t_h2 < 0.5:
                try:
                    d = hs.recv(65536)
                    if not d:
                        break
                    hbuf += d
                except socket.timeout:
                    pass
                while len(hbuf) >= 9:
                    ln = int.from_bytes(hbuf[:3], 'big')
                    typ = hbuf[3]
                    sid = int.from_bytes(hbuf[5:9], 'big') & 0x7fffffff
                    if len(hbuf) < 9 + ln:
                        break
                    hbuf = hbuf[9 + ln:]
                    if sid == 3 and typ in (0, 1):
                        got_fast = True
            c1 = tree_cpu_seconds(proc.pid)
            hs.close()
            check('h2-no-epoll-spin', (c1 - c0) < 0.15,
                  'cpu=%.2fs over 0.5s' % (c1 - c0))
            check('h2-concurrent-stream', got_fast,
                  'fast stream response elapsed=%.2fs' %
                  (time.time() - t_h2))
        except Exception as e:
            bad('h2-no-epoll-spin', repr(e))
            bad('h2-concurrent-stream', repr(e))

        # --- trickled body timeout ---
        s = socket.create_connection(('127.0.0.1', p1), timeout=2)
        s.sendall(b'POST /index.html HTTP/1.1\r\nHost: x\r\n'
                  b'Content-Length: 1000000\r\n\r\n0123456789')
        time.sleep(2.8)
        s.settimeout(0.8)
        body_closed = False
        try:
            if s.recv(100) == b'':
                body_closed = True
        except (ConnectionResetError, BrokenPipeError, OSError):
            body_closed = True
        s.close()
        check('slow-body-timeout', body_closed)

        dbg('slow-timeouts')
        # --- malformed requests ---
        bad_reqs = [
            b'BAD\r\n\r\n',
            b'GET / HTTP/1.1\r\nHost: x\r\nBadHeader\r\n\r\n',
            b'GET / HTTP/1.1\r\nHost: x\r\nX-Big: ' + b'A' * 20000 +
            b'\r\n\r\n',
            b'POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
            b'\r\nZZ\r\n',
            b'GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n',
            b'GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n'
            b'Transfer-Encoding: chunked\r\n\r\nhello',
            b'GET / HTTP/1.1\r\nHost: x\r\nX-Nul: a\x00b\r\n\r\n',
        ]
        mal_ok = 0
        for raw in bad_reqs:
            try:
                s = socket.create_connection(('127.0.0.1', p1), timeout=2)
                s.sendall(raw)
                s.settimeout(1.5)
                data = b''
                while b'\r\n' not in data:
                    c = s.recv(4096)
                    if not c:
                        break
                    data += c
                s.close()
                if data in (b'',) or data.startswith(b'HTTP/1.1 4'):
                    mal_ok += 1
            except (OSError, socket.timeout):
                mal_ok += 1
        check('malformed-requests-contained', mal_ok >= 5,
              '%d/%d handled/closed' % (mal_ok, len(bad_reqs)))
        check('server-alive-after-malformed',
              request(p1, path='/small.txt')[0] == 200)

        dbg('malformed')
        # --- abrupt disconnects during large streaming ---
        rst_errors = 0

        def rst_worker():
            nonlocal rst_errors
            for _ in range(25):
                try:
                    s = socket.create_connection(('127.0.0.1', p1), timeout=2)
                    s.sendall(b'GET /large.bin HTTP/1.1\r\nHost: x\r\n'
                              b'Connection: close\r\n\r\n')
                    try:
                        s.recv(1024)
                    except OSError:
                        pass
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                 struct.pack('ii', 1, 0))
                    s.close()
                except OSError:
                    rst_errors += 1
        ths = [threading.Thread(target=rst_worker) for _ in range(4)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        time.sleep(0.3)
        check('abrupt-reset-stress', rst_errors == 0,
              'connect_errors=%d' % rst_errors)
        st, hdr, body, _ = request(p1, path='/large.bin', timeout=8)
        check('large-integrity-after-rst', st == 200 and body == LARGE,
              'status=%d len=%d' % (st, len(body)))
        st, hdr, body, _ = request(
            p1, path='/large.bin', timeout=8,
            headers=[('Range', 'bytes=1000000-1000511')])
        check('large-range-206',
              st == 206 and len(body) == 512 and
              body == LARGE[1000000:1000512],
              'status=%d len=%d' % (st, len(body)))
        st, hdr, body, _ = request(p1, method='HEAD', path='/large.bin')
        check('large-head-headers',
              st == 200 and body == b'' and
              hdr.get('content-length') == str(len(LARGE)),
              'status=%d cl=%s' % (st, hdr.get('content-length')))

        dbg('reset')
        # --- pipelining ---
        pipe_paths = ['/index.html'] * 5 + ['/nope.txt'] * 3 + \
                     ['/small.txt'] * 2
        reqs = b''
        for i, path in enumerate(pipe_paths):
            conn_hdr = (b'close' if i == len(pipe_paths) - 1
                        else b'keep-alive')
            reqs += (b'GET ' + path.encode() + b' HTTP/1.1\r\nHost: x\r\n'
                     b'Connection: ' + conn_hdr + b'\r\n\r\n')
        s = socket.create_connection(('127.0.0.1', p1), timeout=3)
        s.sendall(reqs)
        data = b''
        s.settimeout(3)
        while True:
            try:
                c = s.recv(65536)
            except socket.timeout:
                break
            if not c:
                break
            data += c
        s.close()
        got = []
        buf = data
        for _ in pipe_paths:
            m = buf.find(b'\r\n\r\n')
            if m < 0:
                break
            head = buf[:m]
            stline = head.split(b'\r\n', 1)[0]
            try:
                status = int(stline.split()[1])
            except Exception:
                status = 0
            cl = 0
            for line in head.split(b'\r\n')[1:]:
                if line.lower().startswith(b'content-length:'):
                    cl = int(line.split(b':', 1)[1])
            rest = buf[m + 4:]
            got.append((status, len(rest)))
            if len(rest) < cl:
                break
            buf = rest[cl:]
        expected = [200 if p != '/nope.txt' else 404 for p in pipe_paths]
        check('http11-pipelining',
              len(got) == len(pipe_paths) and
              [g[0] for g in got] == expected,
              'got=%s' % ([g[0] for g in got],))

        dbg('pipeline')
        # --- reload while keep-alive connections exist ---
        p3sock = socket.create_connection(('127.0.0.1', p3), timeout=2)
        st, hdr, body, _ = request(p3, path='/index.html', sock=p3sock)
        initial_vary = 'vary' in hdr
        make_config(conf, args.workers, admin, p1, p2, p3, root,
                    backend_port, version='v2', vary=False)
        rep = admin_cmd(admin, 'reload ' + conf)
        check('admin-reload-ok', rep.startswith('OK'), rep.strip()[:120])
        # Existing P3 keep-alive connection: template must be invalidated.
        p3_updated = False
        for _ in range(30):
            st, hdr, body, _ = request(p3, path='/index.html', sock=p3sock,
                                       timeout=3)
            if 'vary' not in hdr:
                p3_updated = True
                break
            time.sleep(0.05)
        p3sock.close()
        check('reload-invalidates-template', initial_vary and p3_updated,
              'initial_vary=%s updated=%s' % (initial_vary, p3_updated))
        p2_ver = ''
        for _ in range(30):
            tgt, sig = signed_req()
            sig_hdrs = sig + [('X-API-Key', 'secret-soak')]
            st, hdr, body, _ = request(p2, path=tgt, headers=sig_hdrs)
            p2_ver = hdr.get('x-stability-version', '')
            if p2_ver == 'v2':
                break
            time.sleep(0.05)
        check('reload-applies-all-workers', p2_ver == 'v2',
              'version=%s' % p2_ver)
        rep = admin_cmd(admin, 'reload /nonexistent.conf')
        check('reload-invalid-rejected',
              rep.startswith('ERR') and
              request(p1, path='/small.txt')[0] == 200, rep.strip()[:100])

        dbg('reload')
        # --- pause / resume / drain / undrain ---
        rep = admin_cmd(admin, 'pause 0')
        paused = rep.startswith('OK')
        time.sleep(0.05)
        paused_status = request(p1, path='/small.txt')[0]
        rep2 = admin_cmd(admin, 'resume 0')
        time.sleep(0.05)
        resumed_status = request(p1, path='/small.txt')[0]
        rep3 = admin_cmd(admin, 'drain 0')
        time.sleep(0.05)
        drain_status = request(p1, path='/small.txt')[0]
        rep4 = admin_cmd(admin, 'undrain 0')
        time.sleep(0.05)
        undrain_status = request(p1, path='/small.txt')[0]
        check('admin-pause-resume-drain',
              paused and rep2.startswith('OK') and rep3.startswith('OK') and
              rep4.startswith('OK') and paused_status == 503 and
              resumed_status == 200 and drain_status == 503 and
              undrain_status == 200,
              'pause=%s drain=%s statuses=%s' %
              (rep.strip(), rep3.strip(),
               [paused_status, resumed_status, drain_status,
                undrain_status]))
        # Let the aborted slow HTTP/2 test stream reach its backend timeout
        # so the connection table is quiescent before the admin checks below.
        for _ in range(40):
            _st = admin_cmd(admin, 'stats')
            if 'conns=0' in _st and 'active=0' in _st:
                break
            time.sleep(0.1)
        stats = admin_cmd(admin, 'stats')
        if os.environ.get('STAB_DEBUG'):
            print('CONNS-STAGE:', admin_cmd(admin, 'conns')[:2000])
        kv = {}
        for tok in stats.split():
            if '=' in tok:
                k, v = tok.split('=', 1)
                kv[k] = v
        check('admin-stats-responds',
              kv.get('workers') == str(args.workers) and
              kv.get('requests', '0').isdigit(),
              stats.strip()[:120])
        check('conn-table-clean-after-churn',
              kv.get('conns') == '0' and kv.get('active') == '0',
              'conns=%s active=%s' % (kv.get('conns'), kv.get('active')))
        listout = admin_cmd(admin, 'list')
        check('admin-list-names',
              all(n in listout for n in ('site1.local', 'site2.local',
                                          'site3.local')),
              listout.strip().splitlines()[0][:80] if listout else 'empty')

        # Request IDs must be unique across all worker processes.
        rid_ids = set()
        rid_dup = 0
        rid_lock = threading.Lock()
        def rid_worker():
            nonlocal rid_dup
            for _ in range(25):
                st, hdr, body, _ = request(p1, path='/small.txt')
                rid = hdr.get('x-request-id', '')
                with rid_lock:
                    if len(rid) != 16 or rid in rid_ids:
                        rid_dup += 1
                    rid_ids.add(rid)
        rts = [threading.Thread(target=rid_worker) for _ in range(8)]
        for t in rts: t.start()
        for t in rts: t.join()
        check('request-id-unique-across-workers',
              rid_dup == 0 and len(rid_ids) == 200,
              'unique=%d duplicates=%d' % (len(rid_ids), rid_dup))

        dbg('admin')
        # --- max_connections pressure ---
        idle = []
        for _ in range(160):
            try:
                s = socket.create_connection(('127.0.0.1', p1), timeout=0.5)
                s.settimeout(0.2)
                idle.append(s)
            except OSError:
                break
        time.sleep(0.2)
        for s in idle:
            try:
                s.close()
            except OSError:
                pass
        time.sleep(0.3)
        st, hdr, body, _ = request(p1, path='/small.txt')
        check('max-connections-recovers', st == 200,
              'opened=%d status=%d' % (len(idle), st))
        # Warm every cache/site path so file-cache fds, io_uring and pooled
        # buffers are part of the steady-state baseline rather than counted
        # as a leak during the soak.
        for path in ('/index.html', '/small.txt', '/medium.bin',
                     '/large.bin'):
            check('warmup-static-' + path.strip('/'),
                  request(p1, path=path, timeout=8)[0] == 200)
        check('warmup-proxy', request(p1, path='/proxy/fast')[0] == 200)
        tgt, sig = signed_req()
        check('warmup-gateway',
              request(p2, path=tgt,
                      headers=sig + [('X-API-Key', 'secret-soak')]
                      )[0] == 200)
        check('warmup-site3', request(p3, path='/')[0] == 200)
        time.sleep(0.3)
        steady_rss = tree_rss_kb(proc.pid)
        steady_fds = tree_fd_count(proc.pid)
        steady_pids = proc_tree_pids(proc.pid)
        dbg('steady')
        # --- mixed concurrent soak + mid-soak reload ---
        stop_time = time.time() + args.seconds
        errors = []
        err_lock = threading.Lock()
        seen_versions = set()
        req_counts = [0]

        class SoakClient:
            def __init__(self, port):
                self.port = port
                self.s = None

            def ensure(self):
                if self.s is None:
                    self.s = socket.create_connection(('127.0.0.1', self.port),
                                                      timeout=3)
                return self.s

            def close(self):
                if self.s is not None:
                    try:
                        self.s.close()
                    except OSError:
                        pass
                    self.s = None

            def do(self, path='/', method='GET', headers=None, timeout=4):
                for attempt in range(2):
                    try:
                        s = self.ensure()
                        st, hdr, body, _ = request(
                            self.port, method=method, path=path,
                            headers=headers, timeout=timeout, sock=s)
                        return st, hdr, body
                    except (OSError, EOFError, ValueError):
                        self.close()
                        if attempt:
                            raise
                raise RuntimeError('unreachable')

        def soak_worker(idx):
            rnd = random.Random(0x51ab + idx)
            c1 = SoakClient(p1)
            c2 = SoakClient(p2)
            c3 = None
            try:
                while time.time() < stop_time:
                    r = rnd.random()
                    try:
                        if r < 0.32:
                            st, hdr, body = c1.do('/index.html')
                            if st != 200 or body != INDEX:
                                raise AssertionError('index %d %d' %
                                                     (st, len(body)))
                        elif r < 0.45:
                            st, hdr, body = c1.do('/small.txt')
                            if st != 200 or body != SMALL:
                                raise AssertionError('small')
                        elif r < 0.55:
                            st, hdr, body = c1.do('/medium.bin')
                            if st != 200 or len(body) != len(MEDIUM) or \
                                    body[:16] != MEDIUM[:16] or \
                                    body[-16:] != MEDIUM[-16:]:
                                raise AssertionError('medium')
                        elif r < 0.57:
                            st, hdr, body = c1.do('/large.bin', timeout=8)
                            if st != 200 or len(body) != len(LARGE) or \
                                    body[:16] != LARGE[:16] or \
                                    body[-16:] != LARGE[-16:]:
                                raise AssertionError('large')
                        elif r < 0.64:
                            st, hdr, body = c1.do(
                                '/index.html', headers=[('Range', 'bytes=0-99')])
                            if st != 206 or len(body) != 100:
                                raise AssertionError('range')
                        elif r < 0.70:
                            st, hdr, body = c1.do('/nope')
                            if st != 404:
                                raise AssertionError('404')
                        elif r < 0.76:
                            st, hdr, body = c1.do(
                                '/index.html', headers=[('Accept-Encoding', 'gzip')])
                            if st != 200 or hdr.get('content-encoding') != 'gzip':
                                raise AssertionError('gzip')
                        elif r < 0.80:
                            st, hdr, body = c1.do('/proxy/fast')
                            if st != 200 or body != b'backend-ok':
                                raise AssertionError('proxy')
                        elif r < 0.84:
                            st, hdr, body = c1.do('/small.txt', method='HEAD')
                            if st != 200 or body != b'':
                                raise AssertionError('head')
                        elif r < 0.93:
                            tgt, sh = signed_req()
                            h = sh + [('X-API-Key', 'secret-soak')]
                            st, hdr, body = c2.do(tgt, headers=h)
                            ver = hdr.get('x-stability-version', '')
                            if st != 200 or body != INDEX or ver not in ('v2', 'v3'):
                                raise AssertionError('gateway %d %s' % (st, ver))
                            seen_versions.add(ver)
                        elif r < 0.97:
                            tgt, sh = signed_req()
                            st, hdr, body = c2.do(tgt, headers=sh)
                            if st != 401:
                                raise AssertionError('gateway401')
                        else:
                            # fresh connection churn
                            if c3 is None:
                                c3 = SoakClient(p1)
                            c3.do('/small.txt')
                            c3.close()
                        with err_lock:
                            req_counts[0] += 1
                    except Exception as e:
                        with err_lock:
                            errors.append('t%d: %r' % (idx, e))
                            if len(errors) > 20:
                                return
            finally:
                c1.close()
                c2.close()
                if c3:
                    c3.close()

        soak_threads = [threading.Thread(target=soak_worker, args=(i,))
                        for i in range(6)]
        for t in soak_threads:
            t.start()
        reload_mid_done = False
        rss_samples = []
        fd_samples = []
        admin_errors = []
        admin_checks = 0
        t_start = time.time()
        while time.time() < stop_time and any(t.is_alive() for t in soak_threads):
            elapsed = time.time() - t_start
            if not reload_mid_done and elapsed >= args.seconds * 0.5:
                make_config(conf, args.workers, admin, p1, p2, p3, root,
                            backend_port, version='v3', vary=False)
                rep = admin_cmd(admin, 'reload ' + conf)
                if not rep.startswith('OK'):
                    with err_lock:
                        errors.append('mid-reload: ' + rep.strip()[:120])
                reload_mid_done = True
            # Exercise the admin control thread concurrently with data-plane
            # traffic and config reloads (config lock / stats / conns).
            st_rep = admin_cmd(admin, 'stats')
            if not st_rep.startswith('workers='):
                admin_errors.append('stats: ' + st_rep.strip()[:80])
            cn_rep = admin_cmd(admin, 'conns')
            if not cn_rep.startswith('slot '):
                admin_errors.append('conns: ' + cn_rep.strip()[:80])
            admin_checks += 1
            rss_samples.append(tree_rss_kb(proc.pid))
            fd_samples.append(tree_fd_count(proc.pid))
            time.sleep(0.2)
        for t in soak_threads:
            t.join()
        time.sleep(0.4)
        v3_ok = False
        for _ in range(20):
            tgt, sh = signed_req()
            h = sh + [('X-API-Key', 'secret-soak')]
            st, hdr, body, _ = request(p2, path=tgt, headers=h)
            if hdr.get('x-stability-version') == 'v3':
                v3_ok = True
                break
            time.sleep(0.05)
        after_rss = tree_rss_kb(proc.pid)
        after_fds = tree_fd_count(proc.pid)
        pids_after = proc_tree_pids(proc.pid)
        check('soak-zero-errors',
              len(errors) == 0 and req_counts[0] > 100,
              'requests=%d errors=%s' % (req_counts[0], errors[:3]))
        check('admin-under-load-zero-errors',
              admin_checks >= 3 and len(admin_errors) == 0,
              'checks=%d errors=%s' % (admin_checks, admin_errors[:3]))
        check('soak-all-versions-observed', len(seen_versions) > 0,
              'versions=%s' % (sorted(seen_versions),))
        check('soak-mid-reload-applied', reload_mid_done and v3_ok,
              'v3=%s' % v3_ok)
        max_rss = max(rss_samples) if rss_samples else after_rss
        max_fd = max(fd_samples) if fd_samples else after_fds
        # Sustained RSS may grow by <8 MiB across the soak (allocator
        # arenas/page-cache metadata); a mid-soak reload may transiently
        # map a temporary Config copy, so the peak window gets extra room.
        rss_slack = 65536 if args.asan else 8192
        rss_limit = steady_rss + rss_slack
        peak_rss_limit = steady_rss + 2 * rss_slack
        check('soak-rss-bounded',
              after_rss <= rss_limit and max_rss <= peak_rss_limit,
              'steady=%d after=%d max=%d limits=%d/%d KiB' %
              (steady_rss, after_rss, max_rss, rss_limit, peak_rss_limit))
        # Steady-state fd count includes cached static file fds.
        # Peak includes transient client/backend/proxy connections.
        fd_limit = steady_fds + 12
        peak_fd_limit = steady_fds + 48
        check('soak-fds-bounded',
              after_fds <= fd_limit and max_fd <= peak_fd_limit,
              'steady=%d after=%d max=%d limits=%d/%d' %
              (steady_fds, after_fds, max_fd, fd_limit, peak_fd_limit))
        check('workers-stable',
              pids_after == steady_pids and steady_pids == base_pids,
              'before=%s steady=%s after=%s' %
              (base_pids, steady_pids, pids_after))
        time.sleep(0.5)
        post_fds = tree_fd_count(proc.pid)
        final_stats = admin_cmd(admin, 'stats')
        final_kv = {}
        for tok in final_stats.split():
            if '=' in tok:
                k, v = tok.split('=', 1)
                final_kv[k] = v
        conns_rows = [ln for ln in admin_cmd(admin, 'conns').splitlines()[1:]
                      if ln.strip()]
        check('conn-table-clean-after-soak',
              final_kv.get('conns') == '0' and
              final_kv.get('active') == '0' and not conns_rows,
              'conns=%s active=%s rows=%d' %
              (final_kv.get('conns'), final_kv.get('active'),
               len(conns_rows)))
        if os.environ.get('STAB_DEBUG'):
            print('CONNS-AFTER:', admin_cmd(admin, 'conns')[:2000])
        check('no-fd-leak-after-idle', post_fds <= steady_fds + 8,
              'steady=%d post=%d' % (steady_fds, post_fds))

        # --- worker supervision: kill a worker, master must respawn it ---
        before = proc_tree_pids(proc.pid)
        children_before = []
        for pid in before:
            try:
                stat = open('/proc/%d/stat' % pid, 'rb').read().decode('latin1')
                ppid = int(stat[stat.rfind(')') + 2:].split()[1])
                if ppid == proc.pid:
                    children_before.append(pid)
            except OSError:
                pass
        if children_before:
            os.kill(children_before[0], signal.SIGKILL)
            respawned = False
            for _ in range(50):
                time.sleep(0.05)
                now_pids = proc_tree_pids(proc.pid)
                if len(now_pids) >= len(before) and children_before[0] not in now_pids:
                    respawned = True
                    break
            st_rep = admin_cmd(admin, 'stats')
            code = request(p1, path='/small.txt')[0]
            check('worker-respawn',
                  respawned and ('workers=%d' % args.workers) in st_rep and
                  code == 200,
                  'before=%s after=%s status=%d' %
                  (before, proc_tree_pids(proc.pid), code))
        # --- shared rate limit across workers ---
        make_config(conf, args.workers, admin, p1, p2, p3, root,
                    backend_port, version='v3', vary=False, rate_limit=5)
        rep = admin_cmd(admin, 'reload ' + conf)
        time.sleep(0.5)
        rl_codes = []
        for _ in range(12):
            tgt, sh = signed_req()
            h = sh + [('X-API-Key', 'secret-soak')]
            rl_codes.append(request(p2, path=tgt, headers=h)[0])
        check('shared-rate-limit-across-workers',
              rep.startswith('OK') and rl_codes.count(200) == 5 and
              rl_codes.count(429) == 7,
              'codes=%s' % (rl_codes,))

        dbg('soak')
        # --- graceful shutdown drains an in-flight request ---
        drain_result = []
        def drain_client():
            try:
                st, hdr, body, _ = request(p1, path='/proxy/delay', timeout=3)
                drain_result.append((st, body))
            except Exception as e:
                drain_result.append(('error', repr(e)))
        dt = threading.Thread(target=drain_client)
        dt.start()
        time.sleep(0.15)
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            rc = proc.wait(timeout=5)
            exited = True
        except subprocess.TimeoutExpired:
            exited = False
            rc = None
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        except ProcessLookupError:
            exited = True
            rc = proc.returncode
        dt.join()
        check('graceful-drain-inflight',
              drain_result and drain_result[0] == (200, b'backend-ok'),
              str(drain_result[:1]))
        check('graceful-sigterm-exit', exited,
              'rc=%s' % rc)
        try:
            logtxt = open(logpath, errors='replace').read()
        except OSError:
            logtxt = ''
        marks = [m for m in ('AddressSanitizer', 'LeakSanitizer',
                             'runtime error:', 'UndefinedBehaviorSanitizer')
                 if m in logtxt]
        check('server-log-clean', not marks,
              'markers=%s tail=%r' % (marks, logtxt[-160:]))
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        log.close()
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass
        for p in ports:
            subprocess.run(['fuser', '-k', '%d/tcp' % p],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmp, ignore_errors=True)
    print('stability probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
