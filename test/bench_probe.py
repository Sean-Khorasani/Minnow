#!/usr/bin/env python3
"""Small end-to-end benchmark probe for Minnow.

Measures binary size, idle RSS, HTTP/1.1 keep-alive throughput, TLS 1.3
keep-alive throughput (Python ssl) and optional QUIC v1 handshake latency via
OpenSSL 4 s_client. Prints BENCH lines suitable for before/after optimization
comparisons. Usage: python3 test/bench_probe.py <webserver_binary> [count]
"""
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

WS = sys.argv[1]
COUNT = int(sys.argv[2]) if len(sys.argv) > 2 else 1200
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
CERT = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.crt')
KEY = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.key')
TCP_PORT = 18186
TLS_PORT = 18188
QUIC_PORT = 18187

TMP = tempfile.mkdtemp(prefix='minnow-bench-')
BODY = b'x' * 1024
PASS = []
FAIL = []


def report(name, value, unit=''):
    print('BENCH %s=%s%s' % (name, value, (' ' + unit) if unit else ''),
          flush=True)
    PASS.append(name)


def http_request(sock, path='/index.html'):
    sock.sendall(('GET %s HTTP/1.1\r\nHost: alpha.local\r\n'
                  'Connection: keep-alive\r\n\r\n' % path).encode())
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError('eof in headers')
        data += chunk
    head, rest = data.split(b'\r\n\r\n', 1)
    clen = 0
    for line in head.split(b'\r\n'):
        if line.lower().startswith(b'content-length:'):
            clen = int(line.split(b':', 1)[1].strip())
    while len(rest) < clen:
        chunk = sock.recv(4096)
        if not chunk:
            break
        rest += chunk
    return len(rest)


def run_keepalive(port, tls=False, workers=4):
    per = COUNT // workers
    errors = []

    def worker():
        try:
            raw = socket.create_connection(('127.0.0.1', port), timeout=5)
            if tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.set_alpn_protocols(['http/1.1'])
                s = ctx.wrap_socket(raw, server_hostname='alpha.local')
            else:
                s = raw
            for _ in range(per):
                http_request(s)
            s.close()
        except Exception as e:
            errors.append(e)

    t0 = time.perf_counter()
    th = [threading.Thread(target=worker) for _ in range(workers)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    dt = time.perf_counter() - t0
    if errors:
        raise errors[0]
    n = per * workers
    return n / dt, (n * (len(BODY) + 80)) / dt / (1024 * 1024)


def main():
    size = os.path.getsize(WS)
    report('binary_bytes', size)
    root = os.path.join(TMP, 'root')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(BODY)
    conf = ('workers 1\n'
            'server {\n'
            '    listen 127.0.0.1:%d\n'
            '    tls_listen 127.0.0.1:%d\n'
            '    root %s\n'
            '    server_name alpha.local\n'
            '    tls_cert %s\n'
            '    tls_key %s\n'
            '    http2 1\n'
            '    http2_prior_knowledge 1\n'
            '    quic_listen 127.0.0.1:%d\n'
            '    log_level silent\n'
            '}\n' % (TCP_PORT, TLS_PORT, root, CERT, KEY, QUIC_PORT))
    path = os.path.join(TMP, 'bench.conf')
    with open(path, 'w') as f:
        f.write(conf)
    lf = open(os.path.join(TMP, 'bench.log'), 'wb')
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf,
                         start_new_session=True)
    try:
        for _ in range(80):
            try:
                s = socket.create_connection(('127.0.0.1', TCP_PORT), timeout=0.2)
                s.close()
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.2)
        try:
            with open('/proc/%d/status' % p.pid) as f:
                for line in f:
                    if line.startswith('VmRSS:'):
                        report('idle_rss_kb', int(line.split()[1]))
        except OSError:
            pass
        rps, mbps = run_keepalive(TCP_PORT, False)
        report('h1_keepalive_rps', '%.0f' % rps)
        report('h1_keepalive_mib_s', '%.1f' % mbps)
        rps_tls, mbps_tls = run_keepalive(TLS_PORT, True)
        report('tls13_keepalive_rps', '%.0f' % rps_tls)
        report('tls13_keepalive_mib_s', '%.1f' % mbps_tls)
        features = subprocess.check_output([WS, '--tls-features'], text=True,
                                           timeout=10)
        if 'quic_tls=1' in features:
            prefix = os.path.join(os.path.expanduser('~'), '.local',
                                  'openssl-4.1.1')
            ossl = os.path.join(prefix, 'bin', 'openssl')
            if os.path.isfile(ossl):
                env = dict(os.environ)
                env['LD_LIBRARY_PATH'] = (os.path.join(prefix, 'lib') + ':' +
                                          env.get('LD_LIBRARY_PATH', ''))
                n = 10
                t0 = time.perf_counter()
                ok = 0
                for _ in range(n):
                    r = subprocess.run(
                        [ossl, 's_client', '-quic', '-alpn', 'h3',
                         '-connect', '127.0.0.1:%d' % QUIC_PORT, '-brief'],
                        stdin=subprocess.DEVNULL, capture_output=True,
                        text=True, timeout=8, env=env)
                    if r.returncode == 0 and 'CONNECTION ESTABLISHED' in \
                            (r.stdout + r.stderr):
                        ok += 1
                dt = (time.perf_counter() - t0) / n * 1000
                report('quic_handshake_ms_avg',
                       '%.1f' % dt)
                report('quic_handshakes_ok', '%d/%d' % (ok, n))
        report('server_alive', '1' if p.poll() is None else '0')
    finally:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=3)
        except Exception:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        lf.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
