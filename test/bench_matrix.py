#!/usr/bin/env python3
"""Broad Minnow benchmark matrix and multi-server comparison.

Unlike a single best-case throughput number, this matrix exercises:
  - keep-alive concurrency sweep (c=1/20/100/200) and connection churn;
  - cached 64 KiB, streamed 1 MiB, 404, 304, byte-range and gzip paths;
  - API-gateway auth+response-transform and HMAC request-signing paths;
  - TLS 1.3 keep-alive via ab (when the local ab supports SSL);
  - worker-process scaling (1 vs 2 workers by default);
  - observed tail-latency percentiles via wrk when installed (wrk is a
    closed-loop load generator; values are NOT coordinated-omission-corrected);
  - side-by-side HTTP/1 static/path comparison against nginx and Caddy with
    logging disabled on all servers and equivalent one-worker configs.

Requires `ab` for the matrix; nginx/Caddy/wrk sections skip cleanly when the
binary is absent. Usage:
  python3 test/bench_matrix.py ./minnow [--requests N] [--rounds R]
      [--workers-sweep 1,2] [--wrk-duration D] [--json FILE] [--quick]
"""
import argparse
import gzip
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time

from sign_load import run_signed_wrk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASS = 0
FAIL = 0


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('MATRIX-PASS ' + name + ((' ' + detail) if detail else ''),
          flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('MATRIX-FAIL ' + name + ((' ' + detail) if detail else ''),
          flush=True)


def skip(name, detail=''):
    print('MATRIX-SKIP ' + name + ((' ' + detail) if detail else ''),
          flush=True)


def wait_port(port, proc, timeout=12.0, tls=False):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            if tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                raw = socket.create_connection(('127.0.0.1', port),
                                               timeout=0.3)
                s = ctx.wrap_socket(raw, server_hostname='alpha.local')
                s.close()
            else:
                s = socket.create_connection(('127.0.0.1', port), timeout=0.3)
                s.close()
            return True
        except OSError:
            time.sleep(0.04)
        except Exception:
            time.sleep(0.04)
    return False


def stop_proc(proc, ports):
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    for p in ports:
        subprocess.run(['fuser', '-k', '%d/tcp' % p],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['fuser', '-k', '%d/udp' % p],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_root(root):
    os.makedirs(root, exist_ok=True)
    idx = b'x' * 1024
    medium = bytes(((i * 17 + 3) & 255) for i in range(64 * 1024))
    large = bytes(((i * 29 + 7) & 255) for i in range(1024 * 1024))
    gz_body = (b'<p>compressible minnow benchmark payload</p>\n' * 100)
    pre = (b'precompressed sidecar payload line\n' * 200)
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(idx)
    with open(os.path.join(root, 'medium.bin'), 'wb') as f:
        f.write(medium)
    with open(os.path.join(root, 'large.bin'), 'wb') as f:
        f.write(large)
    with open(os.path.join(root, 'gzip.html'), 'wb') as f:
        f.write(gz_body)
    with open(os.path.join(root, 'pre.txt'), 'wb') as f:
        f.write(pre)
    with open(os.path.join(root, 'pre.txt.gz'), 'wb') as f:
        f.write(gzip.compress(pre, mtime=0))
    return idx


def make_minnow_conf(path, root, ports, workers=1, tls=True):
    p_plain, p_gw, p_sign, p_tls = ports
    conf = '''workers %d
max_connections 4096
admin_listen none
server {
    listen 127.0.0.1:%d
    root %s
    log_level silent
}
server {
    listen 127.0.0.1:%d
    root %s
    log_level silent
    api_auth 1
    api_key matrix matrix-secret
    response_header_set X-Matrix-Key $api_key_id
}
server {
    listen 127.0.0.1:%d
    root %s
    log_level silent
    request_signing 1
    signing_key matrix-sign matrix-secret-key
    signing_max_skew 300
}
''' % (workers, p_plain, root, p_gw, root, p_sign, root)
    if tls:
        conf += '''server {
    tls_listen 127.0.0.1:%d
    root %s
    server_name alpha.local
    tls_cert %s
    tls_key %s
    log_level silent
}
''' % (p_tls, root, os.path.join(ROOT, 'test', 'tls', 'alpha.crt'),
       os.path.join(ROOT, 'test', 'tls', 'alpha.key'))
    with open(path, 'w') as f:
        f.write(conf)


def start_minnow(ws, conf, ports, tmp, tag, tls_port=None):
    logp = os.path.join(tmp, 'minnow-%s.log' % tag)
    log = open(logp, 'wb')
    proc = subprocess.Popen([ws, conf], stdout=log, stderr=log,
                            start_new_session=True)
    ok_all = wait_port(ports[0], proc)
    if ok_all and len(ports) > 1:
        ok_all = wait_port(ports[1], proc) and ok_all
    if ok_all and len(ports) > 2:
        ok_all = wait_port(ports[2], proc) and ok_all
    if ok_all and tls_port:
        ok_all = wait_port(tls_port, proc, tls=True) and ok_all
    if not ok_all:
        tail = open(logp, errors='replace').read()[-300:]
        stop_proc(proc, list(ports) + ([tls_port] if tls_port else []))
        log.close()
        raise RuntimeError('minnow failed to start: ' + tail)
    return proc, log


def raw_http(port, path='/', headers=None, tls=False, timeout=4.0):
    headers = headers or []
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(('127.0.0.1', port), timeout=timeout)
        s = ctx.wrap_socket(raw, server_hostname='alpha.local')
    else:
        s = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    lines = ['GET %s HTTP/1.1' % path, 'Host: alpha.local',
             'Connection: close'] + ['%s: %s' % kv for kv in headers]
    s.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode())
    data = b''
    while True:
        try:
            c = s.recv(65536)
        except socket.timeout:
            break
        if not c:
            break
        data += c
    if b'\r\n\r\n' not in data:
        s.close()
        return 0, {}, b''
    head, body = data.split(b'\r\n\r\n', 1)
    ls = head.split(b'\r\n')
    try:
        status = int(ls[0].split()[1])
    except Exception:
        status = 0
    hdrs = {}
    for line in ls[1:]:
        if b':' in line:
            k, v = line.split(b':', 1)
            hdrs[k.decode('latin1').strip().lower()] = \
                v.decode('latin1').strip()
    cl = int(hdrs.get('content-length', '0') or '0')
    while len(body) < cl:
        try:
            c = s.recv(65536)
        except Exception:
            break
        if not c:
            break
        body += c
    s.close()
    return status, hdrs, body[:cl]


def _ab_argv(url, n, c, keepalive=True, headers=None):
    ab = shutil.which('ab')
    if not ab:
        raise RuntimeError('ab not installed')
    cmd = [ab]
    if keepalive:
        cmd.append('-k')
    cmd += ['-q', '-n', str(n), '-c', str(c)]
    for h in headers or []:
        cmd += ['-H', h]
    cmd.append(url)
    return cmd


def _parse_ab(out, n):
    mr = re.search(r'Requests per second:\s+([0-9.]+)', out)
    mt = re.search(r'Time per request:\s+([0-9.]+)\s+\[ms\]\s+\(mean\)', out)
    mc = re.search(r'Complete requests:\s+([0-9]+)', out)
    mf = re.search(r'Failed requests:\s+([0-9]+)', out)
    mti = re.search(r'Time taken for tests:\s+([0-9.]+)\s+seconds', out)
    if not mr or not mt or not mti:
        raise RuntimeError('cannot parse ab output')
    complete = int(mc.group(1)) if mc else n
    failed = int(mf.group(1)) if mf else 0
    if complete != n or failed:
        raise RuntimeError('ab complete=%d/%d failed=%d' %
                           (complete, n, failed))
    return float(mr.group(1)), float(mt.group(1)), float(mti.group(1))


def run_ab(url, n, c, keepalive=True, headers=None, timeout=120):
    cmd = _ab_argv(url, n, c, keepalive, headers)
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=max(30, timeout))
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout)[-240:])
    rps, mean, _ = _parse_ab(r.stdout, n)
    return rps, mean


def run_multi_ab(url, n_each, c_each, clients, keepalive=True, headers=None,
                 timeout=120):
    """Run several concurrent ab processes (aggregate client pressure, needed
    to keep multi-worker server comparisons from being client-bound)."""
    procs = []
    for _ in range(clients):
        cmd = _ab_argv(url, n_each, c_each, keepalive, headers)
        procs.append(subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True))
    outs = []
    max_secs = 0.0
    for q in procs:
        out, err = q.communicate(timeout=max(30, timeout))
        if q.returncode != 0:
            raise RuntimeError((err or out)[-240:])
        rps, mean, secs = _parse_ab(out, n_each)
        outs.append(rps)
        max_secs = max(max_secs, secs)
    if max_secs <= 0:
        raise RuntimeError('invalid elapsed time')
    return (clients * n_each) / max_secs, 0.0


def sign_headers(path='/', method='GET', body=b''):
    ts = str(int(time.time()))
    canon = ('%s\n%s\n%s\n%s\n%s' % (
        method, path, ts, hashlib.sha256(body).hexdigest(),
        'matrix-sign')).encode()
    sig = hmac.new(b'matrix-secret-key', canon, hashlib.sha256).hexdigest()
    return ['X-MF-Key-Id: matrix-sign', 'X-MF-Timestamp: ' + ts,
            'X-MF-Signature: v1=' + sig]


def median_result(vals):
    return {
        'rps': float(statistics.median([v[0] for v in vals])),
        'mean_ms': float(statistics.median([v[1] for v in vals])),
    }


def run_spec(fn, rounds):
    vals = []
    for _ in range(rounds):
        vals.append(fn())
    return median_result(vals)


def parse_wrk_time(tok, unit):
    v = float(tok)
    if unit == 'ms':
        return v * 1000.0
    if unit == 's':
        return v * 1000000.0
    return v


def parse_wrk(out):
    res = {}
    m = re.search(r'Requests/sec:\s+([0-9.]+)', out)
    if not m:
        raise RuntimeError('wrk did not report Req/sec: ' + out[-200:])
    res['rps'] = float(m.group(1))
    for pct in (50, 75, 90, 99):
        m = re.search(r'^\s*%d%%\s+([0-9.]+)(us|ms|s)' % pct, out,
                      re.M)
        if m:
            res['p%d_us' % pct] = parse_wrk_time(m.group(1), m.group(2))
    m = re.search(r'Latency\s+[0-9.]+(?:us|ms|s)\s+[0-9.]+(?:us|ms|s)\s+'
                  r'([0-9.]+)(us|ms|s)', out)
    if m:
        res['max_us'] = parse_wrk_time(m.group(1), m.group(2))
    m = re.search(r'Socket errors:\s*connect\s+(\d+),\s*read\s+(\d+),'
                  r'\s*write\s+(\d+),\s*timeout\s+(\d+)', out)
    res['socket_errors'] = sum(int(x) for x in m.groups()) if m else 0
    m = re.search(r'Non-2xx or 3xx responses:\s+(\d+)', out)
    res['non2xx'] = int(m.group(1)) if m else 0
    return res


def run_wrk(wrk, url, duration, script=None, threads=1, conns=20):
    cmd = [wrk, '-t', str(threads), '-c', str(conns),
           '-d', '%ds' % max(1, int(duration)), '--latency']
    if script:
        cmd += ['-s', script]
    cmd.append(url)
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=max(30, duration * 3 + 10))
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout)[-240:])
    return parse_wrk(r.stdout)


def find_tool(env_name, name, extra_paths=()):
    p = os.environ.get(env_name) or shutil.which(name)
    if p:
        return p
    for cand in extra_paths:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


# Helper matching the closure calls above: run_ab(url, path, c, n, keepalive,
# headers) where `url` is the scheme+host+port (without path).
def _ab(url, path, c, n, keepalive=True, headers=None):
    return run_ab(url + path, n, c, keepalive=keepalive, headers=headers)


def bench_minnow(ws, root, tmp, args, idx_body):
    ports = (18250, 18251, 18252, 18253)
    use_tls = not args.no_tls
    conf = os.path.join(tmp, 'combo.conf')
    make_minnow_conf(conf, root, ports, workers=1, tls=use_tls)
    proc, log = start_minnow(ws, conf, ports[:3], tmp, 'combo',
                             tls_port=ports[3] if use_tls else None)
    results = {}
    try:
        checks = [
            ('plain', ports[0], '/', [], False, 200, None),
            ('notfound', ports[0], '/no-such-file', [], False, 404, None),
            ('conditional', ports[0], '/',
             [('If-Modified-Since', 'Fri, 01 Jan 2100 00:00:00 GMT')],
             False, 304, None),
            ('range', ports[0], '/', [('Range', 'bytes=0-511')],
             False, 206, None),
            ('gzip-dyn', ports[0], '/gzip.html',
             [('Accept-Encoding', 'gzip')], False, 200, 'gzip'),
            ('gzip-sidecar', ports[0], '/pre.txt',
             [('Accept-Encoding', 'gzip')], False, 200, 'gzip'),
            ('gateway', ports[1], '/',
             [('X-API-Key', 'matrix-secret')], False, 200, None),
            ('signing', ports[2], '/', [], False, 200, None),
        ]
        if use_tls:
            checks.append(('tls', ports[3], '/', [], True, 200, None))
        all_ok = True
        for name, port, path, headers, is_tls, want, enc in checks:
            if name == 'signing':
                headers = [(h.split(':', 1)[0], h.split(':', 1)[1].strip())
                           for h in sign_headers(path)]
            st, h, b = raw_http(port, path, headers, tls=is_tls)
            okc = st == want
            if name == 'plain':
                okc = okc and b == idx_body
            if enc:
                okc = okc and h.get('content-encoding') == enc
            if name == 'gateway':
                okc = okc and h.get('x-matrix-key') == 'matrix'
            if name == 'range':
                okc = okc and len(b) == 512
            if not okc:
                all_ok = False
                bad('preflight-' + name, 'status=%d hdr=%s len=%d' %
                    (st, h.get('content-encoding'), len(b)))
        if all_ok:
            ok('preflight-scenarios')

        req = args.requests
        rnd = args.rounds
        base = lambda p: 'http://127.0.0.1:%d' % p
        # Warm the server, ab client and static cache entries before timing.
        try:
            _ab(base(ports[0]), '/', 20, 2000, True)
            _ab(base(ports[0]), '/medium.bin', 20, 400, True)
            _ab(base(ports[0]), '/large.bin', 4, 64, True)
        except Exception:
            pass
        specs = [
            ('static_1k_c1', lambda: _ab(base(ports[0]), '/', 1,
                                         min(1200, req), True)),
            ('static_1k_c20', lambda: _ab(base(ports[0]), '/', 20,
                                          req, True)),
            ('static_1k_c100', lambda: _ab(base(ports[0]), '/', 100,
                                           req, True)),
            ('static_1k_c200', lambda: _ab(base(ports[0]), '/', 200,
                                           min(2 * req, 6000), True)),
            ('churn_1k_c20', lambda: _ab(base(ports[0]), '/', 20,
                                         min(1500, req), False)),
            ('medium_64k_c20', lambda: _ab(base(ports[0]), '/medium.bin',
                                           20, min(1200, req), True)),
            ('large_1m_c8', lambda: _ab(base(ports[0]), '/large.bin',
                                        8, max(120, min(350, req // 8)),
                                        True)),
            ('notfound_404_c20', lambda: _ab(base(ports[0]),
                                             '/no-such-file', 20,
                                             min(1500, req), True)),
            ('cond_304_c20', lambda: _ab(
                base(ports[0]), '/', 20, min(1500, req), True,
                ['If-Modified-Since: Fri, 01 Jan 2100 00:00:00 GMT'])),
            ('range_206_c20', lambda: _ab(
                base(ports[0]), '/', 20, min(1500, req), True,
                ['Range: bytes=0-511'])),
            ('gzip_dynamic_c20', lambda: _ab(
                base(ports[0]), '/gzip.html', 20, min(1500, req), True,
                ['Accept-Encoding: gzip'])),
            ('gzip_sidecar_c20', lambda: _ab(
                base(ports[0]), '/pre.txt', 20, min(1500, req), True,
                ['Accept-Encoding: gzip'])),
            ('gateway_auth_xform_c20', lambda: _ab(
                base(ports[1]), '/', 20, min(1500, req), True,
                ['X-API-Key: matrix-secret'])),
        ]
        if use_tls:
            specs.append((
                'tls_1k_c20',
                lambda: run_ab('https://127.0.0.1:%d/' % ports[3],
                               min(1500, req), 20, True,
                               ['Host: alpha.local'])))
        # run_ab(url, n, c...): adapt _ab for keepalive flag/headers; the
        # tls entry calls run_ab directly with the right argument order.
        results['scenarios'] = {}
        for name, fn in specs:
            try:
                r = run_spec(fn, rnd)
                results['scenarios'][name] = r
                ok(name, 'rps=%.0f mean_ms=%.3f' %
                   (r['rps'], r['mean_ms']))
            except Exception as e:
                bad(name, str(e)[:200])
                results['scenarios'][name] = {'error': str(e)[:200]}

        # Tail latency with wrk (closed-loop observations; see docstring).
        wrk = find_tool('WRK', 'wrk')
        if wrk and not args.no_wrk:
            results['wrk'] = {}
            dur = args.wrk_duration
            try:
                st_res = run_wrk(wrk, 'http://127.0.0.1:%d/' % ports[0],
                                 dur, threads=1, conns=20)
                if st_res['socket_errors'] or st_res['non2xx']:
                    raise RuntimeError('wrk errors: %s' % st_res)
                results['wrk']['static_1k_c20'] = st_res
                ok('wrk-static_1k_c20',
                   'rps=%.0f p50=%.0fus p99=%.0fus max=%.0fus' %
                   (st_res['rps'], st_res.get('p50_us', 0),
                    st_res.get('p99_us', 0), st_res.get('max_us', 0)))
            except Exception as e:
                bad('wrk-static_1k_c20', str(e)[:200])
            lua = os.path.join(tmp, 'mixed.lua')
            with open(lua, 'w') as f:
                f.write('''local paths = {"/", "/medium.bin", "/large.bin", '''
                        '''"/gzip.html", "/pre.txt"}
local n = #paths
local i = 0
function request()
  local p = paths[(i % n) + 1]
  i = i + 1
  if p == "/gzip.html" or p == "/pre.txt" then
    return wrk.format("GET", p, {["Accept-Encoding"] = "gzip"})
  end
  return wrk.format("GET", p)
end
''')
            try:
                mx = run_wrk(wrk, 'http://127.0.0.1:%d/' % ports[0],
                             dur, script=lua, threads=1, conns=20)
                if mx['socket_errors'] or mx['non2xx']:
                    raise RuntimeError('wrk mixed errors: %s' % mx)
                results['wrk']['mixed_c20'] = mx
                ok('wrk-mixed_c20',
                   'rps=%.0f p50=%.0fus p99=%.0fus max=%.0fus' %
                   (mx['rps'], mx.get('p50_us', 0), mx.get('p99_us', 0),
                    mx.get('max_us', 0)))
            except Exception as e:
                bad('wrk-mixed_c20', str(e)[:200])
            # HMAC signing path with fresh unique signatures per request
            # (replaying one static signature is rejected by design).
            try:
                r = run_spec(
                    lambda: run_signed_wrk(
                        wrk, ports[2], '/index.html',
                        duration=args.wrk_duration, conns=20),
                    rnd)
                results['scenarios']['gateway_signing_c20'] = r
                ok('gateway_signing_c20',
                   'rps=%.0f mean_ms=%.3f' % (r['rps'], r['mean_ms']))
            except Exception as e:
                bad('gateway_signing_c20', str(e)[:200])
        elif not args.no_wrk:
            skip('wrk-tail-latency', 'wrk not installed (set WRK=...)')

        # Active RSS after all scenarios (server still running).
        try:
            for line in open('/proc/%d/status' % proc.pid):
                if line.startswith('VmRSS:'):
                    results['active_rss_kb'] = int(line.split()[1])
                    break
        except OSError:
            pass
    finally:
        stop_proc(proc, list(ports))
        log.close()

    # Worker-process scaling sweep on static paths.
    workers_list = [int(x) for x in args.workers_sweep.split(',')
                    if x.strip()]
    if workers_list:
        sweep = {}
        for wi, workers in enumerate(workers_list):
            wports = (18254 + wi * 4, 18255 + wi * 4, 18256 + wi * 4,
                      18257 + wi * 4)
            wconf = os.path.join(tmp, 'workers%d.conf' % workers)
            make_minnow_conf(wconf, root, wports, workers=workers,
                             tls=False)
            proc = log = None
            try:
                proc, log = start_minnow(ws, wconf, wports[:3], tmp,
                                         'w%d' % workers)
                try:
                    _ab('http://127.0.0.1:%d' % wports[0], '/', 20, 2000,
                        True)
                except Exception:
                    pass
                n_each = max(12000, args.requests)
                url = 'http://127.0.0.1:%d/' % wports[0]
                r80 = run_spec(
                    lambda: run_multi_ab(url, n_each, 20, 4, True),
                    max(2, args.rounds))
                r200 = run_spec(
                    lambda: run_multi_ab(url, n_each, 50, 4, True),
                    max(2, args.rounds))
                sweep[str(workers)] = {
                    'multi_4x20': dict(r80, clients=4, c_each=20),
                    'multi_4x50': dict(r200, clients=4, c_each=50),
                }
                ok('workers-%d' % workers,
                   '4x20=%.0f 4x50=%.0f rps' %
                   (r80['rps'], r200['rps']))
            except Exception as e:
                bad('workers-%d' % workers, str(e)[:200])
            finally:
                if proc is not None:
                    stop_proc(proc, list(wports))
                if log is not None:
                    log.close()
        results['workers'] = sweep
    return results


def write_nginx_conf(path, pref, root, port):
    for d in ('logs', 'temp'):
        os.makedirs(os.path.join(pref, d), exist_ok=True)
    with open(path, 'w') as f:
        f.write('''worker_processes 1;
daemon off;
master_process off;
pid %s/nginx.pid;
error_log %s/logs/error.log warn;
events { worker_connections 4096; }
http {
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    client_body_temp_path %s/temp;
    proxy_temp_path %s/temp;
    fastcgi_temp_path %s/temp;
    uwsgi_temp_path %s/temp;
    scgi_temp_path %s/temp;
    server {
        listen 127.0.0.1:%d;
        root %s;
        location / { try_files $uri =404; }
    }
}
''' % (pref, pref, pref, pref, pref, pref, pref, port, root))


def write_caddy_conf(path, root, port):
    with open(path, 'w') as f:
        f.write('''{
    auto_https off
    admin off
}
:%d {
    root * %s
    file_server
}
''' % (port, root))


def find_nginx():
    return os.environ.get('NGINX') or shutil.which('nginx') or (
        '/usr/sbin/nginx' if os.path.isfile('/usr/sbin/nginx') else None)


def find_caddy():
    caddy = os.environ.get('CADDY') or shutil.which('caddy')
    if not caddy:
        cand = os.path.expanduser('~/.local/bin/caddy')
        if os.path.isfile(cand):
            caddy = cand
    return caddy


def run_compare(ws, root, tmp, args):
    ports = {'minnow': 18270, 'nginx': 18271, 'caddy': 18272}
    procs = {}
    logs = {}
    results = {}
    try:
        mconf = os.path.join(tmp, 'compare-minnow.conf')
        make_minnow_conf(mconf, root, (ports['minnow'], 18273, 18274, 18275),
                         workers=1, tls=False)
        logp = os.path.join(tmp, 'compare-minnow.log')
        logs['minnow'] = open(logp, 'wb')
        procs['minnow'] = subprocess.Popen(
            [ws, mconf], stdout=logs['minnow'], stderr=logs['minnow'],
            start_new_session=True)
        if not wait_port(ports['minnow'], procs['minnow']):
            raise RuntimeError('minnow failed to start: ' +
                               open(logp, errors='replace').read()[-200:])
        nginx = find_nginx()
        if nginx:
            pref = os.path.join(tmp, 'nginx')
            nconf = os.path.join(pref, 'nginx.conf')
            write_nginx_conf(nconf, pref, root, ports['nginx'])
            logs['nginx'] = open(os.path.join(tmp, 'compare-nginx.log'), 'wb')
            procs['nginx'] = subprocess.Popen(
                [nginx, '-p', pref, '-c', nconf, '-e', 'stderr'],
                stdout=logs['nginx'], stderr=logs['nginx'],
                start_new_session=True)
            if not wait_port(ports['nginx'], procs['nginx']):
                raise RuntimeError('nginx failed to start: ' +
                                   open(os.path.join(tmp, 'compare-nginx.log'),
                                        errors='replace').read()[-200:])
        else:
            skip('compare-nginx', 'nginx not installed')
        caddy = find_caddy()
        if caddy:
            cconf = os.path.join(tmp, 'compare-Caddyfile')
            write_caddy_conf(cconf, root, ports['caddy'])
            logs['caddy'] = open(os.path.join(tmp, 'compare-caddy.log'), 'wb')
            procs['caddy'] = subprocess.Popen(
                [caddy, 'run', '--config', cconf, '--adapter', 'caddyfile'],
                stdout=logs['caddy'], stderr=logs['caddy'],
                start_new_session=True)
            if not wait_port(ports['caddy'], procs['caddy'], 20):
                raise RuntimeError('caddy failed to start: ' +
                                   open(os.path.join(tmp, 'compare-caddy.log'),
                                        errors='replace').read()[-200:])
        else:
            skip('compare-caddy', 'caddy not installed')
        req = args.requests
        crnd = max(2, args.compare_rounds)
        scenarios = [
            ('static_1k_c1', '/', 1, min(1000, req), True, None),
            ('static_1k_c20', '/', 20, req, True, None),
            ('static_1k_c100', '/', 100, req, True, None),
            ('churn_1k_c20', '/', 20, min(1500, req), False, None),
            ('medium_64k_c20', '/medium.bin', 20, min(1200, req), True, None),
            ('large_1m_c8', '/large.bin', 8, max(120, min(300, req // 8)),
             True, None),
            ('large_1m_multi_4x8', '/large.bin', 8, 1000, True, None),
            ('notfound_404_c20', '/no-such-file', 20, min(1500, req),
             True, None),
            ('range_206_c20', '/', 20, min(1500, req), True,
             ['Range: bytes=0-511']),
            ('cond_304_c20', '/', 20, min(1500, req), True,
             ['If-Modified-Since: Fri, 01 Jan 2100 00:00:00 GMT']),
        ]
        results = {name: {} for name, *_ in scenarios}
        for server, port in ports.items():
            if server not in procs:
                continue
            try:
                run_ab('http://127.0.0.1:%d/' % port, 1000, 20)
                run_ab('http://127.0.0.1:%d/medium.bin' % port, 300, 20)
            except Exception:
                pass
        for sc, path, c, n, keep, headers in scenarios:
            for server, port in ports.items():
                if server not in procs:
                    continue
                try:
                    if sc == 'large_1m_multi_4x8':
                        r = run_spec(
                            lambda s=server, p=port:
                                run_multi_ab('http://127.0.0.1:%d%s' % (p, path),
                                             n, c, 4),
                            crnd)
                    else:
                        r = run_spec(
                            lambda s=server, p=port:
                                run_ab('http://127.0.0.1:%d%s' % (p, path),
                                       n, c, keepalive=keep, headers=headers),
                            crnd)
                    results[sc][server] = r
                except Exception as e:
                    results[sc][server] = {'error': str(e)[:200]}
                    bad('compare-%s-%s' % (sc, server), str(e)[:160])
            line = '%-20s' % sc
            m = results[sc].get('minnow', {})
            if 'rps' in m:
                line += ' minnow=%.0f' % m['rps']
                for server in ('nginx', 'caddy'):
                    r = results[sc].get(server)
                    if r and 'rps' in r:
                        line += ' %s=%.0f (minnow %.2fx)' % (
                            server, r['rps'], m['rps'] / r['rps'])
            if 'error' not in m:
                ok('compare-' + sc, line)
            else:
                bad('compare-' + sc, str(m.get('error')))
    finally:
        for name in list(procs):
            stop_proc(procs[name],
                      [ports[name], 18273, 18274, 18275])
        for name in logs:
            logs[name].close()
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', nargs='?', default='./minnow')
    ap.add_argument('--requests', type=int, default=15000)
    ap.add_argument('--rounds', type=int, default=3)
    ap.add_argument('--compare-rounds', type=int, default=2)
    ap.add_argument('--workers-sweep', default='1,2')
    ap.add_argument('--wrk-duration', type=float, default=2.0)
    ap.add_argument('--json', default='')
    ap.add_argument('--no-wrk', action='store_true')
    ap.add_argument('--no-compare', action='store_true')
    ap.add_argument('--no-tls', action='store_true')
    ap.add_argument('--quick', action='store_true')
    args = ap.parse_args()
    if args.quick:
        args.requests = min(args.requests, 3000)
        args.rounds = min(args.rounds, 2)
        args.compare_rounds = 2
        args.wrk_duration = min(args.wrk_duration, 1.0)
    ws = os.path.abspath(args.binary)
    if not os.path.isfile(ws):
        print('missing minnow: ' + args.binary)
        return 2
    if not shutil.which('ab'):
        print('MATRIX-SKIP ab is not installed')
        return 2
    tmp = tempfile.mkdtemp(prefix='minnow-matrix-')
    root = os.path.join(tmp, 'root')
    idx_body = make_root(root)
    out = {
        'git': subprocess.run(
            ['git', '-C', ROOT, 'rev-parse', '--short', 'HEAD'],
            stdout=subprocess.PIPE, text=True).stdout.strip() or 'unknown',
        'host': platform.platform(),
        'cpus': os.cpu_count(),
        'requests': args.requests,
        'rounds': args.rounds,
    }
    try:
        out['minnow'] = bench_minnow(ws, root, tmp, args, idx_body)
        if not args.no_compare:
            out['compare'] = run_compare(ws, root, tmp, args)
    except Exception as e:
        bad('matrix-fatal', str(e)[:300])
    if args.json:
        with open(args.json, 'w') as f:
            json.dump(out, f, indent=2, sort_keys=True)
            f.write('\n')
        ok('json-written', args.json)
    shutil.rmtree(tmp, ignore_errors=True)
    print('bench matrix: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
