#!/usr/bin/env python3
"""Comprehensive Minnow performance benchmark suite.

Measures static HTTP/1.1 keep-alive throughput/latency across concurrency
levels, connection churn, large-file streaming, API-gateway auth overhead,
server CPU time, syscall counts via strace, and calls bench_probe.py for
binary size / idle RSS / TLS / QUIC metrics. Supports JSON snapshots and
before/after comparison so each major change can be measured consistently.

Usage:
  python3 test/perf_suite.py ./minnow [--requests N] [--rounds R]
      [--json FILE] [--compare BEFORE.json] [--no-syscalls] [--no-probe]
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

from sign_load import run_signed_wrk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 18240
GW_PORT = 18241
SIGN_PORT = 18242
PASS = 0
FAIL = 0


def ok(msg):
    global PASS
    PASS += 1
    print('PERF-PASS ' + msg, flush=True)


def bad(msg):
    global FAIL
    FAIL += 1
    print('PERF-FAIL ' + msg, flush=True)


def wait_port(port, proc, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.03)
    return False


def stop(proc, ports):
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=4)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    for p in ports:
        subprocess.run(['fuser', '-k', '%d/tcp' % p],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_ab(port, path='/', n=5000, c=20, keepalive=True, headers=None):
    ab = shutil.which('ab')
    if not ab:
        raise RuntimeError('ab not installed')
    cmd = [ab]
    if keepalive:
        cmd.append('-k')
    cmd += ['-q', '-n', str(n), '-c', str(c)]
    for h in headers or []:
        cmd += ['-H', h]
    cmd.append('http://127.0.0.1:%d%s' % (port, path))
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=max(60, n // 20))
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout)[-300:])
    out = r.stdout
    mr = re.search(r'Requests per second:\s+([0-9.]+)', out)
    mt = re.search(r'Time per request:\s+([0-9.]+)\s+\[ms\]\s+\(mean\)', out)
    mf = re.search(r'Failed requests:\s+([0-9]+)', out)
    if not mr or not mt:
        raise RuntimeError('unable to parse ab output')
    failed = int(mf.group(1)) if mf else 0
    if failed:
        raise RuntimeError('ab reported %d failed requests' % failed)
    return float(mr.group(1)), float(mt.group(1))


def proc_cpu_ms(pid):
    try:
        s = open('/proc/%d/stat' % pid, 'r').read().split()
        # fields 14/15 (utime/stime) + 16/17 (cutime/cstime), 1-based
        ticks = sum(int(s[i]) for i in (13, 14, 15, 16))
        return ticks * 1000.0 / os.sysconf('SC_CLK_TCK')
    except Exception:
        return None


def start_server(ws, conf, logpath, under_strace=False):
    log = open(logpath, 'wb')
    cmd = [ws, conf]
    if under_strace:
        st = shutil.which('strace')
        if not st:
            log.close()
            return None, None
        cmd = [st, '-f', '-c', '-o', logpath + '.strace', ws, conf]
    proc = subprocess.Popen(cmd, stdout=log, stderr=log,
                            start_new_session=True)
    return proc, log


def parse_strace(path):
    counts = {}
    try:
        txt = open(path, errors='replace').read()
    except OSError:
        return counts
    for line in txt.splitlines():
        toks = line.split()
        if len(toks) < 5:
            continue
        try:
            calls = int(toks[3])
        except ValueError:
            continue
        name = toks[-1]
        if name == 'syscall' or name == 'total':
            continue
        counts[name] = counts.get(name, 0) + calls
    return counts


def parse_bench_probe(text):
    vals = {}
    for line in text.splitlines():
        if line.startswith('BENCH '):
            for tok in line[6:].split():
                if '=' in tok:
                    k, v = tok.split('=', 1)
                    try:
                        vals['probe_' + k] = float(v)
                    except ValueError:
                        vals['probe_' + k] = v
    return vals


def med3(vals):
    return float(statistics.median(vals))


def signed_headers(method='GET', path='/', body=b''):
    ts = str(int(time.time()))
    canon = ('%s\n%s\n%s\n%s\n%s' % (
        method, path, ts, hashlib.sha256(body).hexdigest(),
        'perf-sign')).encode()
    sig = hmac.new(b'perf-sign-secret', canon, hashlib.sha256).hexdigest()
    return ['X-MF-Key-Id: perf-sign', 'X-MF-Timestamp: ' + ts,
            'X-MF-Signature: v1=' + sig]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', nargs='?', default='./minnow')
    ap.add_argument('--requests', type=int, default=5000)
    ap.add_argument('--rounds', type=int, default=3)
    ap.add_argument('--json', default='')
    ap.add_argument('--compare', default='')
    ap.add_argument('--no-syscalls', action='store_true')
    ap.add_argument('--no-probe', action='store_true')
    ap.add_argument('--workers', type=int, default=1)
    args = ap.parse_args()
    ws = os.path.abspath(args.binary)
    if not os.path.isfile(ws):
        # allow relative to current directory when invoked from elsewhere
        ws = os.path.abspath(args.binary)
    if not os.path.isfile(ws):
        print('missing minnow: ' + args.binary)
        return 2
    tmp = tempfile.mkdtemp(prefix='minnow-perf-')
    root = os.path.join(tmp, 'root')
    os.makedirs(root)
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(b'x' * 1024)
    with open(os.path.join(root, 'medium.bin'), 'wb') as f:
        f.write(os.urandom(64 * 1024))
    with open(os.path.join(root, 'large.bin'), 'wb') as f:
        f.write(os.urandom(1024 * 1024))
    with open(os.path.join(root, 'gzip.html'), 'wb') as f:
        f.write((b'<p>compressible minnow benchmark payload</p>\n' * 100))
    conf = os.path.join(tmp, 'perf.conf')
    with open(conf, 'w') as f:
        f.write('''workers %d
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
    api_key perf secret
    rate_limit 10000000 60 api_key
    response_header_set X-Perf-Key $api_key_id
}
server {
    listen 127.0.0.1:%d
    root %s
    log_level silent
    request_signing 1
    signing_key perf-sign perf-sign-secret
    signing_max_skew 300
}
''' % (args.workers, PORT, root, GW_PORT, root, SIGN_PORT, root))
    results = {'workers': args.workers, 'git': subprocess.run(
        ['git', '-C', ROOT, 'rev-parse', '--short', 'HEAD'],
        stdout=subprocess.PIPE, text=True).stdout.strip() or 'unknown'}
    logpath = os.path.join(tmp, 'server.log')
    proc, log = start_server(ws, conf, logpath)
    try:
        if not (proc and wait_port(PORT, proc) and wait_port(GW_PORT, proc)
                and wait_port(SIGN_PORT, proc)):
            bad('server-start')
            return 1
        ok('server-start')
        results['binary_bytes'] = os.path.getsize(ws)
        try:
            for line in open('/proc/%d/status' % proc.pid):
                if line.startswith('VmRSS:'):
                    results['idle_rss_kb'] = float(line.split()[1])
        except OSError:
            pass
        # warmup
        run_ab(PORT, '/', n=300, c=20)
        # small keep-alive throughput + CPU time
        rps_vals, ms_vals, cpu_vals = [], [], []
        n_small = args.requests
        for _ in range(args.rounds):
            c0 = proc_cpu_ms(proc.pid)
            rps, ms = run_ab(PORT, '/', n=n_small, c=20)
            c1 = proc_cpu_ms(proc.pid)
            rps_vals.append(rps)
            ms_vals.append(ms)
            if c0 is not None and c1 is not None:
                cpu_vals.append((c1 - c0) * 1000.0 / n_small)
        results['small_rps'] = med3(rps_vals)
        results['small_mean_ms'] = med3(ms_vals)
        if cpu_vals:
            results['small_cpu_us_per_req'] = med3(cpu_vals)
        ok('small-c20 rps=%.0f mean_ms=%.3f' %
           (results['small_rps'], results['small_mean_ms']))

        # keep-alive concurrency 1 latency
        rps1, ms1 = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/', n=min(2000, n_small), c=1)
            rps1.append(r)
            ms1.append(m)
        results['c1_rps'] = med3(rps1)
        results['c1_mean_ms'] = med3(ms1)
        ok('small-c1 rps=%.0f mean_ms=%.3f' %
           (results['c1_rps'], results['c1_mean_ms']))

        # keep-alive concurrency 100 throughput
        rps100, ms100 = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/', n=n_small, c=100)
            rps100.append(r)
            ms100.append(m)
        results['c100_rps'] = med3(rps100)
        results['c100_mean_ms'] = med3(ms100)
        ok('small-c100 rps=%.0f mean_ms=%.3f' %
           (results['c100_rps'], results['c100_mean_ms']))

        # higher concurrency pressure (backlog/queueing behavior)
        rps200, ms200 = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/', n=min(4000, n_small), c=200)
            rps200.append(r)
            ms200.append(m)
        results['c200_rps'] = med3(rps200)
        results['c200_mean_ms'] = med3(ms200)
        ok('small-c200 rps=%.0f mean_ms=%.3f' %
           (results['c200_rps'], results['c200_mean_ms']))

        # connection churn (no keep-alive)
        rpsc, msc = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/', n=min(2000, n_small), c=20,
                          keepalive=False)
            rpsc.append(r)
            msc.append(m)
        results['churn_rps'] = med3(rpsc)
        results['churn_mean_ms'] = med3(msc)
        ok('churn c20 rps=%.0f mean_ms=%.3f' %
           (results['churn_rps'], results['churn_mean_ms']))

        # medium 64 KiB cached file (writev zero-copy path)
        rpsm, msm = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/medium.bin', n=min(2000, n_small), c=20)
            rpsm.append(r)
            msm.append(m)
        results['medium_rps'] = med3(rpsm)
        results['medium_mib_s'] = results['medium_rps'] * 64.0 / 1024.0
        results['medium_mean_ms'] = med3(msm)
        ok('medium-64KiB c20 rps=%.0f MiB/s=%.1f' %
           (results['medium_rps'], results['medium_mib_s']))

        # large file (1 MiB) streaming path
        rpsl, msl = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/large.bin', n=300, c=8)
            rpsl.append(r)
            msl.append(m)
        results['large_rps'] = med3(rpsl)
        results['large_mib_s'] = results['large_rps']  # 1 MiB file
        ok('large-1MiB c8 rps=%.0f MiB/s=%.1f' %
           (results['large_rps'], results['large_mib_s']))

        # API gateway auth + response transform path
        rpsg, msg = [], []
        for _ in range(2):
            r, m = run_ab(GW_PORT, '/', n=min(2000, n_small), c=20,
                          headers=['X-API-Key: secret'])
            rpsg.append(r)
            msg.append(m)
        results['gateway_rps'] = med3(rpsg)
        results['gateway_mean_ms'] = med3(msg)
        ok('gateway-auth c20 rps=%.0f mean_ms=%.3f' %
           (results['gateway_rps'], results['gateway_mean_ms']))

        # 404 error path, conditional 304, byte range 206, dynamic gzip
        rps4, ms4 = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/no-such-file', n=min(2000, n_small), c=20)
            rps4.append(r)
            ms4.append(m)
        results['notfound_rps'] = med3(rps4)
        results['notfound_mean_ms'] = med3(ms4)
        ok('404 c20 rps=%.0f mean_ms=%.3f' %
           (results['notfound_rps'], results['notfound_mean_ms']))

        rps304, ms304 = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/', n=min(2000, n_small), c=20,
                          headers=['If-Modified-Since: Fri, 01 Jan 2100 '
                                   '00:00:00 GMT'])
            rps304.append(r)
            ms304.append(m)
        results['cond304_rps'] = med3(rps304)
        results['cond304_mean_ms'] = med3(ms304)
        ok('304 c20 rps=%.0f mean_ms=%.3f' %
           (results['cond304_rps'], results['cond304_mean_ms']))

        rps206, ms206 = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/', n=min(2000, n_small), c=20,
                          headers=['Range: bytes=0-511'])
            rps206.append(r)
            ms206.append(m)
        results['range206_rps'] = med3(rps206)
        results['range206_mean_ms'] = med3(ms206)
        ok('range206 c20 rps=%.0f mean_ms=%.3f' %
           (results['range206_rps'], results['range206_mean_ms']))

        rpsgz, msgz = [], []
        for _ in range(2):
            r, m = run_ab(PORT, '/gzip.html', n=min(2000, n_small), c=20,
                          headers=['Accept-Encoding: gzip'])
            rpsgz.append(r)
            msgz.append(m)
        results['gzip_rps'] = med3(rpsgz)
        results['gzip_mean_ms'] = med3(msgz)
        ok('gzip c20 rps=%.0f mean_ms=%.3f' %
           (results['gzip_rps'], results['gzip_mean_ms']))

        wrk = os.environ.get('WRK') or shutil.which('wrk')
        if not wrk:
            cand = os.path.expanduser('~/.local/bin/wrk')
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                wrk = cand
        if wrk:
            rpss, mss = [], []
            for _ in range(2):
                r, m = run_signed_wrk(wrk, SIGN_PORT, '/index.html',
                                      duration=1.0, conns=20,
                                      keyid='perf-sign',
                                      secret='perf-sign-secret')
                rpss.append(r)
                mss.append(m)
            results['signing_rps'] = med3(rpss)
            results['signing_mean_ms'] = med3(mss)
            ok('signing c20 rps=%.0f mean_ms=%.3f' %
               (results['signing_rps'], results['signing_mean_ms']))
        else:
            print('PERF-SKIP signing (wrk not installed)', flush=True)

        # active RSS after the workload (compare with idle_rss_kb below)
        try:
            for line in open('/proc/%d/status' % proc.pid):
                if line.startswith('VmRSS:'):
                    results['active_rss_kb'] = float(line.split()[1])
                    break
        except OSError:
            pass
    finally:
        stop(proc, (PORT, GW_PORT, SIGN_PORT))
        log.close()

    # syscall profile over a controlled 1000-request run
    if not args.no_syscalls and shutil.which('strace'):
        slog = os.path.join(tmp, 'strace.log')
        sproc, sl = start_server(ws, conf, slog, under_strace=True)
        try:
            if sproc and wait_port(PORT, sproc):
                run_ab(PORT, '/', n=1000, c=20)
                stop(sproc, (PORT, GW_PORT, SIGN_PORT))
                sc = parse_strace(slog + '.strace')
                results['syscalls_1000req'] = sc
                keys = ['epoll_ctl', 'openat', 'fstat', 'newfstatat', 'close',
                        'read', 'write', 'writev', 'sendfile', 'splice',
                        'epoll_wait']
                summary = ' '.join('%s=%d' % (k, sc.get(k, 0)) for k in keys)
                ok('syscalls(1000req) ' + summary)
            else:
                bad('strace-server-start')
        finally:
            if sproc:
                stop(sproc, (PORT, GW_PORT, SIGN_PORT))
            if sl:
                sl.close()

    # size/RSS/TLS/QUIC from the established probe
    if not args.no_probe:
        try:
            r = subprocess.run(
                [sys.executable, os.path.join(ROOT, 'test', 'bench_probe.py'),
                 ws, str(max(400, min(1200, args.requests // 4)))],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                timeout=120)
            if r.returncode == 0:
                pv = parse_bench_probe(r.stdout)
                results.update(pv)
                ok('bench_probe metrics=' + str(len(pv)))
            else:
                bad('bench_probe rc=%d %s' % (r.returncode, r.stdout[-120:]))
        except Exception as e:
            bad('bench_probe ' + str(e)[:150])

    for k in sorted(results):
        if k == 'syscalls_1000req':
            continue
        print('PERF %s=%s' % (k, results[k]), flush=True)
    if results.get('syscalls_1000req'):
        print('PERF syscalls_1000req=' + json.dumps(
            results['syscalls_1000req'], sort_keys=True), flush=True)
    if args.json:
        with open(args.json, 'w') as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write('\n')
        ok('json-written ' + args.json)
    if args.compare and os.path.isfile(args.compare):
        before = json.load(open(args.compare))
        print('PERF-COMPARE baseline=' + args.compare)
        for k in sorted(results):
            v = results[k]
            b = before.get(k)
            if isinstance(v, (int, float)) and isinstance(b, (int, float)) and b:
                pct = (v / b - 1.0) * 100.0
                print('DIFF %s before=%.3f after=%.3f delta=%+.2f%%' %
                      (k, b, v, pct))
    shutil.rmtree(tmp, ignore_errors=True)
    print('perf suite: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
