#!/usr/bin/env python3
"""Benchmark comparison against nginx (and Caddy when installed).

Starts each server on loopback with the same 1 KiB static file and measures
HTTP/1.1 keep-alive throughput with `ab` (`-k -n requests -c concurrency`).
Prints COMPARE-PASS/COMPARE-SKIP/COMPARE-RESULT lines; exits nonzero if a
selected server fails to start or benchmark.

Usage: python3 test/compare_probe.py ./webserver [--requests N] [--concurrency C]
"""
import argparse
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASS = 0
FAIL = 0


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('COMPARE-PASS ' + name + ((' ' + detail) if detail else ''),
          flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('COMPARE-FAIL ' + name + ((' ' + detail) if detail else ''),
          flush=True)


def skip(name, detail=''):
    print('COMPARE-SKIP ' + name + ((' ' + detail) if detail else ''),
          flush=True)


def wait_port(port, proc, deadline=8.0):
    end = time.time() + deadline
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def stop(proc, port):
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
    subprocess.run(['fuser', '-k', '%d/tcp' % port],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_ab(port, n, c):
    ab = shutil.which('ab')
    if not ab:
        raise RuntimeError('ab not installed')
    r = subprocess.run([ab, '-k', '-n', str(n), '-c', str(c),
                        'http://127.0.0.1:%d/' % port],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=max(60, n // 50))
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-200:] or 'ab failed')
    out = r.stdout
    m = re.search(r'Requests per second:\s+([0-9.]+)', out)
    if not m:
        raise RuntimeError('ab did not report Requests per second')
    rps = float(m.group(1))
    m2 = re.search(r'Time per request:\s+([0-9.]+)\s+\[ms\]', out)
    mean = float(m2.group(1)) if m2 else 0.0
    m3 = re.search(r'Failed requests:\s+([0-9]+)', out)
    failed = int(m3.group(1)) if m3 else 0
    if failed:
        raise RuntimeError('ab reported %d failed requests' % failed)
    return rps, mean


def bench_minnow(ws, root, port, n, c, tmp):
    conf = os.path.join(tmp, 'minnow.conf')
    with open(conf, 'w') as f:
        f.write('workers 1\nadmin_listen none\n'
                'server {\n  listen 127.0.0.1:%d\n  root %s\n'
                '  log_level silent\n}\n' %
                (port, root))
    log = open(os.path.join(tmp, 'minnow.log'), 'wb')
    proc = subprocess.Popen([ws, conf], stdout=log, stderr=log,
                            start_new_session=True)
    try:
        if not wait_port(port, proc):
            raise RuntimeError('minnow failed to start')
        rps, mean = run_ab(port, n, c)
        ok('minnow', 'rps=%.0f mean_ms=%.2f' % (rps, mean))
        return rps, mean
    finally:
        stop(proc, port)
        log.close()


def bench_nginx(root, port, n, c, tmp):
    nginx = os.environ.get('NGINX') or shutil.which('nginx')
    if not nginx and os.path.isfile('/usr/sbin/nginx'):
        nginx = '/usr/sbin/nginx'
    if not nginx:
        skip('nginx', 'not installed')
        return None
    pref = os.path.join(tmp, 'nginx')
    for d in ('logs', 'temp'):
        os.makedirs(os.path.join(pref, d), exist_ok=True)
    conf = os.path.join(pref, 'nginx.conf')
    with open(conf, 'w') as f:
        f.write('''worker_processes 1;
daemon off;
master_process off;
pid %s/nginx.pid;
error_log %s/logs/error.log warn;
events { worker_connections 1024; }
http {
    access_log off;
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
    log = open(os.path.join(tmp, 'nginx.log'), 'wb')
    proc = subprocess.Popen([nginx, '-p', pref, '-c', conf, '-e', 'stderr'],
                            stdout=log, stderr=log, start_new_session=True)
    try:
        if not wait_port(port, proc):
            raise RuntimeError('nginx failed to start: ' +
                               open(os.path.join(tmp, 'nginx.log')).read()[-200:])
        rps, mean = run_ab(port, n, c)
        ok('nginx', 'rps=%.0f mean_ms=%.2f' % (rps, mean))
        return rps, mean
    finally:
        stop(proc, port)
        log.close()


def bench_caddy(root, port, n, c, tmp):
    caddy = os.environ.get('CADDY') or shutil.which('caddy')
    if not caddy:
        cand = os.path.expanduser('~/.local/bin/caddy')
        if os.path.isfile(cand):
            caddy = cand
    if not caddy:
        skip('caddy', 'not installed (set CADDY=/path/to/caddy to enable)')
        return None
    conf = os.path.join(tmp, 'Caddyfile')
    with open(conf, 'w') as f:
        f.write('''{
    auto_https off
    admin off
}
:%d {
    root * %s
    file_server
}
''' % (port, root))
    log = open(os.path.join(tmp, 'caddy.log'), 'wb')
    proc = subprocess.Popen([caddy, 'run', '--config', conf, '--adapter',
                             'caddyfile'], stdout=log, stderr=log,
                            start_new_session=True)
    try:
        if not wait_port(port, proc, 15):
            raise RuntimeError('caddy failed to start: ' +
                               open(os.path.join(tmp, 'caddy.log')).read()[-200:])
        rps, mean = run_ab(port, n, c)
        ok('caddy', 'rps=%.0f mean_ms=%.2f' % (rps, mean))
        return rps, mean
    finally:
        stop(proc, port)
        log.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', nargs='?', default='./webserver')
    ap.add_argument('--requests', type=int, default=2000)
    ap.add_argument('--concurrency', type=int, default=20)
    ap.add_argument('--minnow-port', type=int, default=18210)
    ap.add_argument('--nginx-port', type=int, default=18211)
    ap.add_argument('--caddy-port', type=int, default=18212)
    args = ap.parse_args()
    ws = os.path.abspath(args.binary)
    if not os.path.isfile(ws):
        bad('binary-present', ws)
        return 1
    tmp = tempfile.mkdtemp(prefix='minnow-compare-')
    root = os.path.join(tmp, 'root')
    os.makedirs(root)
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(b'x' * 1024)
    results = {}
    try:
        try:
            results['minnow'] = bench_minnow(ws, root, args.minnow_port,
                                             args.requests, args.concurrency,
                                             tmp)
        except Exception as e:
            bad('minnow', str(e)[:250])
        for name, fn, port in (('nginx', bench_nginx, args.nginx_port),
                               ('caddy', bench_caddy, args.caddy_port)):
            try:
                r = fn(root, port, args.requests, args.concurrency, tmp)
                if r is not None:
                    results[name] = r
            except Exception as e:
                bad(name, str(e)[:250])
        if 'minnow' in results and 'nginx' in results and results['nginx'][0] > 0:
            ratio = results['minnow'][0] / results['nginx'][0]
            print('COMPARE-RESULT minnow_vs_nginx=%.3fx (minnow=%.0f rps, '
                  'nginx=%.0f rps)' % (ratio, results['minnow'][0],
                                       results['nginx'][0]), flush=True)
            ok('ratio-vs-nginx', '%.3fx' % ratio)
        if 'minnow' in results and 'caddy' in results and results['caddy'][0] > 0:
            ratio = results['minnow'][0] / results['caddy'][0]
            print('COMPARE-RESULT minnow_vs_caddy=%.3fx (minnow=%.0f rps, '
                  'caddy=%.0f rps)' % (ratio, results['minnow'][0],
                                       results['caddy'][0]), flush=True)
            ok('ratio-vs-caddy', '%.3fx' % ratio)
    finally:
        for p in (args.minnow_port, args.nginx_port, args.caddy_port):
            subprocess.run(['fuser', '-k', '%d/tcp' % p],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        shutil.rmtree(tmp, ignore_errors=True)
    print('comparison probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
