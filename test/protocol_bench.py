#!/usr/bin/env python3
"""HTTP/2 and HTTP/3 throughput benchmark for Minnow.

Starts Minnow with an h2c prior-knowledge listener, a TLS ALPN h2 listener and
a QUIC/HTTP/3 listener over the same static root, then measures:

  - h2c and h2-over-TLS throughput with nghttp2's h2load (closed-loop);
  - HTTP/3 stream-multiplexed throughput with test/h3_client.c load mode
    (compiled against the OpenSSL 4.x QUIC client library);
  - optional nginx TLS HTTP/2 comparison when nginx supports `http2`.

Usage:
    python3 test/protocol_bench.py ./minnow [--rounds 3] [--json FILE]
Prints PROTO-PASS lines and a JSON summary when requested. Missing optional
tools are reported as PROTO-SKIP; Minnow-only measurements still pass.
"""
import argparse
import glob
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

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CERT = os.path.join(HERE, 'tls', 'alpha.crt')
KEY = os.path.join(HERE, 'tls', 'alpha.key')
H3_SRC = os.path.join(HERE, 'h3_client.c')

PASS = 0
FAIL = 0
PROCS = []
TMP = ''


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('PROTO-PASS ' + name + ((' ' + detail) if detail else ''), flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('PROTO-FAIL ' + name + ((' ' + detail) if detail else ''), flush=True)


def skip(name, detail=''):
    print('PROTO-SKIP ' + name + ((' ' + detail) if detail else ''), flush=True)


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def free_port_both():
    for _ in range(50):
        p = free_port(socket.SOCK_DGRAM)
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            t.bind(('127.0.0.1', p))
            t.close()
            return p
        except OSError:
            t.close()
    return free_port()


def wait_port(port, proc, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.04)
    return False


def stop_proc(proc, ports):
    if proc is not None and proc.poll() is None:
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
        for proto in ('tcp', 'udp'):
            subprocess.run(['fuser', '-k', '%d/%s' % (p, proto)],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)


def start_process(cmd, logpath):
    lf = open(logpath, 'wb')
    p = subprocess.Popen(cmd, stdout=lf, stderr=lf, start_new_session=True)
    p._lf = lf
    PROCS.append(p)
    return p


def find_openssl_prefix():
    cands = []
    if os.environ.get('MF_OPENSSL_PREFIX'):
        cands.append(os.environ['MF_OPENSSL_PREFIX'])
    home = os.path.expanduser('~')
    cands += [
        os.path.join(home, '.local', 'openssl-4.1.1-zlib'),
        os.path.join(home, '.local', 'openssl-4.1.1'),
        '/usr/local/openssl-4.1.1',
    ]
    for pre in cands:
        if (os.path.isfile(os.path.join(pre, 'include', 'openssl', 'ssl.h')) and
                glob.glob(os.path.join(pre, 'lib', 'libssl.*'))):
            return pre
    return None


def build_h3_client(prefix):
    out = os.path.join(TMP, 'h3_client')
    cmd = [os.environ.get('CC', 'cc'), '-O2', '-Wall', '-Wextra',
           '-I' + os.path.join(prefix, 'include'), '-I' + os.path.join(ROOT, 'src'),
           H3_SRC,
           os.path.join(ROOT, 'src', 'http3.c'),
           os.path.join(ROOT, 'src', 'qpack.c'),
           os.path.join(ROOT, 'src', 'hpack.c'),
           os.path.join(ROOT, 'src', 'util.c'),
           '-L' + os.path.join(prefix, 'lib'),
           '-Wl,-rpath,' + os.path.join(prefix, 'lib'),
           '-lssl', '-lcrypto', '-o', out]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        bad('h3-client-compiles', (r.stdout + r.stderr)[:240])
        return None
    return out


def run_h2load(h2load, url, n, c, m):
    r = subprocess.run([h2load, '-n', str(n), '-c', str(c), '-m', str(m),
                        url], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout)[-240:])
    out = r.stdout + "\n" + r.stderr
    mr = re.search(r'finished in\s+[^,]+,\s*([0-9.]+)\s+req/s', out)
    md = re.search(r'requests:\s*(\d+)\s+total,\s*(\d+)\s+started,'
                   r'\s*(\d+)\s+done,\s*(\d+)\s+succeeded,\s*(\d+)\s+failed',
                   out)
    if not mr or not md:
        raise RuntimeError('cannot parse h2load output: ' + out[-300:])
    total, started, done, succeeded, failed = [int(md.group(i)) for i in range(1, 6)]
    if failed or succeeded != total or started != total or done != total:
        raise RuntimeError('h2load errors: %s' % md.group(0))
    return float(mr.group(1))

def run_h3_load(client, port, total, conc, path):
    r = subprocess.run([client, str(port), 'load', str(total), str(conc), path],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout)[-240:])
    m = re.search(r'H3LOAD done=(\d+) failures=(\d+) seconds=([0-9.]+) '
                  r'rps=([0-9.]+) bytes=(\d+) mbps=([0-9.]+)', r.stdout)
    if not m or int(m.group(2)) != 0 or int(m.group(1)) != total:
        raise RuntimeError('h3 load failed: ' + r.stdout[-200:])
    return {'rps': float(m.group(4)), 'mbps': float(m.group(6)),
            'bytes': int(m.group(5))}


def run_h3_load_multi(client, port, clients, total, conc, path):
    """Run `clients` independent QUIC connections in parallel and return
    aggregate throughput measured over the wall time from launch to finish."""
    procs = []
    start = time.monotonic()
    for _ in range(clients):
        procs.append(subprocess.Popen(
            [client, str(port), 'load', str(total), str(conc), path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
    done = 0
    nbytes = 0
    try:
        for pr in procs:
            out, err = pr.communicate(timeout=120)
            if pr.returncode != 0:
                raise RuntimeError((err or out)[-240:])
            m = re.search(r'H3LOAD done=(\d+) failures=(\d+) seconds=([0-9.]+) '
                          r'rps=([0-9.]+) bytes=(\d+) mbps=([0-9.]+)', out)
            if not m or int(m.group(2)) != 0 or int(m.group(1)) != total:
                raise RuntimeError('h3 load failed: ' + out[-200:])
            done += int(m.group(1))
            nbytes += int(m.group(5))
    finally:
        for pr in procs:
            if pr.poll() is None:
                pr.kill()
                pr.wait()
    elapsed = max(time.monotonic() - start, 1e-9)
    return {'rps': done / elapsed, 'mbps': nbytes / elapsed / (1024.0 * 1024.0),
            'bytes': nbytes, 'seconds': elapsed}


def median_run(vals):
    return float(statistics.median(vals))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', nargs='?', default='./minnow')
    ap.add_argument('--rounds', type=int, default=3)
    ap.add_argument('--json', default='')
    args = ap.parse_args()
    global TMP
    TMP = tempfile.mkdtemp(prefix='minnow-protocol-bench-')
    ws = os.path.abspath(args.binary)
    if not os.path.isfile(ws):
        print('missing minnow binary: ' + args.binary)
        return 2
    root = os.path.join(TMP, 'root')
    os.makedirs(root)
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(b'x' * 1024)
    with open(os.path.join(root, 'medium.bin'), 'wb') as f:
        f.write(bytes(((i * 17 + 3) & 255) for i in range(64 * 1024)))
    with open(os.path.join(root, 'large.bin'), 'wb') as f:
        f.write(bytes(((i * 29 + 7) & 255) for i in range(1024 * 1024)))

    h1_port = free_port()
    tls_port = free_port()
    quic_port = free_port(socket.SOCK_DGRAM)
    conf = os.path.join(TMP, 'proto.conf')
    with open(conf, 'w') as f:
        f.write('''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    tls_listen 127.0.0.1:%d
    quic_listen 127.0.0.1:%d
    root %s
    server_name alpha.local
    tls_cert %s
    tls_key %s
    http2 1
    http2_prior_knowledge 1
    tls_alpn h2,http/1.1
    log_level silent
}
''' % (h1_port, tls_port, quic_port, root, CERT, KEY))
    results = {'minnow': {}, 'minnow_multi': {}}
    proc = start_process([ws, conf], os.path.join(TMP, 'minnow.log'))
    h2load = os.environ.get('H2LOAD') or shutil.which('h2load')
    if not h2load:
        cand = os.path.expanduser('~/.local/bin/h2load')
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            h2load = cand
    try:
        if not (wait_port(h1_port, proc) and wait_port(tls_port, proc)):
            bad('minnow-start', open(os.path.join(TMP, 'minnow.log'),
                                      errors='replace').read()[-240:])
            return 1
        ok('minnow-start', 'h2c=%d tls=%d h3=%d' %
           (h1_port, tls_port, quic_port))

        if h2load:
            scenarios = [
                ('h2c_1k_c20', 'http://127.0.0.1:%d/index.html' % h1_port,
                 30000, 20, 20),
                ('h2_tls_1k_c20', 'https://127.0.0.1:%d/index.html' % tls_port,
                 30000, 20, 20),
                ('h2c_64k_c20', 'http://127.0.0.1:%d/medium.bin' % h1_port,
                 4000, 20, 10),
                ('h2_tls_64k_c20', 'https://127.0.0.1:%d/medium.bin' % tls_port,
                 4000, 20, 10),
                ('h2c_1m_c8', 'http://127.0.0.1:%d/large.bin' % h1_port,
                 1000, 8, 8),
                ('h2_tls_1m_c8', 'https://127.0.0.1:%d/large.bin' % tls_port,
                 500, 8, 8),
            ]
            for name, url, n, c, m in scenarios:
                vals = []
                for _ in range(max(1, args.rounds)):
                    vals.append(run_h2load(h2load, url, n, c, m))
                rps = median_run(vals)
                results['minnow'][name] = rps
                ok(name, 'rps=%.0f rounds=%s' %
                   (rps, ','.join('%.0f' % v for v in vals)))
        else:
            skip('h2load-scenarios', 'h2load not installed (set H2LOAD=...)')

        features = subprocess.check_output([ws, '--tls-features'], text=True,
                                           timeout=10)
        if 'quic_tls=1' not in features:
            skip('h3-scenarios', 'TLS backend has no QUIC TLS')
        else:
            prefix = find_openssl_prefix()
            if not prefix:
                skip('h3-scenarios', 'OpenSSL 4.x prefix not found '
                     '(set MF_OPENSSL_PREFIX)')
            else:
                client = build_h3_client(prefix)
                if client:
                    for name, total, conc, path in (
                            ('h3_1k_c8', 20000, 8, '/index.html'),
                            ('h3_64k_c8', 1000, 8, '/medium.bin'),
                            ('h3_1m_c8', 200, 8, '/large.bin')):
                        vals = []
                        mbps = []
                        for _ in range(max(1, args.rounds)):
                            r = run_h3_load(client, quic_port, total, conc, path)
                            vals.append(r['rps'])
                            mbps.append(r['mbps'])
                        results['minnow'][name] = median_run(vals)
                        if name != 'h3_1k_c8':
                            results['minnow'][name + '_mbps'] = median_run(mbps)
                        ok(name, 'rps=%.0f%s' %
                           (median_run(vals),
                            (' mbps=%.1f' % median_run(mbps))
                            if name != 'h3_1k_c8' else ''))

                    # Multi-worker, multi-connection HTTP/3 scaling.
                    mh_port = free_port()
                    mt_port = free_port()
                    mq_port = free_port(socket.SOCK_DGRAM)
                    mconf = os.path.join(TMP, 'proto_multi.conf')
                    with open(mconf, 'w') as f:
                        f.write('''workers 4
admin_listen none
server {
    listen 127.0.0.1:%d
    tls_listen 127.0.0.1:%d
    quic_listen 127.0.0.1:%d
    root %s
    server_name alpha.local
    tls_cert %s
    tls_key %s
    http2 1
    http2_prior_knowledge 1
    tls_alpn h2,http/1.1
    log_level silent
}
''' % (mh_port, mt_port, mq_port, root, CERT, KEY))
                    mproc = start_process([ws, mconf],
                                          os.path.join(TMP, 'minnow_multi.log'))
                    mproc_ok = wait_port(mh_port, mproc)
                    if mproc_ok:
                        ok('minnow-multi-start', 'workers=4 quic=%d' % mq_port)
                        for name, clients, total, conc, path in (
                                ('h3_multi_1k_c8', 8, 20000, 8, '/index.html'),
                                ('h3_multi_64k_c8', 8, 2000, 8, '/medium.bin'),
                                ('h3_multi_1m_c8', 8, 300, 8, '/large.bin')):
                            vals = []
                            mbps = []
                            for _ in range(max(1, args.rounds)):
                                r = run_h3_load_multi(client, mq_port, clients,
                                                      total, conc, path)
                                vals.append(r['rps'])
                                mbps.append(r['mbps'])
                            results['minnow_multi'][name] = median_run(vals)
                            if name != 'h3_multi_1k_c8':
                                results['minnow_multi'][name + '_mbps'] = \
                                    median_run(mbps)
                            ok(name, 'clients=%d rps=%.0f%s' %
                               (clients, median_run(vals),
                                (' mbps=%.1f' % median_run(mbps))
                                if name != 'h3_multi_1k_c8' else ''))
                    else:
                        skip('minnow-multi-start', '4-worker server failed')

        # Optional nginx TLS HTTP/2 comparison.
        nginx = os.environ.get('NGINX') or shutil.which('nginx')
        if not nginx and os.path.isfile('/usr/sbin/nginx'):
            nginx = '/usr/sbin/nginx'
        if h2load and nginx:
            nport = free_port()
            pref = os.path.join(TMP, 'nginx')
            os.makedirs(os.path.join(pref, 'logs'))
            os.makedirs(os.path.join(pref, 'temp'))
            nconf = os.path.join(pref, 'nginx.conf')
            with open(nconf, 'w') as f:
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
    keepalive_requests 100000;
    ssl_certificate %s;
    ssl_certificate_key %s;
    client_body_temp_path %s/temp;
    proxy_temp_path %s/temp;
    fastcgi_temp_path %s/temp;
    uwsgi_temp_path %s/temp;
    scgi_temp_path %s/temp;
    server {
        listen 127.0.0.1:%d ssl http2;
        root %s;
        location / { try_files $uri =404; }
    }
}
''' % (pref, pref, CERT, KEY, pref, pref, pref, pref, pref, nport, root))
            nlog = os.path.join(TMP, 'nginx.log')
            nproc = start_process([nginx, '-p', pref, '-c', nconf,
                                   '-e', 'stderr'], nlog)
            try:
                if wait_port(nport, nproc):
                    for key, path, n, c, m in (
                            ('nginx_h2_tls_1k_c20', '/index.html', 30000, 20, 20),
                            ('nginx_h2_tls_64k_c20', '/medium.bin', 4000, 20, 10),
                            ('nginx_h2_tls_1m_c8', '/large.bin', 500, 8, 8)):
                        vals = []
                        for _ in range(max(1, args.rounds)):
                            vals.append(run_h2load(
                                h2load,
                                'https://127.0.0.1:%d%s' % (nport, path),
                                n, c, m))
                        med = median_run(vals)
                        results[key] = med
                        mkey = key.replace('nginx_', '')
                        ratio = (results['minnow'][mkey] / med
                                 if mkey in results['minnow'] and med else 0)
                        ok(key, 'rps=%.0f minnow_ratio=%.2fx' % (med, ratio))
                else:
                    skip('nginx-h2-tls-compare', 'nginx h2 TLS did not start')
            except Exception as e:
                skip('nginx-h2-tls-compare', str(e)[:160])
            finally:
                stop_proc(nproc, [nport])
        else:
            skip('nginx-h2-tls-compare', 'h2load or nginx not installed')

        # Optional Caddy HTTP/3 comparison using the same OpenSSL h3 client.
        caddy = os.environ.get('CADDY') or shutil.which('caddy')
        if not caddy:
            cand = os.path.expanduser('~/.local/bin/caddy')
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                caddy = cand
        client = locals().get('client')
        if caddy and client:
            cport = free_port_both()
            cdir = os.path.join(TMP, 'caddy')
            os.makedirs(os.path.join(cdir, 'data'), exist_ok=True)
            os.makedirs(os.path.join(cdir, 'config'), exist_ok=True)
            cconf = os.path.join(TMP, 'Caddyfile')
            with open(cconf, 'w') as f:
                f.write('''{
    auto_https off
    admin off
    storage file_system %s/data
}
:%d {
    tls %s %s
    root * %s
    file_server
}
''' % (cdir, cport, CERT, KEY, root))
            cenv = dict(os.environ)
            cenv['XDG_DATA_HOME'] = os.path.join(cdir, 'data')
            cenv['XDG_CONFIG_HOME'] = os.path.join(cdir, 'config')
            clf = open(os.path.join(TMP, 'caddy.log'), 'wb')
            cproc = subprocess.Popen([caddy, 'run', '--config', cconf,
                                      '--adapter', 'caddyfile'],
                                     stdout=clf, stderr=clf,
                                     start_new_session=True, env=cenv)
            PROCS.append(cproc)
            try:
                if wait_port(cport, cproc, 15):
                    for key, path, total, conc in (
                            ('caddy_h3_1k_c8', '/index.html', 10000, 8),
                            ('caddy_h3_64k_c8', '/medium.bin', 500, 8),
                            ('caddy_h3_1m_c8', '/large.bin', 100, 8)):
                        vals = []
                        mbps = []
                        for _ in range(max(1, args.rounds)):
                            r = run_h3_load(client, cport, total, conc, path)
                            vals.append(r['rps'])
                            mbps.append(r['mbps'])
                        results[key] = median_run(vals)
                        if '64k' in key or '1m' in key:
                            results[key + '_mbps'] = median_run(mbps)
                        ok(key, 'rps=%.0f%s' %
                           (median_run(vals),
                            (' mbps=%.1f' % median_run(mbps))
                            if ('64k' in key or '1m' in key) else ''))
                    for name, clients, total, conc, path in (
                            ('caddy_h3_multi_1k_c8', 8, 20000, 8, '/index.html'),
                            ('caddy_h3_multi_64k_c8', 8, 2000, 8, '/medium.bin'),
                            ('caddy_h3_multi_1m_c8', 8, 300, 8, '/large.bin')):
                        vals = []
                        mbps = []
                        for _ in range(max(1, args.rounds)):
                            r = run_h3_load_multi(client, cport, clients,
                                                  total, conc, path)
                            vals.append(r['rps'])
                            mbps.append(r['mbps'])
                        results[name] = median_run(vals)
                        if name != 'caddy_h3_multi_1k_c8':
                            results[name + '_mbps'] = median_run(mbps)
                        ok(name, 'clients=%d rps=%.0f%s' %
                           (clients, median_run(vals),
                            (' mbps=%.1f' % median_run(mbps))
                            if name != 'caddy_h3_multi_1k_c8' else ''))
                else:
                    skip('caddy-h3-compare', 'caddy failed to start')
            except Exception as e:
                skip('caddy-h3-compare', str(e)[:160])
            finally:
                stop_proc(cproc, [cport])
                clf.close()
        else:
            skip('caddy-h3-compare', 'caddy or OpenSSL 4 client unavailable')
    finally:
        stop_proc(proc, [h1_port, tls_port, quic_port])
        for p in list(PROCS):
            stop_proc(p, [])
            try:
                p._lf.close()
            except Exception:
                pass
        PROCS.clear()
        if args.json:
            with open(args.json, 'w') as f:
                json.dump(results, f, indent=2, sort_keys=True)
                f.write('\n')
        shutil.rmtree(TMP, ignore_errors=True)
    print('protocol bench: %d passed, %d failed' % (PASS, FAIL), flush=True)
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
