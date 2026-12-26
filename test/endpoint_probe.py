#!/usr/bin/env python3
"""Built-in health and Prometheus metrics endpoint probe.

Usage: python3 test/endpoint_probe.py <minnow_binary>
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

WS = sys.argv[1]
PASS = []
FAIL = []
PROCS = []
TMP = tempfile.mkdtemp(prefix='minnow-endpoint-')
SEQ = [0]


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('EP-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('EP-FAIL ' + name + (' :: ' + str(detail)[:240] if detail else ''),
              flush=True)


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def write_conf(text):
    SEQ[0] += 1
    path = os.path.join(TMP, 'srv_%d.conf' % SEQ[0])
    with open(path, 'w') as f:
        f.write(text)
    return path


def try_run(conf_text):
    path = write_conf(conf_text)
    try:
        r = subprocess.run([WS, path], capture_output=True, timeout=4)
        return r.returncode, (r.stdout + r.stderr).decode('latin1', 'replace')
    except subprocess.TimeoutExpired:
        return -9, 'timeout'


def start_server(conf_text, port):
    path = write_conf(conf_text)
    lf = open(path + '.out', 'wb')
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf,
                         start_new_session=True)
    p._mf_logfile = lf
    PROCS.append(p)
    for _ in range(50):
        if p.poll() is not None:
            break
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            s.close()
            return p
        except OSError:
            time.sleep(0.05)
    time.sleep(0.2)
    out = open(path + '.out', encoding='latin1').read()
    stop_proc(p)
    raise RuntimeError('server did not start: ' + out[:300])


def stop_proc(p):
    if p in PROCS:
        PROCS.remove(p)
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
        try:
            p.wait(timeout=2)
        except Exception:
            pass
    if hasattr(p, '_mf_logfile'):
        try:
            p._mf_logfile.close()
        except Exception:
            pass


def http(port, method='GET', path='/', extra_headers=None, http2=False):
    if method == 'HEAD':
        s = socket.create_connection(('127.0.0.1', port), timeout=4)
        s.settimeout(4)
        hdrs = {'Host': '127.0.0.1', 'Connection': 'close'}
        if extra_headers:
            hdrs.update(extra_headers)
        req = 'HEAD %s HTTP/1.1\r\n' % path
        for k, v in hdrs.items():
            req += '%s: %s\r\n' % (k, v)
        req += '\r\n'
        s.sendall(req.encode())
        data = b''
        while True:
            try:
                b = s.recv(65536)
            except socket.timeout:
                break
            if not b:
                break
            data += b
        s.close()
        return data.decode('latin1', 'replace')
    if http2:
        args = ['curl', '-s', '--http2-prior-knowledge', '--noproxy', '*',
                '-m', '4', '-X', method, '-D', '-']
        for k, v in (extra_headers or {}).items():
            args += ['-H', '%s: %s' % (k, v)]
        args += ['http://127.0.0.1:%d%s' % (port, path)]
        r = subprocess.run(args, capture_output=True, text=True, timeout=6)
        return r.stdout
    args = ['curl', '-s', '--noproxy', '*', '-m', '4', '-X', method,
            '-D', '-']
    for k, v in (extra_headers or {}).items():
        args += ['-H', '%s: %s' % (k, v)]
    args += ['http://127.0.0.1:%d%s' % (port, path)]
    r = subprocess.run(args, capture_output=True, text=True, timeout=6)
    return r.stdout


def split_resp(raw):
    sep = '\r\n\r\n' if '\r\n\r\n' in raw else '\n\n'
    if sep not in raw:
        return '', '', raw
    head, body = raw.split(sep, 1)
    status = 0
    try:
        status = int(head.split(sep, 1)[0].split('\r\n')[0].split()[1])
    except Exception:
        pass
    return head, body, status


def parse_headers(head):
    h = {}
    lines = head.replace('\r\n', '\n').split('\n')
    for line in lines[1:]:
        if ':' in line:
            k, _, v = line.partition(':')
            h[k.strip().lower()] = v.strip()
    return h


def admin_cmd(path, cmd):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(path)
    s.sendall(cmd.encode() + b'\n')
    data = b''
    while not data.endswith(b'\n'):
        try:
            b = s.recv(4096)
        except socket.timeout:
            break
        if not b:
            break
        data += b
    s.close()
    return data.decode('latin1', 'replace')


def main():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    root = os.path.join(TMP, 'www')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('endpoint-index\n')

    try:
        # 1. Config validation.
        rc, out = try_run(
            'listen 127.0.0.1:%d\nroot %s\nhealth_path healthz\n'
            % (free_port(), root))
        check('health-path-must-start-with-slash',
              rc != 0 and 'health_path expects an absolute path' in out and
              ':3:' in out, out[:220])
        rc, out = try_run(
            'listen 127.0.0.1:%d\nroot %s\nhealth_path /same\n'
            'metrics_path /same\n' % (free_port(), root))
        check('health-and-metrics-paths-must-differ',
              rc != 0 and 'must differ' in out, out[:220])

        # 2. Serve health/metrics, pause/resume behavior and H2.
        port = free_port()
        sock = os.path.join(TMP, 'admin.sock')
        conf = (
            'workers 2\n'
            'admin_listen %s\n'
            'listen 127.0.0.1:%d\n'
            'root %s\n'
            'index index.html\n'
            'health_path /healthz\n'
            'metrics_path /metrics\n'
            'http2 1\n'
            'http2_prior_knowledge 1\n'
            'log_level silent\n'
        ) % (sock, port, root)
        proc = start_server(conf, port)
        try:
            for _ in range(30):
                if os.path.exists(sock):
                    break
                time.sleep(0.03)
            raw = http(port, path='/healthz',
                       extra_headers={'X-Request-Id': 'ep-health-1'})
            head, body, status = split_resp(raw)
            hdrs = parse_headers(head)
            try:
                hj = json.loads(body)
            except Exception:
                hj = None
            check('health-get-200-json-running',
                  status == 200 and hj == {'status': 'ok', 'state': 'running'}
                  and hdrs.get('content-type') == 'application/json' and
                  hdrs.get('x-request-id') == 'ep-health-1' and
                  hdrs.get('cache-control') == 'no-store', (raw[:240],))
            raw_head = http(port, method='HEAD', path='/healthz')
            hh, hb, hstatus = split_resp(raw_head)
            horse = parse_headers(hh)
            check('health-head-headers-no-body',
                  hstatus == 200 and hb == '' and
                  int(horse.get('content-length', '0')) == len(
                      b'{"status":"ok","state":"running"}\n'), raw_head[:220])
            _, _, mstatus = split_resp(
                http(port, method='POST', path='/healthz'))
            check('health-post-405', mstatus == 405, mstatus)

            raw = http(port, path='/metrics')
            head, body, status = split_resp(raw)
            hdrs = parse_headers(head)
            numeric = {}
            for ln in body.splitlines():
                if ln.startswith('minnow_requests_total{'):
                    try:
                        numeric['req'] = int(ln.rsplit(' ', 1)[1])
                    except Exception:
                        pass
            check('metrics-get-prometheus-text',
                  status == 200 and
                  'text/plain' in hdrs.get('content-type', '') and
                  '# TYPE minnow_requests_total counter' in body and
                  'minnow_build_info{version="0.4"} 1' in body and
                  'minnow_site_state{site="0",server_name=""} 0' in body and
                  'minnow_workers 2' in body and 'minnow_up 1' in body,
                  raw[:300])
            check('metrics-counts-completed-request',
                  numeric.get('req', 0) >= 3, numeric)
            # Normal route still works and increments the counter.
            raw_idx = http(port, path='/index.html')
            _, ib, ist = split_resp(raw_idx)
            check('normal-static-route-still-works',
                  ist == 200 and ib == 'endpoint-index\n', raw_idx[:120])
            time.sleep(0.1)
            _, body2, _ = split_resp(http(port, path='/metrics'))
            req2 = -1
            for ln in body2.splitlines():
                if ln.startswith('minnow_requests_total{'):
                    try:
                        req2 = int(ln.rsplit(' ', 1)[1])
                    except Exception:
                        pass
            check('metrics-counter-increases',
                  req2 > numeric.get('req', 0), (numeric, req2))

            reply = admin_cmd(sock, 'pause 0')
            rh = http(port, path='/healthz')
            _, rhb, rst = split_resp(rh)
            try:
                rhj = json.loads(rhb)
            except Exception:
                rhj = None
            normal = http(port, path='/index.html')
            _, nb, nst = split_resp(normal)
            mraw = http(port, path='/metrics')
            _, mb, mst = split_resp(mraw)
            check('paused-health-503-json-and-metrics-still-served',
                  reply.startswith('OK') and rst == 503 and
                  rhj == {'status': 'unavailable', 'state': 'paused'} and
                  nst == 503 and mst == 200 and
                  'minnow_site_state{site="0",server_name=""} 1' in mb,
                  (reply, rh[:160], nst, mst))
            admin_cmd(sock, 'resume 0')
            _, _, rst2 = split_resp(http(port, path='/healthz'))
            check('resume-restores-health-200', rst2 == 200, rst2)

            # HTTP/2 prior knowledge endpoints.
            h2h = http(port, path='/healthz', http2=True)
            h2_head, h2_body, h2_st = split_resp(h2h)
            h2m = http(port, path='/metrics', http2=True)
            _, h2mb, h2st = split_resp(h2m)
            check('h2-health-and-metrics-endpoints',
                  h2_st == 200 and '"state":"running"' in h2_body and
                  h2st == 200 and
                  '# TYPE minnow_requests_total counter' in h2mb,
                  (h2h[:160], h2m[:160]))
        finally:
            stop_proc(proc)
    finally:
        for p in list(PROCS):
            stop_proc(p)
        shutil.rmtree(TMP, ignore_errors=True)

    print('endpoint probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
