#!/usr/bin/env python3
"""Async access-log, JSON escaping/latency and log rotation probe.

Self-contained: writes temporary configs/log files under a temp dir, starts
isolated Minnow instances on ephemeral ports, and verifies log_file config
validation, valid JSON with latency fields, SIGHUP rotation, and that the
event loop stays responsive when the log destination (stderr pipe) blocks.

Usage: python3 test/logging_probe.py <minnow_binary>
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

WS = sys.argv[1]
PASS = []
FAIL = []
PROCS = []
TMP = tempfile.mkdtemp(prefix='minnow-log-')
SEQ = [0]


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('LOG-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('LOG-FAIL ' + name + (' :: ' + str(detail)[:240] if detail else ''),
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


def start_server(conf_text, port):
    path = write_conf(conf_text)
    logpath = path + '.out'
    lf = open(logpath, 'wb')
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf,
                         start_new_session=True)
    p._mf_logfile = lf
    p._mf_logpath = logpath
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
    try:
        out = open(logpath, encoding='latin1').read()
    except Exception:
        out = ''
    stop_proc(p)
    raise RuntimeError('server on port %d did not start (rc=%s): %s'
                       % (port, p.poll(), out[:300]))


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


def raw_http(port, request):
    s = socket.create_connection(('127.0.0.1', port), timeout=4)
    s.settimeout(4)
    s.sendall(request)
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
    return data


def json_lines(path):
    out = []
    try:
        raw = open(path, 'rb').read()
    except OSError:
        return out
    for line in raw.splitlines():
        if not line.startswith(b'{'):
            continue
        try:
            out.append(json.loads(line.decode('utf-8')))
        except Exception:
            out.append({'__invalid__': line.decode('latin1', 'replace')})
    return out


def wait_json(path, pred, timeout=4.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for j in json_lines(path):
            if pred(j):
                return j
        time.sleep(0.03)
    return None


class SlowBackend:
    def __init__(self, delay=0.12):
        self.delay = delay
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(('127.0.0.1', 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        self.srv.settimeout(0.1)
        while not self.stop.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                req = b''
                c.settimeout(1)
                while b'\r\n\r\n' not in req:
                    b = c.recv(4096)
                    if not b:
                        break
                    req += b
                time.sleep(self.delay)
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n'
                          b'Connection: close\r\n\r\nok')
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    def close(self):
        self.stop.set()
        try:
            self.srv.close()
        except OSError:
            pass
        self.thread.join(timeout=1)


def test_config_validation():
    p = free_port()
    path = write_conf(
        'listen 127.0.0.1:%d\nroot %s\nlog_file /nonexistent-dir-mf/\n'
        % (p, os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), 'static')))
    r = subprocess.run([WS, path], capture_output=True, timeout=4)
    out = (r.stdout + r.stderr).decode('latin1', 'replace')
    check('missing-log-file-dir-fails-startup',
          r.returncode != 0 and 'log_file' in out, out[:200])
    p = free_port()
    conf = (
        'server {\n'
        '    listen 127.0.0.1:%d\n'
        '    root %s\n'
        '    log_file x.log\n'
        '}\n'
    ) % (p, os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), 'static'))
    path = write_conf(conf)
    r = subprocess.run([WS, path], capture_output=True, timeout=4)
    out = (r.stdout + r.stderr).decode('latin1', 'replace')
    check('log-file-inside-server-block-rejected-with-line',
          r.returncode != 0 and 'log_file is global-only' in out and
          ':' in out and ':' in out.split('log_file is global-only')[0][-20:],
          out[:220])


def test_json_and_rotation():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    root = os.path.join(repo_root, 'static')
    slow = SlowBackend()
    port = free_port()
    log_name = 'access_%d.log' % port
    log_path = os.path.join(TMP, log_name)
    conf = (
        'workers 2\n'
        'admin_listen none\n'
        'listen 127.0.0.1:%d\n'
        'root %s\n'
        'log_level info\n'
        'log_format json\n'
        'log_file %s\n'
        'proxy /slow 127.0.0.1:%d\n'
    ) % (port, root, log_name, slow.port)
    # Relative log_file path resolves against the config file directory,
    # which is TMP (the config lives there).
    proc = start_server(conf, port)
    try:
        ref = b'a\xff\xfeb"c\\d'
        req = (b'GET / HTTP/1.1\r\nHost: log.test\r\n'
               b'X-Request-Id: log-obs-1\r\n'
               b'Referer: ' + ref + b'\r\n'
               b'User-Agent: caf\xc3\xa9/\xe2\x98\x83\r\n'
               b'Connection: close\r\n\r\n')
        resp = raw_http(port, req)
        j = wait_json(log_path, lambda x: x.get('req_id') == 'log-obs-1')
        check('json-log-valid-and-fields-present',
              j is not None and '__invalid__' not in j and
              j.get('method') == 'GET' and j.get('target') == '/' and
              j.get('status') == 200 and isinstance(j.get('bytes'), int),
              (resp[:40], j))
        check('json-invalid-utf8-escaped-to-replacement-and-valid-utf8-kept',
              j is not None and
              j.get('referer') == 'a\ufffd\ufffdb"c\\d' and
              j.get('ua') == 'caf\u00e9/\u2603', j)
        check('json-latency-fields-numeric',
              j is not None and isinstance(j.get('latency_us'), int) and
              j.get('latency_us', -1) >= 0 and
              isinstance(j.get('latency_ms'), (int, float)) and
              abs(j.get('latency_ms', -1) * 1000.0 -
                  j.get('latency_us', 0)) <= 1.0, j)
        # Delayed backend request exercises real latency measurement.
        req2 = (b'GET /slow/x HTTP/1.1\r\nHost: log.test\r\n'
                b'X-Request-Id: log-slow-1\r\nConnection: close\r\n\r\n')
        resp2 = raw_http(port, req2)
        j2 = wait_json(log_path, lambda x: x.get('req_id') == 'log-slow-1')
        check('json-latency-measures-delayed-request',
              j2 is not None and resp2.startswith(b'HTTP/1.1 200') and
              j2.get('status') == 200 and j2.get('bytes') == 2 and
              j2.get('latency_ms', 0) >= 100 and
              j2.get('latency_us', 0) >= 100000, (resp2[:40], j2))

        # Rotation: rename the log, SIGHUP the master, verify forwarded
        # reopen and that new lines land in the fresh file only.
        os.rename(log_path, log_path + '.1')
        os.kill(proc.pid, signal.SIGHUP)
        time.sleep(0.25)
        for i in range(1, 5):
            rid = 'log-rot-%d' % i
            raw_http(port, (b'GET / HTTP/1.1\r\nHost: log.test\r\n'
                            b'X-Request-Id: ' + rid.encode() +
                            b'\r\nConnection: close\r\n\r\n'))
        got = set()
        deadline = time.time() + 4
        while time.time() < deadline and len(got) < 4:
            for jj in json_lines(log_path):
                if str(jj.get('req_id', '')).startswith('log-rot-'):
                    got.add(jj['req_id'])
            time.sleep(0.03)
        old = json_lines(log_path + '.1')
        old_rot = [x for x in old
                   if str(x.get('req_id', '')).startswith('log-rot-')]
        check('log-rotation-sighup-reopens-and-writes-new-file',
              got == {'log-rot-1', 'log-rot-2', 'log-rot-3', 'log-rot-4'}
              and not old_rot, (sorted(got), len(old_rot)))
        check('log-rotation-old-file-preserved-pre-rotation-entries',
              any(x.get('req_id') == 'log-obs-1' for x in old) and
              any(x.get('req_id') == 'log-slow-1' for x in old),
              len(old))
    finally:
        stop_proc(proc)
        slow.close()


def test_nonblocking_stderr_pipe():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    root = os.path.join(repo_root, 'static')
    port = free_port()
    conf = (
        'workers 1\n'
        'admin_listen none\n'
        'listen 127.0.0.1:%d\n'
        'root %s\n'
        'log_level info\n'
        'log_format common\n'
    ) % (port, root)
    path = write_conf(conf)
    p = subprocess.Popen([WS, path], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, start_new_session=True)
    PROCS.append(p)
    ok = 0
    dt = 999.0
    err = ''
    try:
        for _ in range(40):
            if p.poll() is not None:
                break
            try:
                s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
                s.close()
                break
            except OSError:
                time.sleep(0.05)
        s = socket.create_connection(('127.0.0.1', port), timeout=3)
        s.settimeout(3)
        req = (b'GET /about.html HTTP/1.1\r\nHost: pipe.test\r\n'
               b'Connection: keep-alive\r\n\r\n')
        t0 = time.time()
        buf = b''
        for i in range(2000):
            s.sendall(req)
            while b'\r\n\r\n' not in buf:
                buf += s.recv(65536)
            head, rest = buf.split(b'\r\n\r\n', 1)
            cl = 0
            for line in head.split(b'\r\n'):
                if line.lower().startswith(b'content-length:'):
                    cl = int(line.split(b':', 1)[1])
            while len(rest) < cl:
                rest += s.recv(65536)
            buf = rest[cl:]
            if head.startswith(b'HTTP/1.1 200'):
                ok += 1
        dt = time.time() - t0
        s.close()
    except Exception as e:
        err = repr(e)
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
            p.wait()
        try:
            err += ' stderr_bytes=%d' % len(p.stderr.read() or b'')
        except Exception:
            pass
        if p in PROCS:
            PROCS.remove(p)
        for stream in (p.stdout, p.stderr):
            try:
                stream.close()
            except Exception:
                pass
    check('event-loop-nonblocking-with-full-stderr-pipe',
          ok == 2000 and dt < 5.0, (ok, round(dt, 3), err))


def main():
    try:
        test_config_validation()
        test_json_and_rotation()
        test_nonblocking_stderr_pipe()
    finally:
        for p in list(PROCS):
            stop_proc(p)
        shutil.rmtree(TMP, ignore_errors=True)
    print('logging probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
