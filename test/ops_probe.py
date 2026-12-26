#!/usr/bin/env python3
"""Operational hardening probe: user/group drop, chroot, pid_file, systemd
notify readiness/reload/shutdown, and fail-closed validation.

Usage: python3 test/ops_probe.py <minnow_binary>
"""
import grp
import os
import pwd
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
TMP = tempfile.mkdtemp(prefix='minnow-ops-')
SEQ = [0]
IS_ROOT = (os.geteuid() == 0)


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('OPS-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('OPS-FAIL ' + name + (' :: ' + str(detail)[:240] if detail else ''),
              flush=True)


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def write_conf(text, name=None):
    SEQ[0] += 1
    path = os.path.join(TMP, name or ('srv_%d.conf' % SEQ[0]))
    with open(path, 'w') as f:
        f.write(text)
    return path


def try_run(conf_text, timeout=4.0, extra_args=None):
    path = write_conf(conf_text)
    args = [WS] + (extra_args or []) + [path]
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).decode('latin1', 'replace')
    except subprocess.TimeoutExpired as e:
        return -9, 'timeout: ' + str(e)


def start_server(conf_text, port, env=None):
    path = write_conf(conf_text)
    logpath = path + '.out'
    lf = open(logpath, 'wb')
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf,
                         start_new_session=True, env=e)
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


def http_get(port):
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.settimeout(3)
    s.sendall(b'GET / HTTP/1.1\r\nHost: ops.test\r\nConnection: close\r\n\r\n')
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
    opsroot = os.path.join(TMP, 'www')
    os.makedirs(opsroot, exist_ok=True)
    with open(os.path.join(opsroot, 'index.html'), 'w') as f:
        f.write('ops-ok\n')
    os.chmod(TMP, 0o755)
    os.chmod(opsroot, 0o755)
    os.chmod(os.path.join(opsroot, 'index.html'), 0o644)

    try:
        # 1. Config validation fails closed with line numbers.
        base_port = free_port()
        rc, out = try_run(
            'listen 127.0.0.1:%d\nroot %s\nuser no-such-mf-user\n'
            % (base_port, opsroot))
        check('unknown-user-fails-closed-with-line',
              rc != 0 and 'unknown user' in out and ':3:' in out, out[:220])
        conf_badgrp = write_conf(
            'listen 127.0.0.1:%d\nroot %s\ngroup no-such-mf-group\n'
            % (free_port(), opsroot))
        rc, out = try_run(open(conf_badgrp).read())
        check('unknown-group-fails-closed-with-line',
              rc != 0 and 'unknown group' in out and ':3:' in out, out[:220])
        rc, out = try_run(
            'listen 127.0.0.1:%d\nroot %s\nuser no-such-mf-user\n'
            % (free_port(), opsroot), extra_args=['-t'])
        check('config-test-validates-operational-identity',
              rc != 0 and 'unknown user' in out, out[:220])
        # Global-only directives rejected inside server blocks.
        rc, out = try_run(
            'server {\n listen 127.0.0.1:%d\n root %s\n pid_file x.pid\n}\n'
            % (free_port(), opsroot))
        check('pid-file-inside-server-block-rejected',
              rc != 0 and 'pid_file is global-only' in out, out[:200])

        if not IS_ROOT:
            rc, out = try_run(
                'listen 127.0.0.1:%d\nroot %s\nuser 0\n'
                % (free_port(), opsroot))
            check('non-root-user-drop-fails-closed',
                  rc != 0 and 'requires root' in out, out[:220])
            rc, out = try_run(
                'listen 127.0.0.1:%d\nroot %s\nchroot %s\n'
                % (free_port(), opsroot, TMP))
            check('non-root-chroot-fails-closed',
                  rc != 0 and 'chroot: requires root' in out, out[:220])
            # Matching current identity is accepted and serves normally.
            me = pwd.getpwuid(os.geteuid())
            try:
                gname = grp.getgrgid(os.getegid()).gr_name
            except KeyError:
                gname = str(os.getegid())
            p = free_port()
            proc = start_server(
                'workers 1\nadmin_listen none\nlisten 127.0.0.1:%d\n'
                'root %s\nuser %s\ngroup %s\n'
                % (p, opsroot, me.pw_name, gname), p)
            try:
                check('matching-current-user-group-accepted',
                      http_get(p).startswith(b'HTTP/1.1 200'))
            finally:
                stop_proc(proc)
        else:
            # Root environment: verify the worker actually changes uid/gid.
            p = free_port()
            proc = start_server(
                'workers 1\nadmin_listen none\nlisten 127.0.0.1:%d\n'
                'root %s\nuser 65534\ngroup 65534\n'
                % (p, opsroot), p)
            try:
                children = []
                for _ in range(30):
                    try:
                        for name in os.listdir('/proc'):
                            if not name.isdigit():
                                continue
                            try:
                                st = open('/proc/%s/stat' % name).read()
                                ppid = int(st.split(') ', 1)[1].split()[1])
                            except Exception:
                                continue
                            if ppid == proc.pid:
                                children.append(int(name))
                    except Exception:
                        pass
                    if children:
                        break
                    time.sleep(0.05)
                status = ''
                if children:
                    status = open('/proc/%d/status' % children[0]).read()
                uidline = [x for x in status.splitlines()
                           if x.startswith('Uid:')]
                gidline = [x for x in status.splitlines()
                           if x.startswith('Gid:')]
                check('root-worker-drops-to-configured-uid-gid',
                      bool(children) and uidline and gidline and
                      str(65534) in uidline[0] and str(65534) in gidline[0],
                      (children, uidline, gidline))
                check('dropped-worker-serves-requests',
                      http_get(p).startswith(b'HTTP/1.1 200'))
            finally:
                stop_proc(proc)
            # Root chroot jail: absolute root inside the jail is served.
            jail = os.path.join(TMP, 'jail')
            os.makedirs(os.path.join(jail, 'www'), exist_ok=True)
            with open(os.path.join(jail, 'www', 'index.html'), 'w') as f:
                f.write('jailed-ok\n')
            os.chmod(jail, 0o755)
            os.chmod(os.path.join(jail, 'www'), 0o755)
            os.chmod(os.path.join(jail, 'www', 'index.html'), 0o644)
            p = free_port()
            proc = start_server(
                'workers 1\nadmin_listen none\nlisten 127.0.0.1:%d\n'
                'root /www\nchroot %s\nuser 65534\ngroup 65534\n'
                % (p, jail), p)
            try:
                resp = http_get(p)
                check('chroot-jail-serves-absolute-root',
                      resp.startswith(b'HTTP/1.1 200') and
                      b'jailed-ok' in resp, resp[:120])
            finally:
                stop_proc(proc)

        # 2. pid_file written for master, removed on graceful exit.
        p = free_port()
        pidname = 'ops_%d.pid' % p
        pidpath = os.path.join(TMP, pidname)
        proc = start_server(
            'workers 2\nadmin_listen none\nlisten 127.0.0.1:%d\nroot %s\n'
            'pid_file %s\n' % (p, opsroot, pidname), p)
        try:
            okpid = False
            for _ in range(20):
                if os.path.exists(pidpath):
                    try:
                        okpid = int(open(pidpath).read().strip()) == proc.pid
                    except Exception:
                        okpid = False
                    if okpid:
                        break
                time.sleep(0.05)
            check('pid-file-contains-master-pid', okpid,
                  open(pidpath).read()[:40] if os.path.exists(pidpath) else 'missing')
            check('pid-file-server-serves', http_get(p).startswith(b'HTTP/1.1 200'))
        finally:
            stop_proc(proc)
        time.sleep(0.1)
        check('pid-file-removed-on-graceful-exit', not os.path.exists(pidpath))
        rc, out = try_run(
            'listen 127.0.0.1:%d\nroot %s\npid_file /nonexistent-mf-dir/x.pid\n'
            % (free_port(), opsroot))
        check('unwritable-pid-file-fails-startup',
              rc != 0 and 'pid_file' in out, out[:200])

        # 3. systemd notify: READY on startup, RELOADING/READY on reload,
        # STOPPING on graceful shutdown.
        nsock_path = os.path.join(TMP, 'notify.sock')
        try:
            os.unlink(nsock_path)
        except OSError:
            pass
        nsock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        nsock.bind(nsock_path)
        nsock.settimeout(0.1)
        p = free_port()
        admin_path = os.path.join(TMP, 'ops_admin.sock')
        try:
            os.unlink(admin_path)
        except OSError:
            pass
        conf_path = write_conf(
            'workers 1\nadmin_listen %s\nlisten 127.0.0.1:%d\nroot %s\n'
            'log_level silent\n' % (admin_path, p, opsroot), 'notify.conf')
        lf = open(conf_path + '.out', 'wb')
        ne = dict(os.environ)
        ne['NOTIFY_SOCKET'] = nsock_path
        proc = subprocess.Popen([WS, conf_path], stdout=lf, stderr=lf,
                                start_new_session=True, env=ne)
        proc._mf_logfile = lf
        PROCS.append(proc)

        def drain(wait=0.6, want=None):
            got = []
            end = time.time() + wait
            while time.time() < end:
                try:
                    d = nsock.recv(4096).decode('latin1', 'replace')
                    got.append(d)
                    if want and want in d:
                        break
                except socket.timeout:
                    pass
            return got

        try:
            ready = False
            deadline = time.time() + 4
            all_msgs = []
            while time.time() < deadline and not ready:
                for d in drain(0.15):
                    all_msgs.append(d)
                if any('READY=1' in x for x in all_msgs):
                    ready = True
            check('systemd-notify-ready-on-startup', ready, all_msgs)
            # Wait for admin socket and issue reload.
            for _ in range(30):
                if os.path.exists(admin_path):
                    break
                time.sleep(0.05)
            reply = admin_cmd(admin_path, 'reload')
            msgs = drain(1.0, want='READY=1')
            joined = ''.join(msgs)
            check('systemd-notify-reloading-and-ready-on-reload',
                  reply.startswith('OK') and 'RELOADING=1' in joined and
                  'READY=1' in joined, (reply[:80], joined[:200]))
            os.kill(proc.pid, signal.SIGTERM)
            proc.wait(timeout=8)
            stopmsgs = drain(1.0, want='STOPPING=1')
            check('systemd-notify-stopping-on-shutdown',
                  any('STOPPING=1' in x for x in stopmsgs), stopmsgs)
        finally:
            try:
                stop_proc(proc)
            except Exception:
                pass
            nsock.close()
            try:
                os.unlink(nsock_path)
            except OSError:
                pass

        # 3b. Shared rate-limit buckets persist across admin reload (workers 2).
        rp = free_port()
        radmin = os.path.join(TMP, 'ops_rate_admin.sock')
        try:
            os.unlink(radmin)
        except OSError:
            pass
        rtext = ('workers 2\nadmin_listen %s\nlisten 127.0.0.1:%d\nroot %s\n'
                 'rate_limit 2 60 ip\nlog_level silent\n' %
                 (radmin, rp, opsroot))
        rproc = start_server(rtext, rp)
        try:
            def hget(port):
                try:
                    sk = socket.create_connection(('127.0.0.1', port), 2)
                    sk.sendall(b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
                    data = b''
                    while True:
                        try:
                            c = sk.recv(65536)
                        except OSError:
                            break
                        if not c:
                            break
                        data += c
                    sk.close()
                    return data.split(b' ', 2)[1] if b' ' in data else b''
                except OSError:
                    return b''
            a1 = hget(rp)
            for _ in range(30):
                if os.path.exists(radmin):
                    break
                time.sleep(0.05)
            reply = admin_cmd(radmin, 'reload')
            time.sleep(0.25)
            a2 = hget(rp)
            a3 = hget(rp)
            check('rate-limit-buckets-persist-across-reload',
                  a1 == b'200' and reply.startswith('OK') and
                  a2 == b'200' and a3 == b'429',
                  'codes=%r,%r,%r reply=%r' % (a1, a2, a3, reply[:80]))
        finally:
            stop_proc(rproc)
            try:
                os.unlink(radmin)
            except OSError:
                pass

        # 4. Two instances have distinct SHM namespaces and admin state; SHM
        # blocks are unlinked when the master exits.
        try:
            shm_before = set(x for x in os.listdir('/dev/shm')
                             if x.startswith('mfws-ctl-'))
        except OSError:
            shm_before = set()
        p1, p2 = free_port(), free_port()
        a1 = os.path.join(TMP, 'a1.sock')
        a2 = os.path.join(TMP, 'a2.sock')
        for a in (a1, a2):
            try:
                os.unlink(a)
            except OSError:
                pass
        proc1 = start_server(
            'workers 1\nadmin_listen %s\nlisten 127.0.0.1:%d\nroot %s\n'
            'log_level silent\n' % (a1, p1, opsroot), p1)
        proc2 = start_server(
            'workers 1\nadmin_listen %s\nlisten 127.0.0.1:%d\nroot %s\n'
            'log_level silent\n' % (a2, p2, opsroot), p2)
        shm_after = set()
        try:
            try:
                shm_after = set(x for x in os.listdir('/dev/shm')
                                if x.startswith('mfws-ctl-'))
            except OSError:
                pass
            new_shm = shm_after - shm_before
            check('instances-use-distinct-shm-namespaces', len(new_shm) >= 2,
                  sorted(new_shm))
            for _ in range(30):
                if os.path.exists(a1) and os.path.exists(a2):
                    break
                time.sleep(0.03)
            reply = admin_cmd(a1, 'pause 0')
            c1 = http_get(p1)
            c2 = http_get(p2)
            check('instance-pause-state-isolated',
                  reply.startswith('OK') and
                  c1.startswith(b'HTTP/1.1 503') and
                  c2.startswith(b'HTTP/1.1 200'),
                  (reply[:60], c1[:26], c2[:26]))
        finally:
            stop_proc(proc1)
            stop_proc(proc2)
            time.sleep(0.15)
        try:
            shm_end = set(x for x in os.listdir('/dev/shm')
                          if x.startswith('mfws-ctl-'))
        except OSError:
            shm_end = set()
        check('instance-shm-blocks-removed-on-exit',
              not ((shm_end - shm_before) & new_shm), sorted(new_shm))
    finally:
        for p in list(PROCS):
            stop_proc(p)
        shutil.rmtree(TMP, ignore_errors=True)

    print('ops probe: %d passed, %d failed (root=%d)'
          % (len(PASS), len(FAIL), int(IS_ROOT)), flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
