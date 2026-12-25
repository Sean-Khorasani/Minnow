#!/usr/bin/env python3
"""ECH (RFC 9849) + HPKE (RFC 9180) probe for tls_ech_key/tls_ech_config.

When the server backend advertises ech=1 (OpenSSL >= 4):
  - generates an ECH key/config PEM with `openssl ech`,
  - starts a TLS 1.3 server with tls_ech_key and completes an ECH handshake
    with `openssl s_client -ech_config_list` verifying ECH success, inner/outer
    names and certificate validation,
  - verifies the tls_ech_config alias loads the same ECH PEM,
  - verifies an invalid ECH file fails startup closed,
  - compiles/runs test/test_hpke.c (HPKE base-mode seal/open/export suites).
Backends without ECH support (mbedTLS / OpenSSL < 4) must report ech=0 and
reject tls_ech_* configs at startup.

Usage: python3 test/ech_probe.py <webserver_binary>
Prints ECH-PASS <name> / ECH-FAIL <name> lines; exits 0 iff all pass.
"""
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

WS = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
CERT = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.crt')
KEY = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.key')
HPKE_SRC = os.path.join(HERE, 'test_hpke.c')

TCP_PORT = 18184
TLS_PORT = 18185

TMP = tempfile.mkdtemp(prefix='minnow-ech-')
PASS = []
FAIL = []
PROCS = []


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('ECH-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('ECH-FAIL ' + name + (' :: ' + detail[:240] if detail else ''),
              flush=True)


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
    try:
        p._lf.close()
    except Exception:
        pass


def start_server(conf_text):
    path = os.path.join(TMP, 'srv_%d.conf' % len(os.listdir(TMP)))
    with open(path, 'w') as f:
        f.write(conf_text)
    lf = open(path + '.log', 'wb')
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf,
                         start_new_session=True)
    p._lf = lf
    p._path = path
    PROCS.append(p)
    for _ in range(80):
        if p.poll() is not None:
            break
        try:
            s = socket.create_connection(('127.0.0.1', TCP_PORT), timeout=0.2)
            s.close()
            return p
        except OSError:
            time.sleep(0.05)
    stop_proc(p)
    raise RuntimeError('server did not start: ' +
                       open(path + '.log', errors='replace').read()[:300])


def find_openssl_prefix():
    cands = []
    if os.environ.get('MF_OPENSSL_PREFIX'):
        cands.append(os.environ['MF_OPENSSL_PREFIX'])
    home = os.path.expanduser('~')
    cands += [
        os.path.join(home, '.local', 'openssl-4.1.1'),
        os.path.join(home, '.local', 'openssl-4.1.1-zlib'),
        '/usr/local/openssl-4.1.1',
    ]
    for pre in cands:
        if (os.path.isfile(os.path.join(pre, 'include', 'openssl', 'ech.h')) and
                os.path.isfile(os.path.join(pre, 'bin', 'openssl'))):
            return pre
    return None


def extract_echconfig_b64(pem_path):
    with open(pem_path) as f:
        txt = f.read()
    m = re.search(r'-----BEGIN ECHCONFIG-----\s*(.*?)\s*-----END ECHCONFIG-----',
                  txt, re.S)
    if not m:
        return None
    return ''.join(m.group(1).split())


def main():
    features = subprocess.check_output([WS, '--tls-features'],
                                       text=True, timeout=10).strip()
    ech_ok = 'ech=1' in features
    root = os.path.join(TMP, 'root')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('ech probe\n')
    base_conf = ('workers 1\n'
                 'server {\n'
                 '    listen 127.0.0.1:%d\n'
                 '    tls_listen 127.0.0.1:%d\n'
                 '    root %s\n'
                 '    server_name alpha.local\n'
                 '    tls_cert %s\n'
                 '    tls_key %s\n'
                 '    tls_ech_key %s\n'
                 '}\n')

    # Invalid ECH file must fail startup on every backend.
    bad_conf = os.path.join(TMP, 'bad_ech.conf')
    with open(bad_conf, 'w') as f:
        f.write(base_conf % (TCP_PORT, TLS_PORT, root, CERT, KEY, CERT))
    pb = subprocess.run([WS, bad_conf], capture_output=True, text=True,
                        timeout=5)
    bout = pb.stdout + pb.stderr
    check('invalid-ech-file-fails-closed',
          pb.returncode != 0 and 'ECH' in bout,
          'rc=%d out=%s' % (pb.returncode, bout[:200]))

    if not ech_ok:
        check('backend-without-ech', 'ech=0' in features, features)
        # tls_ech_config must fail closed as well.
        bad2 = os.path.join(TMP, 'bad_ech2.conf')
        with open(bad2, 'w') as f:
            f.write(('workers 1\nserver {\n'
                     '    listen 127.0.0.1:%d\n'
                     '    tls_listen 127.0.0.1:%d\n'
                     '    root %s\n'
                     '    tls_cert %s\n'
                     '    tls_key %s\n'
                     '    tls_ech_config %s\n}\n') %
                    (TCP_PORT, TLS_PORT, root, CERT, KEY, CERT))
        pb2 = subprocess.run([WS, bad2], capture_output=True, text=True,
                             timeout=5)
        bout2 = pb2.stdout + pb2.stderr
        check('backend-without-ech-config-fails-closed',
              pb2.returncode != 0 and 'ECH' in bout2, bout2[:200])
        print('ech probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
              flush=True)
        return 0 if not FAIL else 1

    check('ech-feature', 'ech=1' in features, features)
    prefix = find_openssl_prefix()
    check('openssl4-ech-tool-available', prefix is not None,
          'set MF_OPENSSL_PREFIX to an OpenSSL >= 4 install')
    if not prefix:
        print('ech probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
              flush=True)
        return 1
    env = dict(os.environ)
    env['LD_LIBRARY_PATH'] = (os.path.join(prefix, 'lib') + ':' +
                              env.get('LD_LIBRARY_PATH', ''))
    env['OPENSSL_CONF'] = '/dev/null'
    ossl = os.path.join(prefix, 'bin', 'openssl')
    ech_pem = os.path.join(TMP, 'ech.pem')
    gen = subprocess.run([ossl, 'ech', '-public_name', 'public.example',
                          '-out', ech_pem], capture_output=True, text=True,
                         timeout=15, env=env)
    cand = ''
    if gen.returncode == 0:
        cand = extract_echconfig_b64(ech_pem)
    check('ech-keygen', gen.returncode == 0 and bool(cand),
          (gen.stdout + gen.stderr)[:200] or 'no ECHCONFIG block')

    def s_client_ech():
        p = subprocess.run(
            [ossl, 's_client', '-connect', '127.0.0.1:%d' % TLS_PORT,
             '-servername', 'alpha.local', '-ech_config_list', cand,
             '-tls1_3', '-CAfile', CERT, '-verify_return_error', '-msg'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=12, env=env)
        return p.returncode, p.stdout + p.stderr

    if cand:
        p = start_server(base_conf % (TCP_PORT, TLS_PORT, root, CERT, KEY,
                                      ech_pem))
        try:
            rc, out = s_client_ech()
            check('ech-handshake-success',
                  rc == 0 and 'ECH: success: 1' in out and
                  'ECH: inner: alpha.local' in out and
                  'ECH: outer: public.example' in out and
                  'Verification: OK' in out,
                  'rc=%d out=%s' % (rc, out[:400]))
            # Plain non-ECH TLS connections must still work.
            plain = subprocess.run(
                [ossl, 's_client', '-connect', '127.0.0.1:%d' % TLS_PORT,
                 '-servername', 'alpha.local', '-tls1_3', '-CAfile', CERT,
                 '-verify_return_error', '-brief'],
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=12, env=env)
            check('plain-tls-still-works',
                  plain.returncode == 0 and 'CONNECTION ESTABLISHED' in
                  (plain.stdout + plain.stderr),
                  (plain.stdout + plain.stderr)[:200])
        finally:
            stop_proc(p)

    # tls_ech_config alias with the same ECH PEM.
    if cand:
        alias_conf = (base_conf % (TCP_PORT, TLS_PORT, root, CERT, KEY,
                                   ech_pem)).replace(
            '    tls_ech_key ' + ech_pem + '\n',
            '    tls_ech_config ' + ech_pem + '\n')
        p = start_server(alias_conf)
        try:
            rc, out = s_client_ech()
            check('tls-ech-config-alias',
                  rc == 0 and 'ECH: success: 1' in out,
                  'rc=%d out=%s' % (rc, out[:250]))
        finally:
            stop_proc(p)

    # HPKE primitive tests via OpenSSL OSSL_HPKE.
    hpke_bin = os.path.join(TMP, 'test_hpke')
    comp = subprocess.run(
        [os.environ.get('CC', 'cc'), '-O2', '-Wall', '-Wextra', '-Werror',
         '-I' + os.path.join(prefix, 'include'), HPKE_SRC,
         '-L' + os.path.join(prefix, 'lib'),
         '-Wl,-rpath,' + os.path.join(prefix, 'lib'),
         '-lssl', '-lcrypto', '-o', hpke_bin],
        capture_output=True, text=True, timeout=60)
    check('hpke-test-compiles', comp.returncode == 0,
          (comp.stdout + comp.stderr)[:200])
    if comp.returncode == 0:
        hr = subprocess.run([hpke_bin], capture_output=True, text=True,
                            timeout=30, env=env)
        seen = 0
        for line in ((hr.stdout or '') + (hr.stderr or '')).splitlines():
            if line.startswith('HPKE-PASS '):
                check(line[len('HPKE-PASS '):].strip(), True)
                seen += 1
            elif line.startswith('HPKE-FAIL '):
                check(line[len('HPKE-FAIL '):].strip(), False)
                seen += 1
        check('hpke-suite-ran', seen > 0 and hr.returncode == 0,
              'rc=%d out=%s' % (hr.returncode, hr.stdout[:200]))

    print('ech probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    if FAIL:
        print('failed checks: ' + ', '.join(FAIL), file=sys.stderr)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
