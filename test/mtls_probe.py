#!/usr/bin/env python3
"""Mutual-TLS (client certificate) and CRL enforcement probe.

Self-contained: generates a temporary client CA, valid/revoked/rogue client
certificates and a CRL with the system openssl CLI, starts isolated Minnow
instances on ephemeral ports, and verifies config fail-closed validation,
required/optional/off modes, CRL revocation, TLS 1.2/1.3 and per-SNI policies.

Usage: python3 test/mtls_probe.py <minnow_binary>
"""
import os
import re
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
TMP = tempfile.mkdtemp(prefix='minnow-mtls-')
OSSL = ('/usr/bin/openssl' if os.path.exists('/usr/bin/openssl')
        else (shutil.which('openssl') or 'openssl'))
SEQ = [0]


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('MTLS-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('MTLS-FAIL ' + name + (' :: ' + str(detail)[:240] if detail else ''),
              flush=True)


def run_cmd(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode('latin1', 'replace')
    except Exception as e:
        return -1, str(e)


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


def try_start_fails(conf_text, timeout=4.0):
    path = write_conf(conf_text)
    p = subprocess.Popen([WS, path], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
        return p.returncode, (out + err).decode('latin1', 'replace'), False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        return -9, 'timed out (server started)', True


def start_server(conf_text, port):
    path = write_conf(conf_text)
    logpath = path + '.log'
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
        log = open(logpath, encoding='latin1').read()
    except Exception:
        log = ''
    stop_proc(p)
    raise RuntimeError('server on port %d did not start (rc=%s): %s'
                       % (port, p.poll(), log[:400]))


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


def curl_https(port, host=None, extra=None):
    """Returns (rc, http_code, body_text)."""
    args = ['curl', '-sk', '--noproxy', '*', '-m', '6',
            '-o', os.path.join(TMP, 'body.bin'), '-w', '%{http_code}']
    if host:
        args += ['--resolve', '%s:%d:127.0.0.1' % (host, port)]
        url = 'https://%s:%d/' % (host, port)
    else:
        url = 'https://127.0.0.1:%d/' % port
    if extra:
        args += extra
    args.append(url)
    p = subprocess.run(args, capture_output=True, text=True, timeout=10)
    code = p.stdout.strip()
    try:
        body = open(os.path.join(TMP, 'body.bin'), 'rb').read().decode(
            'latin1', 'replace')
    except Exception:
        body = ''
    return p.returncode, code, body


def gen_fixtures():
    pki = os.path.join(TMP, 'pki')
    os.makedirs(os.path.join(pki, 'newcerts'), exist_ok=True)
    open(os.path.join(pki, 'index.txt'), 'w').close()
    open(os.path.join(pki, 'serial'), 'w').write('1000\n')
    open(os.path.join(pki, 'crlnumber'), 'w').write('1000\n')
    ca_key = os.path.join(pki, 'ca.key')
    ca_crt = os.path.join(pki, 'ca.crt')
    rc, out = run_cmd([OSSL, 'ecparam', '-name', 'prime256v1', '-genkey',
                       '-noout', '-out', ca_key])
    assert rc == 0, out
    rc, out = run_cmd([OSSL, 'req', '-new', '-x509', '-key', ca_key,
                       '-out', ca_crt, '-days', '3650',
                       '-subj', '/CN=Minnow Probe Client CA', '-sha256'])
    assert rc == 0, out
    cnf = os.path.join(pki, 'openssl.cnf')
    with open(cnf, 'w') as f:
        f.write("""[ca]
default_ca = CA_default
[CA_default]
dir = %s
database = %s/index.txt
new_certs_dir = %s/newcerts
certificate = %s/ca.crt
private_key = %s/ca.key
serial = %s/serial
crlnumber = %s/crlnumber
default_md = sha256
default_days = 3650
default_crl_days = 3650
unique_subject = no
policy = policy_any
x509_extensions = usr_cert
[policy_any]
commonName = supplied
[usr_cert]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = clientAuth
[crl_ext]
authorityKeyIdentifier=keyid:always
""" % (pki, pki, pki, pki, pki, pki, pki))

    def issue(name):
        key = os.path.join(pki, name + '.key')
        csr = os.path.join(pki, name + '.csr')
        crt = os.path.join(pki, name + '.crt')
        rc, out = run_cmd([OSSL, 'ecparam', '-name', 'prime256v1',
                           '-genkey', '-noout', '-out', key])
        assert rc == 0, out
        rc, out = run_cmd([OSSL, 'req', '-new', '-key', key, '-out', csr,
                           '-subj', '/CN=%s-client' % name])
        assert rc == 0, out
        rc, out = run_cmd([OSSL, 'ca', '-batch', '-notext', '-config', cnf,
                           '-in', csr, '-out', crt])
        assert rc == 0, out
        return crt, key

    good_crt, good_key = issue('good')
    revoked_crt, revoked_key = issue('revoked')
    rc, out = run_cmd([OSSL, 'ca', '-batch', '-config', cnf, '-revoke',
                       revoked_crt])
    assert rc == 0, out
    crl = os.path.join(pki, 'crl.pem')
    rc, out = run_cmd([OSSL, 'ca', '-batch', '-config', cnf, '-gencrl',
                       '-out', crl])
    assert rc == 0, out
    rogue_key = os.path.join(pki, 'rogue.key')
    rogue_crt = os.path.join(pki, 'rogue.crt')
    rc, out = run_cmd([OSSL, 'ecparam', '-name', 'prime256v1', '-genkey',
                       '-noout', '-out', rogue_key])
    assert rc == 0, out
    rc, out = run_cmd([OSSL, 'req', '-new', '-x509', '-key', rogue_key,
                       '-out', rogue_crt, '-days', '3650',
                       '-subj', '/CN=rogue-client', '-sha256'])
    assert rc == 0, out
    bad_ca = os.path.join(pki, 'bad-ca.crt')
    with open(bad_ca, 'w') as f:
        f.write('not a certificate\n')
    return {
        'ca': ca_crt, 'good_crt': good_crt, 'good_key': good_key,
        'revoked_crt': revoked_crt, 'revoked_key': revoked_key,
        'rogue_crt': rogue_crt, 'rogue_key': rogue_key,
        'crl': crl, 'bad_ca': bad_ca,
    }


def main():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cert_alpha = os.path.join(repo_root, 'test', 'tls', 'alpha.crt')
    key_alpha = os.path.join(repo_root, 'test', 'tls', 'alpha.key')
    cert_beta = os.path.join(repo_root, 'test', 'tls', 'beta.crt')
    key_beta = os.path.join(repo_root, 'test', 'tls', 'beta.key')
    root_dir = os.path.join(TMP, 'root')
    os.makedirs(root_dir, exist_ok=True)
    with open(os.path.join(root_dir, 'index.html'), 'w') as f:
        f.write('mtls-ok\n')

    features = subprocess.check_output([WS, '--tls-features'], text=True,
                                       timeout=10)
    check('capability-advertises-mtls', 'mtls=1' in features, features)

    fx = gen_fixtures()
    good_args = ['--cert', fx['good_crt'], '--key', fx['good_key']]
    revoked_args = ['--cert', fx['revoked_crt'], '--key', fx['revoked_key']]
    rogue_args = ['--cert', fx['rogue_crt'], '--key', fx['rogue_key']]

    def conf(port, ca=True, crl=False, verify='required', extra=''):
        s = ('workers 1\nadmin_listen none\nserver {\n'
             '    tls_listen 127.0.0.1:%d\n'
             '    server_name alpha.local\n'
             '    root %s\n'
             '    tls_cert %s\n'
             '    tls_key %s\n'
             % (port, root_dir, cert_alpha, key_alpha))
        if ca:
            s += '    tls_client_ca %s\n' % fx['ca']
        if crl:
            s += '    tls_crl %s\n' % fx['crl']
        if verify is not None:
            s += '    tls_verify_client %s\n' % verify
        if extra:
            s += extra
        s += '}\n'
        return s

    try:
        # 1. Config validation fails closed with line-numbered errors.
        rc, err, to = try_start_fails(conf(free_port(), ca=False,
                                           verify='required'))
        check('config-verify-requires-client-ca',
              rc != 0 and not to and
              'tls_verify_client requires tls_client_ca' in err and
              re.search(r':\d+:', err) is not None, err[:220])
        rc, err, to = try_start_fails(conf(free_port(), verify='bogus'))
        check('config-invalid-verify-value-rejected',
              rc != 0 and not to and
              'tls_verify_client expects' in err and
              re.search(r':\d+:', err) is not None, err[:220])
        p_missing = free_port()
        bad_missing = conf(p_missing).replace(fx['ca'],
                                              '/nonexistent/client-ca.crt')
        rc, err, to = try_start_fails(bad_missing)
        check('config-missing-client-ca-rejected-with-line',
              rc != 0 and not to and 'tls_client_ca:' in err and
              re.search(r':\d+:', err) is not None, err[:220])
        rc, err, to = try_start_fails(
            conf(free_port()).replace(fx['ca'], fx['bad_ca']))
        check('config-malformed-client-ca-fails-closed',
              rc != 0 and not to and 'failed to parse client CA bundle' in err,
              err[:220])

        # 2. Required mTLS with CRL enforcement.
        p_req = free_port()
        proc = start_server(conf(p_req, crl=True), p_req)
        try:
            rc, code, _ = curl_https(p_req)
            check('required-rejects-no-client-cert', rc != 0 and code != '200',
                  (rc, code))
            rc, code, body = curl_https(p_req, extra=good_args)
            check('required-accepts-valid-client-cert',
                  rc == 0 and code == '200' and body.strip() == 'mtls-ok',
                  (rc, code, body[:40]))
            rc, code, _ = curl_https(p_req, extra=good_args + [
                '--tlsv1.2', '--tls-max', '1.2'])
            check('required-valid-client-tls12', rc == 0 and code == '200',
                  (rc, code))
            rc, code, _ = curl_https(p_req, extra=good_args + ['--tlsv1.3'])
            check('required-valid-client-tls13', rc == 0 and code == '200',
                  (rc, code))
            rc, code, _ = curl_https(p_req, extra=revoked_args)
            check('required-rejects-crl-revoked-client',
                  rc != 0 and code != '200', (rc, code))
            rc, code, _ = curl_https(p_req, extra=rogue_args)
            check('required-rejects-untrusted-client',
                  rc != 0 and code != '200', (rc, code))
        finally:
            stop_proc(proc)

        # 3. Optional mTLS: absent cert allowed, presented cert must verify.
        p_opt = free_port()
        proc = start_server(conf(p_opt, crl=True, verify='optional'), p_opt)
        try:
            rc, code, _ = curl_https(p_opt)
            check('optional-allows-absent-client-cert',
                  rc == 0 and code == '200', (rc, code))
            rc, code, _ = curl_https(p_opt, extra=good_args)
            check('optional-accepts-valid-client-cert',
                  rc == 0 and code == '200', (rc, code))
            rc, code, _ = curl_https(p_opt, extra=revoked_args)
            check('optional-rejects-revoked-presented-cert',
                  rc != 0 and code != '200', (rc, code))
            rc, code, _ = curl_https(p_opt, extra=rogue_args)
            check('optional-rejects-untrusted-presented-cert',
                  rc != 0 and code != '200', (rc, code))
        finally:
            stop_proc(proc)

        # 4. Without a CRL the revoked (chain-valid) client is accepted.
        p_nocrl = free_port()
        proc = start_server(conf(p_nocrl, crl=False), p_nocrl)
        try:
            rc, code, _ = curl_https(p_nocrl, extra=revoked_args)
            check('without-crl-chain-valid-revoked-client-accepted',
                  rc == 0 and code == '200', (rc, code))
        finally:
            stop_proc(proc)

        # 5. verify_client off: CA configured but no client cert requested.
        p_off = free_port()
        proc = start_server(conf(p_off, crl=True, verify='0'), p_off)
        try:
            rc, code, _ = curl_https(p_off)
            check('verify-off-serves-without-client-cert',
                  rc == 0 and code == '200', (rc, code))
            rc, code, _ = curl_https(p_off, extra=revoked_args)
            check('verify-off-does-not-request-client-cert',
                  rc == 0 and code == '200', (rc, code))
        finally:
            stop_proc(proc)

        # 6. Per-SNI policies on one listener: alpha requires CRL-checked mTLS,
        # beta stays plain HTTPS.
        p_mix = free_port()
        conf_mix = (
            'workers 1\nadmin_listen none\n'
            'server {\n'
            '    tls_listen 127.0.0.1:%d\n    server_name alpha.local\n'
            '    root %s\n    tls_cert %s\n    tls_key %s\n'
            '    tls_client_ca %s\n    tls_verify_client required\n'
            '    tls_crl %s\n}\n'
            'server {\n'
            '    tls_listen 127.0.0.1:%d\n    server_name beta.local\n'
            '    root %s\n    tls_cert %s\n    tls_key %s\n}\n'
        ) % (p_mix, root_dir, cert_alpha, key_alpha, fx['ca'], fx['crl'],
             p_mix, root_dir, cert_beta, key_beta)
        proc = start_server(conf_mix, p_mix)
        try:
            rc, code, _ = curl_https(p_mix, host='beta.local')
            check('sni-beta-plain-without-cert',
                  rc == 0 and code == '200', (rc, code))
            rc, code, _ = curl_https(p_mix, host='alpha.local')
            check('sni-alpha-required-without-cert-fails',
                  rc != 0 and code != '200', (rc, code))
            rc, code, _ = curl_https(p_mix, host='alpha.local',
                                     extra=good_args)
            check('sni-alpha-required-with-valid-cert',
                  rc == 0 and code == '200', (rc, code))
            rc, code, _ = curl_https(p_mix, host='alpha.local',
                                     extra=revoked_args)
            check('sni-alpha-required-rejects-revoked',
                  rc != 0 and code != '200', (rc, code))
        finally:
            stop_proc(proc)
    finally:
        for p in list(PROCS):
            stop_proc(p)
        shutil.rmtree(TMP, ignore_errors=True)

    print('mtls probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
