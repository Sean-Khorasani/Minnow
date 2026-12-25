#!/usr/bin/env python3
"""RFC 8879 TLS certificate compression probe (tls_cert_compression).

Self-contained: starts and stops its own Minnow processes on ports
18146-18149 with temporary configs/certs under a temp dir, always cleaning up
exact process groups in finally blocks.

Backend-aware via `<ws> --tls-features`:
  - cert_compression_zlib=1: verifies real TLS 1.3 CompressedCertificate (type 25)
    wire messages via openssl s_client -msg, zlib.decompress of compressed body,
    exact TLS 1.3 certificate_list parsing and DER match against server cert
    files, SNI per-site compression flags, RSA/ECDSA/ML-DSA slots, opt-out
    (-no_rx_cert_comp), non-advertising Python ssl clients, ALPN h2 + HTTP/1.1,
    TLS 1.2 unaffected, size-benefit fallback on bare ML-DSA, ML-DSA SAN delta.
  - cert_compression_zlib=0: verifies tls_cert_compression 1 fails closed at
    startup with line-numbered errors (mbedTLS, OpenSSL 3.0.x, OpenSSL 4.x built
    without zlib BIOs), while tls_cert_compression 0 works normally.

Usage:
    python3 test/cert_comp_probe.py <minnow_binary>

Prints CERTC-PASS <name> or CERTC-FAIL <name> per check and exits 0 iff all pass.
"""
import base64
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import zlib

WS = sys.argv[1]
PASS = []
FAIL = []
PROCS = []
TMP = tempfile.mkdtemp(prefix='minnow-cc-')

# Identify matching openssl binary for libssl linked by Minnow (via ldd).
OSSL_BIN = None
OSSL_ENV = dict(os.environ)


def find_openssl_for_ws():
    global OSSL_BIN, OSSL_ENV
    try:
        out = subprocess.check_output(['ldd', WS], text=True, timeout=10)
    except Exception:
        out = ''
    m = re.search(r'libssl\.so[^\s]*\s*=>\s*(\S+)', out)
    if m:
        libdir = os.path.dirname(m.group(1))
        prefix = os.path.dirname(libdir)
        cand = os.path.join(prefix, 'bin', 'openssl')
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            OSSL_BIN = cand
            env = dict(os.environ)
            env['LD_LIBRARY_PATH'] = libdir + (':' + env['LD_LIBRARY_PATH']
                                               if env.get('LD_LIBRARY_PATH') else '')
            env['OPENSSL_CONF'] = '/dev/null'
            OSSL_ENV = env
            return
    sys_bin = 'openssl'
    OSSL_BIN = sys_bin
    env = dict(os.environ)
    env['OPENSSL_CONF'] = '/dev/null'
    OSSL_ENV = env


find_openssl_for_ws()

FEATURES = subprocess.check_output([WS, '--tls-features'], text=True, timeout=10)
ZLIB_OK = 'cert_compression_zlib=1' in FEATURES
MLDSA_OK = 'mldsa=1' in FEATURES

check_results = []


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('CERTC-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('CERTC-FAIL ' + name + (' :: ' + detail[:240] if detail else ''), flush=True)


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def write_conf(text):
    path = os.path.join(TMP, 'srv_%d.conf' % (len(os.listdir(TMP)) + 1))
    with open(path, 'w') as f:
        f.write(text)
    return path


def try_start_fails(conf_text, timeout=4.0):
    """Run Minnow expecting quick startup failure. Returns (rc, stderr, timed_out)."""
    path = write_conf(conf_text)
    p = subprocess.Popen([WS, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
        return p.returncode, (out + err).decode('utf-8', 'replace'), False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        return -9, 'timed out (server started instead of failing)', True


def start_server(conf_text, port):
    path = write_conf(conf_text)
    logpath = path + '.log'
    lf = open(logpath, 'wb')
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf, start_new_session=True)
    p._mf_logfile = lf
    p._mf_logpath = logpath
    PROCS.append(p)
    for _ in range(40):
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
        errtxt = open(logpath).read()
    except Exception:
        errtxt = ''
    stop_proc(p)
    raise RuntimeError('server on port %d did not start (rc=%s): %s' % (port, p.poll(), errtxt[:400]))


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


def s_client(port, servername, extra, timeout=15):
    cmd = [OSSL_BIN, 's_client', '-connect', '127.0.0.1:%d' % port,
           '-servername', servername] + extra
    p = subprocess.run(cmd, input=b'GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' % servername.encode(),
                       capture_output=True, env=OSSL_ENV, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).decode('latin1', 'replace')


def s_client_hold(port, servername, proto, extra, hold=0.9, timeout=8):
    """Keep s_client open briefly so post-handshake TLS 1.3 tickets arrive."""
    cmd = [OSSL_BIN, 's_client', '-connect', '127.0.0.1:%d' % port,
           '-servername', servername, proto] + extra
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, env=OSSL_ENV)
    time.sleep(hold)
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
    return out.decode('latin1', 'replace')


def parse_handshake_msgs(txt):
    """Extract received handshake message buffers from `s_client -msg` text.
    Returns list of raw message bytes (including 4-byte handshake header when
    present — validated by length field)."""
    lines = txt.splitlines()
    out = []
    for i, ln in enumerate(lines):
        if ln.startswith('<<<') and 'Handshake' in ln and 'length ' in ln:
            hexbytes = []
            for j in range(i + 1, min(i + 800, len(lines))):
                toks = lines[j].strip().split()
                if toks and all(len(t) == 2 and all(c in '0123456789abcdefABCDEF' for c in t) for t in toks):
                    hexbytes.extend(toks)
                else:
                    break
            if hexbytes:
                b = bytes.fromhex(''.join(hexbytes))
                out.append(b)
    return out


def msg_types(txt):
    types = []
    for b in parse_handshake_msgs(txt):
        if len(b) >= 4 and int.from_bytes(b[1:4], 'big') == len(b) - 4:
            types.append(b[0])
        elif len(b) >= 1:
            # If header not included in hex dump, infer from known handshake msg types
            types.append(('body', b[0]))
    return types


def extract_cc(txt):
    """Find CompressedCertificate (handshake type 25) and decode zlib payload.
    Returns (alg, ulen, clen, ders) or None."""
    for b in parse_handshake_msgs(txt):
        if len(b) >= 4 and b[0] == 25 and int.from_bytes(b[1:4], 'big') == len(b) - 4:
            body = b[4:]
            if len(body) < 8:
                return None
            alg = int.from_bytes(body[0:2], 'big')
            ulen = int.from_bytes(body[2:5], 'big')
            clen = int.from_bytes(body[5:8], 'big')
            if len(body) != 8 + clen:
                return None
            dec = zlib.decompress(body[8:8 + clen])
            if len(dec) != ulen or dec[0] != 0:
                return None
            # TLS 1.3 Certificate body: 0x00 context len, u24 list len, entries
            pos = 1
            llen = int.from_bytes(dec[pos:pos + 3], 'big')
            pos += 3
            end = pos + llen
            if end != len(dec):
                return None
            ders = []
            while pos < end:
                if pos + 3 > end:
                    return None
                cl = int.from_bytes(dec[pos:pos + 3], 'big')
                pos += 3
                if pos + cl + 2 > end:
                    return None
                ders.append(dec[pos:pos + cl])
                pos += cl
                el = int.from_bytes(dec[pos:pos + 2], 'big')
                pos += 2 + el
            if pos != end:
                return None
            return alg, ulen, clen, ders
    return None


def has_plain_cert11(txt):
    for b in parse_handshake_msgs(txt):
        if len(b) >= 4 and b[0] == 11 and int.from_bytes(b[1:4], 'big') == len(b) - 4:
            return True
    return False


def x509_der(cert_path):
    p = subprocess.run([OSSL_BIN, 'x509', '-in', cert_path, '-outform', 'DER'],
                       capture_output=True, env=OSSL_ENV, check=True, timeout=10)
    return p.stdout


def curl_code(url, extra):
    p = subprocess.run(['curl', '-sk', '-o', '/dev/null', '-w', '%{http_code} %{http_version}'] + extra + [url],
                       capture_output=True, text=True, timeout=10)
    return p.stdout.strip()


def py_ssl_get(port, sni, tls12=False):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=5),
                        server_hostname=sni)
    ver = s.version()
    s.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' % sni).encode())
    buf = b''
    while True:
        b = s.recv(65536)
        if not b:
            break
        buf += b
    s.close()
    return ver, buf


def main():
    # Resolve fixtures relative to the repository root.
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cert_alpha = os.path.join(repo_root, 'test', 'tls', 'alpha.crt')
    key_alpha = os.path.join(repo_root, 'test', 'tls', 'alpha.key')
    cert_beta = os.path.join(repo_root, 'test', 'tls', 'beta.crt')
    key_beta = os.path.join(repo_root, 'test', 'tls', 'beta.key')
    der_alpha = x509_der(cert_alpha)
    der_beta = x509_der(cert_beta)

    root_dir = os.path.join(TMP, 'root')
    os.makedirs(root_dir, exist_ok=True)
    with open(os.path.join(root_dir, 'index.html'), 'w') as f:
        f.write('<html><body>cert compression OK</body></html>\n')

    try:
        # 1. Invalid directive values fail with line-numbered error.
        rc1, e1, to1 = try_start_fails(
            'server {\n    listen 127.0.0.1:%d\n    tls_cert_compression yes\n}\n' % free_port())
        rc2, e2, to2 = try_start_fails(
            'server {\n    listen 127.0.0.1:%d\n    tls_cert_compression\n}\n' % free_port())
        check('config-invalid-value-rejected-with-line-number',
              rc1 != 0 and not to1 and rc2 != 0 and not to2 and
              re.search(r':\d+: .*tls_cert_compression', e1) is not None and
              re.search(r':\d+: .*tls_cert_compression', e2) is not None,
              (e1 + e2)[:200])

        # 2. tls_cert_compression without tls_listen in scope fails closed.
        rc, err, to = try_start_fails(
            'server {\n    listen 127.0.0.1:%d\n    tls_cert_compression 1\n}\n' % free_port())
        check('config-on-plaintext-scope-rejected-with-line-number',
              rc != 0 and not to and 'tls_listen' in err and re.search(r':\d+:', err) is not None,
              err[:200])

        # 3. Explicit tls_cert_compression 0 works and serves HTTPS 200.
        p0 = free_port()
        try:
            proc = start_server(
                'server {\n    tls_listen 127.0.0.1:%d\n    server_name alpha.local\n'
                '    root %s\n    tls_cert %s\n    tls_key %s\n    tls_cert_compression 0\n}\n'
                % (p0, root_dir, cert_alpha, key_alpha), p0)
            code = curl_code('https://127.0.0.1:%d/' % p0, [])
            stop_proc(proc)
            check('tls-cert-comp-explicit-0-starts-and-serves-https',
                  code.startswith('200 '), code)
        except Exception as e:
            check('tls-cert-comp-explicit-0-starts-and-serves-https', False, str(e))

        # 4. Default (directive omitted) never compresses: plain Certificate (11).
        p1 = free_port()
        try:
            proc = start_server(
                'server {\n    tls_listen 127.0.0.1:%d\n    server_name alpha.local\n'
                '    root %s\n    tls_cert %s\n    tls_key %s\n}\n'
                % (p1, root_dir, cert_alpha, key_alpha), p1)
            rc_s, txt = s_client(p1, 'alpha.local', ['-tls1_3', '-msg'])
            code = curl_code('https://127.0.0.1:%d/' % p1, [])
            stop_proc(proc)
            cc = extract_cc(txt) if 'Handshake' in txt else None
            check('default-omitted-directive-sends-uncompressed-certificate',
                  cc is None and code.startswith('200 ') and
                  (has_plain_cert11(txt) or 11 in msg_types(txt) or 'CONNECTION ESTABLISHED' in txt),
                  txt[-300:])
        except Exception as e:
            check('default-omitted-directive-sends-uncompressed-certificate', False, str(e))

        # 5. Backend gate: tls_cert_compression 1 either fails closed cleanly with line
        #    (zlib BIO unavailable / unsupported backend) or actually compresses.
        p2 = free_port()
        conf5 = ('server {\n    tls_listen 127.0.0.1:%d\n    server_name alpha.local\n'
                 '    root %s\n    tls_cert %s\n    tls_key %s\n'
                 '    tls_cert_compression 1\n    tls_min_version 1.3\n}\n'
                 % (p2, root_dir, cert_alpha, key_alpha))
        if not ZLIB_OK:
            rc, err, to = try_start_fails(conf5)
            check('tls-cert-comp-1-fails-closed-with-line-when-backend-lacks-zlib',
                  rc != 0 and not to and 'tls_cert_compression' in err and
                  ('config line ' in err or re.search(r':\d+:', err) is not None) and
                  ('zlib' in err.lower() or 'not supported' in err.lower()),
                  err[:240])
        else:
            try:
                proc = start_server(conf5, p2)
                rc_s, txt = s_client(p2, 'alpha.local', ['-tls1_3', '-msg'])
                cc = extract_cc(txt)
                code = curl_code('https://127.0.0.1:%d/' % p2, [])
                stop_proc(proc)
                check('tls13-compressedcertificate-negotiated-when-zlib-and-client-offer',
                      cc is not None and code.startswith('200 '), txt[-300:])
                if cc is not None:
                    alg, ulen, clen, ders = cc
                    check('compressedcertificate-zlib-alg1-payload-decompresses-and-shrinks',
                          alg == 1 and clen < ulen and ders and ders[0] == der_alpha,
                          'alg=%d ulen=%d clen=%d' % (alg, ulen, clen))
                else:
                    check('compressedcertificate-zlib-alg1-payload-decompresses-and-shrinks', False, txt[-200:])
            except Exception as e:
                check('tls13-compressedcertificate-negotiated-when-zlib-and-client-offer', False, str(e))
                check('compressedcertificate-zlib-alg1-payload-decompresses-and-shrinks', False, str(e))

        if ZLIB_OK:
            # 6. Client opt-out (-no_rx_cert_comp) -> uncompressed Certificate (11).
            p3 = free_port()
            proc = start_server(conf5.replace(str(p2), str(p3)), p3)
            try:
                _, txt_nc = s_client(p3, 'alpha.local', ['-tls1_3', '-msg', '-no_rx_cert_comp'])
                check('client-opt-out-no-rx-cert-comp-gets-plain-certificate',
                      extract_cc(txt_nc) is None and has_plain_cert11(txt_nc), txt_nc[-200:])
            finally:
                stop_proc(proc)

            # 7. Non-advertising Python stdlib ssl client interoperates (HTTP 200).
            p4 = free_port()
            proc = start_server(conf5.replace(str(p2), str(p4)), p4)
            try:
                ver, body = py_ssl_get(p4, 'alpha.local')
                check('python-stdlib-ssl-without-extension-gets-http200',
                      ver == 'TLSv1.3' and b'200 OK' in body and b'cert compression OK' in body,
                      '%s %r' % (ver, body[:60]))
            finally:
                stop_proc(proc)

            # 8. Per-vhost flags on same listener: one compressed, neighbor off -> uncompressed.
            p5 = free_port()
            conf_sni_mixed = (
                'server {\n    tls_listen 127.0.0.1:%d\n    server_name alpha.local\n'
                '    root %s\n    tls_cert %s\n    tls_key %s\n    tls_cert_compression 1\n}\n'
                'server {\n    tls_listen 127.0.0.1:%d\n    server_name beta.local\n'
                '    root %s\n    tls_cert %s\n    tls_key %s\n    tls_cert_compression 0\n}\n'
            ) % (p5, root_dir, cert_alpha, key_alpha, p5, root_dir, cert_beta, key_beta)
            proc = start_server(conf_sni_mixed, p5)
            try:
                _, ta = s_client(p5, 'alpha.local', ['-tls1_3', '-msg'])
                _, tb = s_client(p5, 'beta.local', ['-tls1_3', '-msg'])
                ca = extract_cc(ta)
                cb = extract_cc(tb)
                check('sni-per-vhost-compression-flags-isolated',
                      ca is not None and ca[3][0] == der_alpha and
                      cb is None and has_plain_cert11(tb), 'beta_txt=%s' % tb[-200:])
            finally:
                stop_proc(proc)

            # 9. Second SNI vhost with compression on compresses its OWN cert (RSA beta).
            p6 = free_port()
            conf_sni_both = conf_sni_mixed.replace('tls_cert_compression 0', 'tls_cert_compression 1').replace(str(p5), str(p6))
            proc = start_server(conf_sni_both, p6)
            try:
                _, tb2 = s_client(p6, 'beta.local', ['-tls1_3', '-msg'])
                cb2 = extract_cc(tb2)
                check('sni-second-vhost-rsa-cert-compressed-own-der-distinct',
                      cb2 is not None and cb2[3][0] == der_beta and cb2[3][0] != der_alpha,
                      tb2[-200:])
            finally:
                stop_proc(proc)

            # 10. ALPN h2 and HTTP/1.1 both negotiate correctly on compressed site.
            p7 = free_port()
            conf_alpn = conf5.replace(str(p2), str(p7)).replace(
                'tls_min_version 1.3', 'http2 1\n    tls_alpn h2,http/1.1')
            proc = start_server(conf_alpn, p7)
            try:
                c_h2 = curl_code('https://127.0.0.1:%d/' % p7, ['--http2'])
                c_h1 = curl_code('https://127.0.0.1:%d/' % p7, ['--http1.1'])
                check('alpn-h2-and-http11-unaffected-with-carrier-context',
                      c_h2.startswith('200 2') and c_h1.startswith('200 1.1'),
                      'h2=%s h1=%s' % (c_h2, c_h1))
            finally:
                stop_proc(proc)

            # 11. TLS 1.2 unaffected (no compress_certificate in TLS 1.2 OpenSSL -> 200 OK).
            p8 = free_port()
            conf12 = conf5.replace(str(p2), str(p8)).replace('    tls_min_version 1.3\n', '')
            assert 'tls_min_version' not in conf12, conf12
            proc = start_server(conf12, p8)
            try:
                ver12, body12 = py_ssl_get(p8, 'alpha.local', tls12=True)
                check('tls12-handshake-and-http-unaffected',
                      ver12 == 'TLSv1.2' and b'200 OK' in body12, '%s' % ver12)
            except Exception as e:
                check('tls12-handshake-and-http-unaffected', False, str(e))
            finally:
                stop_proc(proc)

            # 12. Carrier context preserves ticket keys and session-cache
            # consistency (TLS 1.3 resumption across workers, TLS 1.2
            # resumption on the compressed site, and tickets-off behavior).
            pt = free_port()
            conf_t = (
                'workers 2\n'
                'admin_listen none\n'
                'server {\n    tls_listen 127.0.0.1:%d\n'
                '    server_name alpha.local\n    root %s\n'
                '    tls_cert %s\n    tls_key %s\n'
                '    tls_cert_compression 1\n    tls_tickets 1\n}\n'
            ) % (pt, root_dir, cert_alpha, key_alpha)
            proc = start_server(conf_t, pt)
            try:
                sf13 = os.path.join(TMP, 'cc_sess13.pem')
                o13a = s_client_hold(pt, 'alpha.local', '-tls1_3', ['-sess_out', sf13])
                o13b = s_client_hold(pt, 'alpha.local', '-tls1_3', ['-sess_in', sf13], hold=0.4)
                check('compressed-site-tls13-ticket-issued-and-resumed',
                      'New Session Ticket' in o13a and 'Reused, TLSv1.3' in o13b,
                      (o13a[-120:], o13b[-120:]))
                sf12 = os.path.join(TMP, 'cc_sess12.pem')
                s_client(pt, 'alpha.local', ['-tls1_2', '-sess_out', sf12])
                _, o12 = s_client(pt, 'alpha.local', ['-tls1_2', '-sess_in', sf12])
                check('compressed-site-tls12-session-resumed',
                      'Reused, TLSv1.2' in o12, o12[-160:])
            finally:
                stop_proc(proc)

            poff = free_port()
            conf_off = (
                'workers 1\n'
                'admin_listen none\n'
                'server {\n    tls_listen 127.0.0.1:%d\n'
                '    server_name alpha.local\n    root %s\n'
                '    tls_cert %s\n    tls_key %s\n'
                '    tls_cert_compression 1\n    tls_tickets 0\n}\n'
            ) % (poff, root_dir, cert_alpha, key_alpha)
            proc = start_server(conf_off, poff)
            try:
                soff13 = os.path.join(TMP, 'cc_off13.pem')
                ooff13 = s_client_hold(poff, 'alpha.local', '-tls1_3',
                                       ['-sess_out', soff13], hold=0.5)
                s_client(poff, 'alpha.local', ['-tls1_2', '-sess_out',
                                               os.path.join(TMP, 'cc_off12.pem')])
                _, ooff12 = s_client(poff, 'alpha.local', [
                    '-tls1_2', '-sess_in', os.path.join(TMP, 'cc_off12.pem')])
                check('compressed-site-tickets-off-no-ticket-or-resumption',
                      'Cipher is TLS_AES_256_GCM_SHA384' in ooff13 and
                      'New Session Ticket' not in ooff13 and
                      'Reused, TLSv1.2' not in ooff12,
                      (ooff13[-120:], ooff12[-120:]))
            finally:
                stop_proc(proc)

            # 12-14. ML-DSA dual-cert slots when native ML-DSA available.
            if MLDSA_OK:
                ossl_dir = TMP
                mk = os.path.join(ossl_dir, 'mldsa_san.key')
                mc = os.path.join(ossl_dir, 'mldsa_san.crt')
                mk2 = os.path.join(ossl_dir, 'mldsa_bare.key')
                mc2 = os.path.join(ossl_dir, 'mldsa_bare.crt')
                sans = ','.join('DNS:svc-%03d.cluster.example.internal' % i for i in range(1, 100))
                subprocess.run([OSSL_BIN, 'req', '-x509', '-newkey', 'mldsa65', '-keyout', mk,
                                '-out', mc, '-days', '30', '-nodes', '-subj', '/CN=mldsa.local',
                                '-addext', 'subjectAltName=' + sans],
                               capture_output=True, env=OSSL_ENV, check=True, timeout=30)
                subprocess.run([OSSL_BIN, 'req', '-x509', '-newkey', 'mldsa65', '-keyout', mk2,
                                '-out', mc2, '-days', '30', '-nodes', '-subj', '/CN=bare-mldsa.local'],
                               capture_output=True, env=OSSL_ENV, check=True, timeout=30)
                der_mc = x509_der(mc)
                der_mc2 = x509_der(mc2)

                p9 = free_port()
                conf_pq = (
                    'server {\n    tls_listen 127.0.0.1:%d\n    server_name beta.local\n'
                    '    root %s\n    tls_cert %s\n    tls_key %s\n'
                    '    tls_cert_pq %s\n    tls_key_pq %s\n    tls_cert_compression 1\n'
                    '    tls_min_version 1.3\n}\n'
                ) % (p9, root_dir, cert_beta, key_beta, mc, mk)
                proc = start_server(conf_pq, p9)
                try:
                    # ML-DSA preferred by client -> ML-DSA slot compressed & decodes to ML-DSA DER.
                    try:
                        _, tm = s_client(p9, 'beta.local', ['-tls1_3', '-msg', '-sigalgs', 'mldsa65'])
                        cm = extract_cc(tm)
                        hc = curl_code('https://127.0.0.1:%d/' % p9, [])
                        check('ml-dsa-slot-compressed-with-handrolled-zlib-and-decodes',
                              cm is not None and cm[0] == 1 and cm[1] > cm[2] and cm[3][0] == der_mc and
                              'subject=CN=mldsa.local' in tm and 'Verify return code:' in tm and
                              hc.startswith('200 '), tm[-300:] + ' hc=' + hc)
                    except Exception as e:
                        check('ml-dsa-slot-compressed-with-handrolled-zlib-and-decodes', False, str(e))
                    try:
                        _, tr = s_client(p9, 'beta.local', ['-tls1_3', '-msg', '-sigalgs', 'rsa_pss_rsae_sha256'])
                        cr = extract_cc(tr)
                        check('dual-cert-classical-slot-also-compressed-independently',
                              cr is not None and cr[3][0] == der_beta and 'Verify return code:' in tr, tr[-300:])
                    except Exception as e:
                        check('dual-cert-classical-slot-also-compressed-independently', False, str(e))
                finally:
                    stop_proc(proc)

                # Bare self-signed ML-DSA has incompressible signature -> size-benefit
                # rule leaves it uncompressed and handshake still succeeds.
                p10 = free_port()
                conf_pq_bare = conf_pq.replace(mc, mc2).replace('tls_key_pq ' + mk, 'tls_key_pq ' + mk2).replace(str(p9), str(p10))
                # Safer explicit construction (avoid overlapping path substrings):
                conf_pq_bare = (
                    'server {\n    tls_listen 127.0.0.1:%d\n    server_name beta.local\n'
                    '    root %s\n    tls_cert %s\n    tls_key %s\n'
                    '    tls_cert_pq %s\n    tls_key_pq %s\n    tls_cert_compression 1\n'
                    '    tls_min_version 1.3\n}\n'
                ) % (p10, root_dir, cert_beta, key_beta, mc2, mk2)
                proc = start_server(conf_pq_bare, p10)
                try:
                    try:
                        _, tmb = s_client(p10, 'beta.local', ['-tls1_3', '-msg', '-sigalgs', 'mldsa65'])
                    except Exception:
                        tmb = ''
                    cb = extract_cc(tmb) if tmb else None
                    # Bare ML-DSA signatures are high-entropy: whether zlib shaves a few
                    # bytes depends on random signature bits. Assert exact invariant:
                    # compressed ONLY when strictly smaller and decompresses to the exact
                    # bare ML-DSA DER; otherwise plain Certificate (11) with same cert.
                    inv_ok = ((cb is not None and cb[0] == 1 and cb[2] < cb[1] and cb[3][0] == der_mc2) or
                              (cb is None and has_plain_cert11(tmb)))
                    check('bare-ml-dsa-compresses-only-when-beneficial-else-plain-cert',
                          inv_ok and 'subject=CN=bare-mldsa.local' in tmb and
                          'Verify return code:' in tmb and
                          curl_code('https://127.0.0.1:%d/' % p10, []).startswith('200 '), tmb[-300:])
                finally:
                    stop_proc(proc)
    finally:
        for p in list(PROCS):
            stop_proc(p)

    print('cert compression probe: %d passed, %d failed (zlib=%d, mldsa=%d)' %
          (len(PASS), len(FAIL), int(ZLIB_OK), int(MLDSA_OK)), flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
