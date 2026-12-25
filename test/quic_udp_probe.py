#!/usr/bin/env python3
"""QUIC over UDP ingress probe: quic_listen listener, epoll datagram path,
Version Negotiation, Retry (RFC 9001 §5.8), anti-amplification/min-size rules,
stateless token validation, CID table bound, idle-timeout eviction and
RFC 7838 Alt-Svc emission on HTTP/1.1 + HTTP/2 TCP responses.

Self-contained: starts and stops its own Minnow processes with temp configs
(process-group cleanup in finally). Usage:
    python3 test/quic_udp_probe.py <minnow_binary>

Prints QUIC-PASS <name> / QUIC-FAIL <name> per check; exits 0 iff all pass.
"""
import os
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

TCP_PORT = 18150
UDP_PORT = 18151
ALT_TCP_PORT = 18152

TMP = tempfile.mkdtemp(prefix='minnow-quic-')
PASS = []
FAIL = []
PROCS = []
FEATURES = subprocess.check_output([WS, '--tls-features'], text=True, timeout=10)
QUIC_TLS = 'quic_tls=1' in FEATURES


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('QUIC-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('QUIC-FAIL ' + name + (' :: ' + detail[:200] if detail else ''), flush=True)


def write_conf(name, text):
    path = os.path.join(TMP, name)
    with open(path, 'w') as f:
        f.write(text)
    return path


def run_expect_fail(text, timeout=3.0):
    path = write_conf('bad_%d.conf' % len(os.listdir(TMP)), text)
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
        return -9, 'timed out (server started)', True


def start_server(text):
    path = write_conf('srv_%d.conf' % len(os.listdir(TMP)), text)
    lf = open(path + '.log', 'wb')
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf, start_new_session=True)
    p._lf = lf
    PROCS.append(p)
    for _ in range(60):
        if p.poll() is not None:
            break
        try:
            s = socket.create_connection(('127.0.0.1', TCP_PORT), timeout=0.2)
            s.close()
            return p
        except OSError:
            time.sleep(0.05)
    stop_proc(p)
    raise RuntimeError('server did not start: ' + open(path + '.log').read()[:300])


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


def varint(n):
    if n < 64:
        return bytes([n])
    if n < 16384:
        return bytes([0x40 | (n >> 8), n & 0xff])
    if n < (1 << 30):
        return bytes([0x80 | (n >> 24), (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff])
    return bytes([0xc0 | (n >> 56)]) + n.to_bytes(7, 'big')


def build_initial(dcid, scid, token=b'', total=1200):
    """Build a QUIC v1 Initial datagram (opaque payload padded to `total`)."""
    prefix = (bytes([0xc0]) + (1).to_bytes(4, 'big') +
              bytes([len(dcid)]) + dcid +
              bytes([len(scid)]) + scid +
              varint(len(token)) + token)
    length = total - len(prefix)
    while True:
        enc = varint(length)
        new_len = total - len(prefix) - len(enc)
        if new_len == length and len(varint(new_len)) == len(enc):
            break
        length = new_len
    body = enc + bytes([0x00]) + bytes(max(0, length - 1))
    pkt = prefix + body
    assert len(pkt) == total, (len(pkt), total)
    return pkt


def parse_retry(resp):
    if len(resp) < 23 or not (resp[0] & 0x80) or ((resp[0] >> 4) & 3) != 3:
        return None
    off = 5
    dl = resp[off]; off += 1
    if off + dl >= len(resp):
        return None
    dcid = resp[off:off + dl]; off += dl
    sl = resp[off]; off += 1
    if off + sl + 16 > len(resp):
        return None
    scid = resp[off:off + sl]; off += sl
    token = resp[off:-16]
    tag = resp[-16:]
    return {'version': int.from_bytes(resp[1:5], 'big'), 'dcid': dcid,
            'scid': scid, 'token': token, 'tag': tag, 'len': len(resp)}


def parse_vn(resp):
    if len(resp) < 11 or resp[0] != 0x80 or resp[1:5] != b'\x00\x00\x00\x00':
        return None
    off = 5
    dl = resp[off]; off += 1
    if off + dl >= len(resp):
        return None
    dcid = resp[off:off + dl]; off += dl
    sl = resp[off]; off += 1
    if off + sl > len(resp):
        return None
    scid = resp[off:off + sl]; off += sl
    rest = resp[off:]
    versions = [int.from_bytes(rest[i:i + 4], 'big')
                for i in range(0, len(rest) - 3, 4)]
    return dcid, scid, versions


def udp_send(sock, data, timeout=1.0):
    sock.settimeout(timeout)
    sock.sendto(data, ('127.0.0.1', UDP_PORT))
    try:
        resp, _ = sock.recvfrom(4096)
        return resp
    except socket.timeout:
        return None


def udp_drain(sock):
    sock.settimeout(0.05)
    try:
        while True:
            sock.recvfrom(4096)
    except socket.timeout:
        pass


def http_get(port, path='/', curl_args=None):
    cmd = ['curl', '-s', '-D', '-', '-o', '/dev/null', '-m', '5']
    if curl_args:
        cmd += curl_args
    cmd.append('http://127.0.0.1:%d%s' % (port, path))
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    return p.stdout


def main():
    root = os.path.join(TMP, 'root')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('<html><body>quic probe</body></html>\n')

    try:
        # 1. Config validation failures (line-numbered errors)
        rc1, e1, to1 = run_expect_fail(
            'server {\n    listen 127.0.0.1:%d\n    quic_listen 127.0.0.1:%d\n}\n'
            % (TCP_PORT, UDP_PORT))
        rc2, e2, to2 = run_expect_fail(
            'server {\n    listen 127.0.0.1:%d\n    tls_cert %s\n    tls_key %s\n'
            '    quic_listen 127.0.0.1:%d\n    quic_idle_timeout 0\n}\n'
            % (TCP_PORT, CERT, KEY, UDP_PORT))
        rc3, e3, to3 = run_expect_fail(
            'server {\n    listen 127.0.0.1:%d\n    tls_cert %s\n    tls_key %s\n'
            '    quic_listen 127.0.0.1:%d\n    quic_listen 127.0.0.1:%d\n}\n'
            % (TCP_PORT, CERT, KEY, UDP_PORT, UDP_PORT))
        ok1 = (rc1 != 0 and not to1 and 'quic_listen requires both tls_cert and tls_key' in e1
               and ':3:' in e1)
        ok2 = (rc2 != 0 and not to2 and 'quic_idle_timeout' in e2 and ':6:' in e2)
        ok3 = (rc3 != 0 and not to3 and 'quic_listen' in e3 and ':6:' in e3)
        check('config-quic-listen-requires-cert-and-idle-range-and-no-duplicate',
              ok1 and ok2 and ok3, '|'.join([e1[:80], e2[:80], e3[:80]]))

        # Start main server with QUIC listener + TCP HTTP/1.1 + h2c + Alt-Svc.
        conf = (
            'workers 1\nadmin_listen none\n'
            'server {\n'
            '    listen 127.0.0.1:%d\n'
            '    root %s\n'
            '    tls_cert %s\n'
            '    tls_key %s\n'
            '    http2 1\n'
            '    http2_prior_knowledge 1\n'
            '    quic_listen 127.0.0.1:%d\n'
            '    quic_idle_timeout 1\n'
            '}\n'
            'server {\n'
            '    listen 127.0.0.1:%d\n'
            '    root %s\n'
            '}\n'
            % (TCP_PORT, root, CERT, KEY, UDP_PORT, ALT_TCP_PORT, root)
        )
        proc = start_server(conf)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.0)

            # 2. Version Negotiation for an unsupported version.
            dcid = bytes(range(8))
            scid = bytes(range(8, 16))
            pkt_vn = (bytes([0xc0]) + (0x0a0a0a0a).to_bytes(4, 'big') +
                      bytes([8]) + dcid + bytes([8]) + scid + bytes(40))
            resp = udp_send(sock, pkt_vn, timeout=1.0)
            vn = parse_vn(resp) if resp else None
            check('udp-version-negotiation-lists-v1',
                  vn is not None and vn[0] == scid and len(vn[1]) == 8 and
                  QUIC_VERSION_V1 in vn[2], repr(resp[:40] if resp else None))

            # 3. Small (<1200) Initial dropped; garbage dropped.
            small = build_initial(dcid, scid, b'', total=200)
            r_small = udp_send(sock, small, timeout=0.4)
            r_garb = udp_send(sock, b'\xff\xff\xff\xff', timeout=0.4)
            check('udp-small-initial-and-garbage-dropped',
                  r_small is None and r_garb is None)

            # Stateless reset: unknown-CID short headers get a smaller reset
            # packet ending in a deterministic per-CID token (RFC 9000 §10.3).
            unknown = bytes([0x40]) + b'UNKC\x01\x02\x03\x04' + bytes(28)
            r1 = udp_send(sock, unknown, timeout=1.0)
            r2 = udp_send(sock, unknown, timeout=1.0)
            unk2 = bytes([0x41]) + b'XXXX\x99\x98\x97\x96' + bytes(28)
            r3 = udp_send(sock, unk2, timeout=1.0)
            tiny = bytes([0x40]) + b'TINY\x01\x02\x03\x04' + bytes(4)
            rtiny = udp_send(sock, tiny, timeout=0.3)
            ok_sr = (r1 is not None and r2 is not None and r3 is not None and
                     len(r1) >= 21 and len(r1) < len(unknown) and
                     (r1[0] & 0xc0) == 0x40 and
                     r1[-16:] == r2[-16:] and
                     r1[-16:] != r3[-16:] and
                     any(b != 0 for b in r1[-16:]) and
                     rtiny is None)
            check('udp-stateless-reset-token', ok_sr,
                  'r1=%r r3=%r tiny=%r' % (len(r1) if r1 else None,
                                           r3[-16:] if r3 else None,
                                           rtiny))

            # 4. Valid 1200-byte v1 Initial -> Retry (0xf0, v1, DCID=SCID,
            # SCID 8 bytes, 24-byte token, 16-byte tag).
            dcid1 = bytes(range(100, 108))
            scid1 = bytes(range(110, 118))
            init1 = build_initial(dcid1, scid1, b'', total=1200)
            resp = udp_send(sock, init1, timeout=1.5)
            r1 = parse_retry(resp) if resp else None
            check('udp-initial-1200-returns-retry',
                  r1 is not None and r1['version'] == 1 and
                  r1['dcid'] == scid1 and len(r1['scid']) == 8 and
                  any(b != 0 for b in r1['scid']) and
                  len(r1['token']) == 24 and len(r1['tag']) == 16 and
                  any(b != 0 for b in r1['tag']) and
                  r1['len'] <= 3 * len(init1),
                  repr(resp[:80] if resp else None))

            # 5/6. Corrupted token -> Retry again; then valid token ->
            # accepted (address validated, never another Retry). Backends with
            # QUIC TLS answer with a server Initial carrying ServerHello;
            # backends without it accept the token but stay silent.
            if r1:
                tok = r1['token']
                retry_scid = r1['scid']
                scid2 = bytes(range(120, 128))
                bad_tok = bytes([tok[0] ^ 0xff]) + tok[1:]
                init_bad = build_initial(retry_scid, scid2, bad_tok, total=1200)
                resp_bad = udp_send(sock, init_bad, timeout=1.5)
                rb = parse_retry(resp_bad) if resp_bad else None
                check('udp-corrupted-token-gets-retry-again',
                      rb is not None and rb['version'] == 1 and
                      rb['dcid'] == scid2 and rb['dcid'] != scid1,
                      repr(resp_bad[:60] if resp_bad else None))

                init_tok = build_initial(retry_scid, scid2, tok, total=1200)
                resp_tok = udp_send(sock, init_tok, timeout=0.6)
                # The probe Initial carries an opaque (non-TLS) payload, so a
                # validated server silently drops it after failing AEAD open
                # and never sends a second Retry. Full TLS handshakes use a
                # real client in quic_tls_probe.py.
                check('udp-valid-token-validates-without-retry',
                      resp_tok is None,
                      repr(resp_tok[:60] if resp_tok else None))
            else:
                check('udp-valid-token-validates-without-retry', False, 'no Retry in #4')
                check('udp-corrupted-token-gets-retry-again', False, 'no Retry in #4')

            # 7. Idle-timeout eviction (quic_idle_timeout 1): validated conn
            # from #5 expires; after >1s the same token/DCID yields a fresh Retry.
            if r1:
                time.sleep(1.4)
                resp_after = udp_send(sock, init_tok, timeout=1.5)
                ra = parse_retry(resp_after) if resp_after else None
                check('udp-idle-timeout-evicts-unvalidated-state',
                      ra is not None and ra['version'] == 1 and
                      ra['dcid'] == scid2,
                      repr(resp_after[:60] if resp_after else None))
            else:
                check('udp-idle-timeout-evicts-unvalidated-state', False, 'no Retry in #4')

            # 8. CID table bound: many distinct DCIDs all get Retry; server
            # stays responsive afterward (table bounded, no crash/OOM).
            got = 0
            for i in range(80):
                d = (b'C%06d' % i) + bytes([i & 0xff])
                s = (b'S%06d' % i) + bytes([i & 0xff])
                pkt = build_initial(d, s, b'', total=1200)
                rr = udp_send(sock, pkt, timeout=0.6)
                if rr and parse_retry(rr) is not None:
                    got += 1
            final = udp_send(sock, build_initial(b'FINALCID', b'FINSCID1', b'', 1200),
                             timeout=1.0)
            check('udp-cid-table-bounded-and-responsive',
                  got >= 75 and parse_retry(final) is not None if final else False,
                  'retries=%d final=%r' % (got, final[:20] if final else None))

            # 9. Alt-Svc emitted on HTTP/1.1 static 200, h2c static 200, and 404.
            h1 = http_get(TCP_PORT, '/')
            h2 = http_get(TCP_PORT, '/', ['--http2-prior-knowledge'])
            h404 = http_get(TCP_PORT, '/missing-file-xyz')
            want_lower = 'alt-svc: h3=":%d"' % UDP_PORT
            check('alt-svc-on-http1-static-200',
                  h1.split('\r\n', 1)[0].find(' 200 ') > 0 and
                  want_lower in h1.lower(), h1[:200])
            check('alt-svc-on-http2-static-200',
                  'HTTP/2 200' in h2 and want_lower in h2.lower(), h2[:200])
            check('alt-svc-on-404-error-response',
                  ' 404 ' in h404.split('\r\n', 1)[0] and want_lower in h404.lower(),
                  h404[:200])

            # 10. Site without quic_listen emits no Alt-Svc.
            h_alt = http_get(ALT_TCP_PORT, '/')
            check('alt-svc-absent-on-site-without-quic-listen',
                  ' 200 ' in h_alt.split('\r\n', 1)[0] and
                  'alt-svc' not in h_alt.lower(), h_alt[:200])

            sock.close()
        finally:
            stop_proc(proc)
    finally:
        for p in list(PROCS):
            stop_proc(p)

    print('quic udp probe: %d passed, %d failed' % (len(PASS), len(FAIL)), flush=True)
    if FAIL:
        print('failed checks: ' + ', '.join(FAIL), file=sys.stderr)
    return 0 if not FAIL else 1


QUIC_VERSION_V1 = 0x00000001

if __name__ == '__main__':
    sys.exit(main())
