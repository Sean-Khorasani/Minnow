#!/usr/bin/env python3
"""External HTTP/3 client interop probe using aioquic (RFC 9001/9114/9204).

Runs against quic_listen with tls_early_data 1 (workers 2) and verifies:
  - independent QUIC/TLS + HTTP/3 handshake and static GET (200/body)
  - NewSessionTicket advertises max_early_data_size 0xffffffff
  - fresh ticket + 0-RTT request is accepted (early_data_accepted)
  - replaying the same ticket is rejected (fail-closed anti-replay), the
    request completes over the full handshake, and the body still arrives
  - a new ticket issued on the 0-RTT connection works for another 0-RTT GET

Exits 0 on pass, 1 on failure, 2 when aioquic is unavailable or the server
backend has no QUIC TLS support (skip).
"""
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

try:
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import HandshakeCompleted
except Exception as exc:  # pragma: no cover - optional dependency
    print('AIOQUIC-SKIP aioquic unavailable: %s' % (exc,))
    sys.exit(2)

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './minnow')
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
CERT = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.crt')
KEY = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.key')
TCP_PORT = 18400
UDP_PORT = 18401
BODY = b'hello-aioquic-0rtt\n'

PASS = []
FAIL = []


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('AIOQUIC-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('AIOQUIC-FAIL ' + name +
              (' :: ' + detail[:300] if detail else ''), flush=True)


def stop(p):
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        p.wait(timeout=4)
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


def run_conn(quic, h3, early=False, path='/index.html'):
    """Drive one QUIC connection to HTTP/3 response completion."""
    headers = None
    body = b''
    connected = False
    sent = False
    early_accept_seen = False
    hdrs = [(b':method', b'GET'), (b':scheme', b'https'),
            (b':authority', b'alpha.local'), (b':path', path.encode())]
    sid = None
    if early:
        sid = quic.get_next_available_stream_id()
        h3.send_headers(sid, hdrs, end_stream=True)
        sent = True
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    deadline = time.time() + 10
    while time.time() < deadline:
        if quic.tls.early_data_accepted:
            early_accept_seen = True
        now = time.monotonic()
        quic.handle_timer(now=now)
        for data, addr in quic.datagrams_to_send(now=now):
            sock.sendto(data, addr)
        try:
            data, _ = sock.recvfrom(65535)
        except BlockingIOError:
            time.sleep(0.002)
            continue
        quic.receive_datagram(data, ('127.0.0.1', UDP_PORT), time.monotonic())
        while True:
            ev = quic.next_event()
            if ev is None:
                break
            if isinstance(ev, HandshakeCompleted):
                connected = True
                if quic.tls.early_data_accepted:
                    early_accept_seen = True
                if not sent:
                    sid = quic.get_next_available_stream_id()
                    h3.send_headers(sid, hdrs, end_stream=True)
                    sent = True
            for hev in h3.handle_event(ev):
                if isinstance(hev, HeadersReceived):
                    headers = hev.headers
                elif isinstance(hev, DataReceived):
                    body += hev.data
        if headers is not None and body:
            break
    sock.close()
    return headers, body, early_accept_seen


def new_conn(ticket=None):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=['h3'],
                            server_name='alpha.local',
                            verify_mode=ssl.CERT_NONE)
    if ticket is not None:
        cfg.session_ticket = ticket
    saved = []
    quic = QuicConnection(configuration=cfg,
                          session_ticket_handler=lambda t: saved.append(t))
    h3 = H3Connection(quic)
    quic.connect(('127.0.0.1', UDP_PORT), time.monotonic())
    return quic, h3, saved


def status_of(headers):
    if not headers:
        return None
    for k, v in headers:
        if k == b':status':
            return int(v)
    return None


def main():
    features = subprocess.check_output([WS, '--tls-features'],
                                       text=True, timeout=10).strip()
    if 'quic_tls=1' not in features or 'early_data=1' not in features:
        print('AIOQUIC-SKIP backend lacks QUIC TLS/early data: ' + features)
        return 2
    tmp = tempfile.mkdtemp(prefix='minnow-aioquic-')
    root = os.path.join(tmp, 'root')
    os.makedirs(root)
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(BODY)
    conf = os.path.join(tmp, 'srv.conf')
    with open(conf, 'w') as f:
        f.write(
            'workers 2\n'
            'server {\n'
            '    listen 127.0.0.1:%d\n'
            '    root %s\n'
            '    tls_cert %s\n'
            '    tls_key %s\n'
            '    quic_listen 127.0.0.1:%d\n'
            '    quic_idle_timeout 10\n'
            '    tls_early_data 1\n'
            '}\n' % (TCP_PORT, root, CERT, KEY, UDP_PORT))
    lf = open(conf + '.log', 'wb')
    p = subprocess.Popen([WS, conf], stdout=lf, stderr=lf,
                         start_new_session=True)
    p._lf = lf
    try:
        up = False
        for _ in range(100):
            if p.poll() is not None:
                break
            try:
                s = socket.create_connection(('127.0.0.1', TCP_PORT), 0.2)
                s.close()
                up = True
                break
            except OSError:
                time.sleep(0.05)
        if not up:
            check('server-started', False,
                  open(conf + '.log', errors='replace').read()[:300])
            return 1
        check('server-started', True)

        # Fresh full handshake; collect two NewSessionTickets.
        quic, h3, saved = new_conn()
        h, b, ea = run_conn(quic, h3)
        check('aioquic-http3-get', status_of(h) == 200 and b == BODY,
              'status=%r body=%r' % (status_of(h), b[:80]))
        time.sleep(0.1)
        check('aioquic-new-session-ticket', len(saved) >= 1,
              'tickets=%d' % len(saved))
        if not saved:
            return 1
        ticket = saved[-1]
        check('ticket-max-early-data-ffffffff',
              ticket.max_early_data_size == 0xffffffff,
              'max=%r' % (ticket.max_early_data_size,))

        # Fresh ticket used for 0-RTT: must be accepted.
        quic2, h3_2, saved2 = new_conn(ticket)
        h2, b2, ea2 = run_conn(quic2, h3_2, early=True)
        check('aioquic-0rtt-accepted',
              ea2 and status_of(h2) == 200 and b2 == BODY,
              'early=%r status=%r body=%r' % (ea2, status_of(h2), b2[:80]))

        # Same ticket replayed: fail-closed rejection of early data, request
        # still completes after the full handshake.
        got_reject = True
        for attempt in range(4):
            q, h3x, _ = new_conn(ticket)
            hx, bx, eax = run_conn(q, h3x, early=True)
            if eax or status_of(hx) != 200 or bx != BODY:
                got_reject = False
                check('aioquic-0rtt-replay-rejected', False,
                      'attempt=%d early=%r status=%r' %
                      (attempt, eax, status_of(hx)))
                break
        if got_reject:
            check('aioquic-0rtt-replay-rejected', True)

        # A ticket issued on the accepted 0-RTT connection works again.
        if saved2:
            q3, h3_3, _ = new_conn(saved2[-1])
            h3r, b3, ea3 = run_conn(q3, h3_3, early=True)
            check('aioquic-0rtt-fresh-ticket-after-resume',
                  ea3 and status_of(h3r) == 200 and b3 == BODY,
                  'early=%r status=%r' % (ea3, status_of(h3r)))
        else:
            check('aioquic-0rtt-fresh-ticket-after-resume', False,
                  'no new ticket issued on resumed connection')
        check('server-alive-after-0rtt', p.poll() is None)
    finally:
        stop(p)
    print('aioquic probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
