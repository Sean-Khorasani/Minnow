#!/usr/bin/env python3
"""TLS probe for Minnow (backend-agnostic, python ssl only).

Connects to a TLS listener configured with three SNI sites:
  alpha.local -> test/tls/alpha.{crt,key}  (ECDSA, default_server, root .../alpha)
  beta.local  -> test/tls/beta.{crt,key}   (RSA,   tls_min_version 1.3, root .../beta)
  *.local     -> test/tls/wild.{crt,key}   (RSA,   root .../wild)

Prints "PASS <name>" / "FAIL <name>: <detail>" per check and exits non-zero
if any check failed. Usage: tls_probe.py <host> <port>
"""
import os
import socket
import ssl
import sys
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18095
BIG_FILE = os.environ.get("TLS_BIG_FILE", "static/tls/alpha/big.bin")
CERT_DIR = "test/tls"

FAILED = 0


def report(name, ok, detail=""):
    global FAILED
    if ok:
        print(f"PASS {name}")
    else:
        FAILED += 1
        print(f"FAIL {name}: {detail}")


def cert_der(path):
    with open(path, "r", encoding="ascii") as f:
        return ssl.PEM_cert_to_DER_cert(f.read())


ALPHA_DER = cert_der(os.path.join(CERT_DIR, "alpha.crt"))
BETA_DER = cert_der(os.path.join(CERT_DIR, "beta.crt"))
WILD_DER = cert_der(os.path.join(CERT_DIR, "wild.crt"))


def make_ctx(minv=None, maxv=None, alpn=None, ciphers=None, curve=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if minv is not None:
        ctx.minimum_version = minv
    if maxv is not None:
        ctx.maximum_version = maxv
    if alpn is not None:
        ctx.set_alpn_protocols(alpn)
    if ciphers is not None:
        ctx.set_ciphers(ciphers)
    if curve is not None:
        ctx.set_ecdh_curve(curve)
    return ctx


def connect(ctx, server_hostname="alpha.local"):
    raw = socket.create_connection((HOST, PORT), timeout=4)
    return ctx.wrap_socket(raw, server_hostname=server_hostname)


def http_request(host, path="/whoami.txt", keep_alive=False):
    conn = "keep-alive" if keep_alive else "close"
    return (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
        f"Connection: {conn}\r\n\r\n"
    ).encode()


def read_response(sock, buf=b""):
    """Read one HTTP/1.1 response on a kept-alive socket. Returns (status,
    body, leftover)."""
    while b"\r\n\r\n" not in buf:
        d = sock.recv(65536)
        if not d:
            break
        buf += d
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = lines[0].split(b" ")[1] if len(lines[0].split(b" ")) > 1 else b"?"
    cl = 0
    for line in lines[1:]:
        if line.lower().startswith(b"content-length:"):
            cl = int(line.split(b":", 1)[1].strip())
    while len(rest) < cl:
        d = sock.recv(4096)
        if not d:
            break
        rest += d
    return status.decode(), rest[:cl], rest[cl:]


def get_once(host="alpha.local", sni="alpha.local", ctx=None, path="/whoami.txt"):
    if ctx is None:
        ctx = make_ctx()
    s = connect(ctx, sni)
    try:
        s.sendall(http_request(host, path))
        st, body, _ = read_response(s)
        return s.version(), s.cipher()[0], st, body
    finally:
        s.close()


def http_refused(ctx, sni="alpha.local"):
    """True when the server refuses the handshake or sends no HTTP response
    (e.g. a per-site minimum version rejects after the handshake and closes
    the TCP connection)."""
    try:
        s = connect(ctx, sni)
    except Exception:  # noqa: BLE001
        return True
    try:
        s.sendall(http_request(sni))
        try:
            data = s.recv(64)
        except Exception:  # noqa: BLE001
            return True
        return not data.startswith(b"HTTP/")
    except Exception:  # noqa: BLE001
        return True
    finally:
        s.close()


def main():
    # --- protocol versions and defaults -----------------------------------
    ver = cipher = st = body = None
    try:
        ver, cipher, st, body = get_once(ctx=make_ctx(
            minv=ssl.TLSVersion.TLSv1_3, maxv=ssl.TLSVersion.TLSv1_3))
    except Exception as e:  # noqa: BLE001
        report("TLS 1.3 handshake + GET", False, repr(e))
    else:
        report("TLS 1.3 handshake + GET",
               ver == "TLSv1.3" and st == "200" and body == b"tls-alpha\n",
               f"ver={ver} st={st} body={body!r}")
        report("TLS 1.3 suite is AES-256-GCM (server preference)",
               cipher == "TLS_AES_256_GCM_SHA384", f"got {cipher}")

    try:
        ver, cipher, st, body = get_once(ctx=make_ctx(
            minv=ssl.TLSVersion.TLSv1_2, maxv=ssl.TLSVersion.TLSv1_2))
    except Exception as e:  # noqa: BLE001
        report("TLS 1.2 handshake + GET", False, repr(e))
    else:
        report("TLS 1.2 handshake + GET",
               ver == "TLSv1.2" and st == "200" and body == b"tls-alpha\n",
               f"ver={ver} st={st} body={body!r}")
        report("TLS 1.2 suite is ECDHE-ECDSA-AES256-GCM-SHA384",
               cipher == "ECDHE-ECDSA-AES256-GCM-SHA384", f"got {cipher}")

    # Every required TLS 1.2 suite works for both key types (alpha.local is
    # ECDSA; wildcard x.local is RSA; beta.local keeps TLS 1.3 as its floor).
    for label, sni, suite, want_body in (
        ("ECDSA AES-256-GCM", "alpha.local",
         "ECDHE-ECDSA-AES256-GCM-SHA384", b"tls-alpha\n"),
        ("ECDSA AES-128-GCM", "alpha.local",
         "ECDHE-ECDSA-AES128-GCM-SHA256", b"tls-alpha\n"),
        ("ECDSA ChaCha20", "alpha.local",
         "ECDHE-ECDSA-CHACHA20-POLY1305", b"tls-alpha\n"),
        ("RSA AES-256-GCM", "x.local",
         "ECDHE-RSA-AES256-GCM-SHA384", b"tls-wild\n"),
        ("RSA AES-128-GCM", "x.local",
         "ECDHE-RSA-AES128-GCM-SHA256", b"tls-wild\n"),
        ("RSA ChaCha20", "x.local",
         "ECDHE-RSA-CHACHA20-POLY1305", b"tls-wild\n"),
    ):
        try:
            ver, cipher, st, body = get_once(
                host=sni, sni=sni,
                ctx=make_ctx(minv=ssl.TLSVersion.TLSv1_2,
                             maxv=ssl.TLSVersion.TLSv1_2, ciphers=suite))
            report(f"TLS 1.2 {label} suite",
                   ver == "TLSv1.2" and cipher == suite and st == "200"
                   and body == want_body,
                   f"ver={ver} cipher={cipher} st={st} body={body!r}")
        except Exception as e:  # noqa: BLE001
            report(f"TLS 1.2 {label} suite", False, repr(e))

    # TLS 1.1 and below must be refused (client attempt fails or no reply).
    refused = http_refused(
        make_ctx(minv=ssl.TLSVersion.TLSv1, maxv=ssl.TLSVersion.TLSv1_1))
    report("TLS 1.1 refused", refused, "handshake succeeded")

    # Weak TLS 1.2 suites must have no common cipher with the server.
    for label, sni, suite in (
        ("CBC-only rejected", "alpha.local", "ECDHE-ECDSA-AES128-SHA256"),
        ("static-RSA rejected", "x.local", "AES256-GCM-SHA384"),
        ("DHE-only rejected", "x.local", "DHE-RSA-AES256-GCM-SHA384"),
    ):
        ctx = make_ctx(minv=ssl.TLSVersion.TLSv1_2,
                       maxv=ssl.TLSVersion.TLSv1_2, ciphers=suite)
        report(f"TLS 1.2 {label}", http_refused(ctx, sni),
               f"{suite} was accepted")

    # Required ECDHE groups; P-521 is not in the server's group list.
    for curve, label in (("X25519", "X25519"), ("prime256v1", "P-256"),
                         ("secp384r1", "P-384")):
        try:
            ver, cipher, st, body = get_once(ctx=make_ctx(curve=curve))
            report(f"group {label} handshake",
                   st == "200" and body == b"tls-alpha\n",
                   f"ver={ver} st={st} body={body!r}")
        except Exception as e:  # noqa: BLE001
            report(f"group {label} handshake", False, repr(e))
    report("group P-521 rejected",
           http_refused(make_ctx(curve="secp521r1")), "handshake accepted")

    # Server preference: client offers AES-128 before AES-256; the server's
    # list has AES-256 first, so AES-256 must win.
    try:
        ctx = make_ctx(minv=ssl.TLSVersion.TLSv1_2, maxv=ssl.TLSVersion.TLSv1_2,
                       ciphers="ECDHE-ECDSA-AES128-GCM-SHA256:"
                               "ECDHE-ECDSA-AES256-GCM-SHA384")
        s = connect(ctx)
        try:
            chosen = s.cipher()[0]
        finally:
            s.close()
        report("TLS 1.2 server cipher preference",
               chosen == "ECDHE-ECDSA-AES256-GCM-SHA384", f"got {chosen}")
    except Exception as e:  # noqa: BLE001
        report("TLS 1.2 server cipher preference", False, repr(e))

    # --- SNI certificate selection -----------------------------------------
    for name, sni, want_der, want_body in (
        ("SNI beta.local selects beta cert", "beta.local", BETA_DER, b"tls-beta\n"),
        ("SNI wildcard selects wild cert", "x.local", WILD_DER, b"tls-wild\n"),
        ("SNI unknown falls back to default", "nope.example", ALPHA_DER, b"tls-alpha\n"),
        ("SNI two-label host is not wildcard", "a.b.local", ALPHA_DER, b"tls-alpha\n"),
    ):
        try:
            s = connect(make_ctx(), sni)
            try:
                der = s.getpeercert(binary_form=True)
                host = sni
                s.sendall(http_request(host))
                st, body, _ = read_response(s)
            finally:
                s.close()
            report(name,
                   der == want_der and st == "200" and body == want_body,
                   f"cert_ok={der == want_der} st={st} body={body!r}")
        except Exception as e:  # noqa: BLE001
            report(name, False, repr(e))

    try:
        s = connect(make_ctx(), None)  # no SNI extension at all
        try:
            der = s.getpeercert(binary_form=True)
            s.sendall(http_request("alpha.local"))
            st, body, _ = read_response(s)
        finally:
            s.close()
        report("no SNI uses default cert",
               der == ALPHA_DER and st == "200" and body == b"tls-alpha\n",
               f"cert_ok={der == ALPHA_DER} st={st} body={body!r}")
    except Exception as e:  # noqa: BLE001
        report("no SNI uses default cert", False, repr(e))

    # --- per-site tls_min_version 1.3 (beta.local) ------------------------
    try:
        ver, cipher, st, body = get_once(
            host="beta.local", sni="beta.local",
            ctx=make_ctx(minv=ssl.TLSVersion.TLSv1_3,
                         maxv=ssl.TLSVersion.TLSv1_3))
        report("per-site min 1.3: beta TLS 1.3 accepted",
               ver == "TLSv1.3" and st == "200" and body == b"tls-beta\n",
               f"ver={ver} st={st} body={body!r}")
    except Exception as e:  # noqa: BLE001
        report("per-site min 1.3: beta TLS 1.3 accepted", False, repr(e))
    report("per-site min 1.3: beta TLS 1.2 rejected",
           http_refused(make_ctx(minv=ssl.TLSVersion.TLSv1_2,
                                 maxv=ssl.TLSVersion.TLSv1_2), "beta.local"),
           "TLS 1.2 handshake/response accepted")

    # --- ALPN ---------------------------------------------------------------
    # RFC 7301: no overlap with the server's list is a fatal
    # no_application_protocol alert, matching the mbedTLS backend.
    for label, protos, want in (
        ("ALPN http/1.1 negotiated", ["http/1.1"], "http/1.1"),
        ("ALPN server preference picks http/1.1", ["h2", "http/1.1"], "http/1.1"),
    ):
        try:
            s = connect(make_ctx(alpn=protos))
            try:
                got = s.selected_alpn_protocol()
            finally:
                s.close()
            report(label, got == want, f"got {got!r}")
        except Exception as e:  # noqa: BLE001
            report(label, False, repr(e))
    for label, protos in (("ALPN h2-only rejected", ["h2"]),
                          ("ALPN bogus-only rejected", ["bogus"])):
        rejected = False
        try:
            s = connect(make_ctx(alpn=protos))
            try:
                s.sendall(http_request("alpha.local"))
                rejected = not s.recv(64).startswith(b"HTTP/")
            finally:
                s.close()
        except Exception:  # noqa: BLE001 - expected no_application_protocol alert
            rejected = True
        report(label, rejected, "handshake was accepted")

    # --- keep-alive, pipelining, large transfer ---------------------------
    try:
        s = connect(make_ctx())
        try:
            s.sendall(http_request("alpha.local", keep_alive=True))
            st1, body1, left = read_response(s)
            s.sendall(http_request("alpha.local", keep_alive=False))
            st2, body2, _ = read_response(s, left)
        finally:
            s.close()
        report("keep-alive: 2 requests on one TLS connection",
               st1 == "200" and st2 == "200"
               and body1 == b"tls-alpha\n" and body2 == b"tls-alpha\n",
               f"{st1}/{st2} {body1!r} {body2!r}")
    except Exception as e:  # noqa: BLE001
        report("keep-alive: 2 requests on one TLS connection", False, repr(e))

    try:
        s = connect(make_ctx())
        try:
            s.sendall(http_request("alpha.local", keep_alive=True)
                      + http_request("alpha.local", keep_alive=False))
            data = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                data += d
        finally:
            s.close()
        report("pipelined requests over TLS",
               data.count(b"HTTP/1.1 200 OK") == 2
               and data.count(b"tls-alpha") == 2,
               f"responses={data.count(b'HTTP/1.1 200 OK')}")
    except Exception as e:  # noqa: BLE001
        report("pipelined requests over TLS", False, repr(e))

    try:
        with open(BIG_FILE, "rb") as f:
            want = f.read()
        s = connect(make_ctx())
        try:
            s.sendall(http_request("alpha.local", path="/big.bin"))
            _, body, _ = read_response(s)
        finally:
            s.close()
        report("large file over TLS byte-identical",
               len(want) > 100000 and body == want,
               f"sent={len(body)} want={len(want)}")
    except Exception as e:  # noqa: BLE001
        report("large file over TLS byte-identical", False, repr(e))

    # --- hostile input on the TLS port -------------------------------------
    def raw_exchange(payload):
        r = socket.create_connection((HOST, PORT), timeout=4)
        try:
            r.sendall(payload)
            r.settimeout(1.5)
            try:
                return r.recv(256)
            except (socket.timeout, ConnectionError, OSError):
                return b""
        finally:
            r.close()

    reply = raw_exchange(http_request("alpha.local"))
    report("plaintext HTTP on TLS port gets no response",
           not reply.startswith(b"HTTP/"), f"got {reply[:32]!r}")

    raw_exchange(os.urandom(96))
    try:
        _, _, st, body = get_once()
        report("server survives garbage on TLS port",
               st == "200" and body == b"tls-alpha\n", f"st={st} body={body!r}")
    except Exception as e:  # noqa: BLE001
        report("server survives garbage on TLS port", False, repr(e))

    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
