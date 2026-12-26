/* Minimal HTTP/3 over QUIC interop client powered by OpenSSL >= 4 native QUIC
 * (OSSL_QUIC_client_method) for test/http3_probe.py.
 *
 * Runs a fixed suite against a local Minnow quic_listen server and prints
 * H3C-PASS <name> / H3C-FAIL <name> lines:
 *  - TLS/QUICv1 handshake with ALPN h3
 *  - server unidirectional control (0x00+SETTINGS) and QPACK (0x02/0x03)
 *    streams
 *  - static GET 200 body/headers/Alt-Svc, 404, HEAD, Range 206, If-None-Match
 *    304 (same QUIC connection), POST 405, large multi-packet body, two
 *    concurrent requests on one connection.
 */
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/quic.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include "qpack.h"
#include "http3.h"

static int failures = 0;
static void check(int cond, const char *name) {
    if (cond) printf("H3C-PASS %s\n", name);
    else { printf("H3C-FAIL %s\n", name); failures++; }
    fflush(stdout);
}

static const char INDEX_BODY[] =
    "hello-http3-body-0123456789\n"; /* 27 bytes */

typedef struct {
    SSL *ssl;
    uint64_t id;
    Buffer data;
    int eof;
    int err;
} InStream;

static InStream ins[16];
static int nins = 0;

static void pump_incoming(SSL *conn) {
    for (;;) {
        SSL *s = SSL_accept_stream(conn, SSL_ACCEPT_STREAM_NO_BLOCK);
        if (!s) break;
        if (nins < (int)(sizeof(ins) / sizeof(ins[0]))) {
            InStream *in = &ins[nins++];
            memset(in, 0, sizeof(*in));
            in->ssl = s;
            in->id = SSL_get_stream_id(s);
        } else {
            SSL_free(s);
        }
    }
    for (int i = 0; i < nins; i++) {
        InStream *in = &ins[i];
        for (int k = 0; k < 8 && !in->eof && !in->err; k++) {
            unsigned char tmp[4096];
            size_t n = 0;
            int r = SSL_read_ex(in->ssl, tmp, sizeof(tmp), &n);
            if (r == 1) {
                if (n && buffer_append(&in->data, tmp, n) != 0) in->err = 1;
                continue;
            }
            int ec = SSL_get_error(in->ssl, r);
            if (ec == SSL_ERROR_ZERO_RETURN) in->eof = 1;
            else if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
                in->err = 1;
            break;
        }
    }
}

static QpackDecoder g_qdec;
static int g_qdec_ready;
static int g_dyn_sections;
static size_t g_qenc_off;
static int g_qdec_err;
static SSL *g_qdec_stream;

/* Pump server-initiated streams and feed the server's QPACK encoder stream
 * (stream type 0x02) into the persistent response decoder. */
static void feed_server_qpack(SSL *conn) {
    pump_incoming(conn);
    for (int i = 0; i < nins; i++) {
        InStream *in = &ins[i];
        if (in->id != 7) continue;
        if (in->data.len <= g_qenc_off) return;
        if (g_qenc_off == 0) {
            if ((unsigned char)in->data.data[0] != H3_STREAM_QPACK_ENCODER) {
                g_qenc_off = in->data.len;
                return;
            }
            g_qenc_off = 1;
            if (in->data.len <= g_qenc_off) return;
        }
        if (qpack_decoder_feed_encoder(
                &g_qdec,
                (const unsigned char *)in->data.data + g_qenc_off,
                in->data.len - g_qenc_off) != 0) {
            g_qdec_err = 1;
        }
        g_qenc_off = in->data.len;
        return;
    }
}

static int wait_connect(SSL *ssl) {
    for (int i = 0; i < 5000; i++) {
        int r = SSL_connect(ssl);
        if (r == 1) return 0;
        int ec = SSL_get_error(ssl, r);
        if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
            return -1;
        SSL_handle_events(ssl);
        usleep(1000);
    }
    return -1;
}

static int write_all(SSL *s, const unsigned char *d, size_t n) {
    size_t off = 0;
    for (int i = 0; i < 8000 && off < n; i++) {
        size_t w = 0;
        int r = SSL_write_ex(s, d + off, n - off, &w);
        if (r == 1) { off += w; continue; }
        int ec = SSL_get_error(s, r);
        if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
            return -1;
        SSL_handle_events(s);
        usleep(500);
    }
    return off == n ? 0 : -1;
}

typedef struct {
    int status;
    HHeader hdrs[48];
    size_t nh;
    HHeader trailers[16];
    size_t ntrailers;
    unsigned char *body;
    size_t blen;
} Resp;

static void resp_free(Resp *r) {
    hpack_headers_free(r->hdrs, r->nh);
    hpack_headers_free(r->trailers, r->ntrailers);
    free(r->body);
    memset(r, 0, sizeof(*r));
}

static const char *resp_header(const Resp *r, const char *name) {
    for (size_t i = 0; i < r->nh; i++)
        if (!strcmp(r->hdrs[i].name, name)) return r->hdrs[i].value;
    return NULL;
}

static const char *resp_trailer(const Resp *r, const char *name) {
    for (size_t i = 0; i < r->ntrailers; i++)
        if (!strcmp(r->trailers[i].name, name)) return r->trailers[i].value;
    return NULL;
}

static int resp_body_has(const Resp *r, const char *needle) {
    size_t n = strlen(needle);
    if (!r || !r->body || n > r->blen) return 0;
    for (size_t i = 0; i + n <= r->blen; i++)
        if (!memcmp(r->body + i, needle, n)) return 1;
    return 0;
}

typedef struct { const char *name; const char *value; } Extra;

static SSL *request_send(SSL *conn, const char *method, const char *path,
                         const Extra *extra, size_t nextra,
                         const unsigned char *body, size_t body_len,
                         int conclude) {
    SSL *req = SSL_new_stream(conn, 0);
    if (!req) return NULL;
    HpackField f[16];
    size_t nf = 0;
    f[nf++] = (HpackField){ ":method", 7, method, strlen(method), 0 };
    f[nf++] = (HpackField){ ":scheme", 7, "https", 5, 0 };
    f[nf++] = (HpackField){ ":authority", 10, "alpha.local", 11, 0 };
    f[nf++] = (HpackField){ ":path", 5, path, strlen(path), 0 };
    char clbuf[32];
    if (body_len) {
        snprintf(clbuf, sizeof(clbuf), "%zu", body_len);
        f[nf++] = (HpackField){ "content-length", 14, clbuf, strlen(clbuf), 0 };
    }
    for (size_t i = 0; i < nextra && nf < 16; i++)
        f[nf++] = (HpackField){ extra[i].name, strlen(extra[i].name),
                                extra[i].value, strlen(extra[i].value), 0 };
    QpackEncoder qe; qpack_encoder_init(&qe);
    Buffer sec = {0}, out = {0};
    int bad = qpack_encode_section(&qe, &sec, f, nf, 1) != 0;
    qpack_encoder_destroy(&qe);
    if (!bad && h3_frame_encode(&out, H3_FRAME_HEADERS,
                                (const unsigned char *)sec.data, sec.len) != 0)
        bad = 1;
    if (!bad && body_len &&
        h3_frame_encode(&out, H3_FRAME_DATA, body, body_len) != 0)
        bad = 1;
    if (!bad && write_all(req, (const unsigned char *)out.data, out.len) != 0)
        bad = 1;
    if (!bad && conclude && !SSL_stream_conclude(req, 0)) bad = 1;
    buffer_free(&sec);
    buffer_free(&out);
    if (bad) { SSL_free(req); return NULL; }
    return req;
}

static SSL *request_start(SSL *conn, const char *method, const char *path,
                          const Extra *extra, size_t nextra,
                          const unsigned char *body, size_t body_len) {
    return request_send(conn, method, path, extra, nextra, body, body_len, 1);
}

/* Request with a body and a trailing HEADERS section (request trailers). */
static SSL *request_send_trailers(SSL *conn, const char *method,
                                  const char *path,
                                  const unsigned char *body, size_t body_len,
                                  const char *tname, const char *tval) {
    SSL *req = SSL_new_stream(conn, 0);
    HpackField f[8];
    size_t nf = 0;
    QpackEncoder qe;
    Buffer sec = {0}, out = {0};
    int bad = 0;
    char clbuf[32];
    if (!req) return NULL;
    f[nf++] = (HpackField){ ":method", 7, method, strlen(method), 0 };
    f[nf++] = (HpackField){ ":scheme", 7, "https", 5, 0 };
    f[nf++] = (HpackField){ ":authority", 10, "alpha.local", 11, 0 };
    f[nf++] = (HpackField){ ":path", 5, path, strlen(path), 0 };
    snprintf(clbuf, sizeof(clbuf), "%zu", body_len);
    f[nf++] = (HpackField){ "content-length", 14, clbuf, strlen(clbuf), 0 };
    qpack_encoder_init(&qe);
    if (qpack_encode_section(&qe, &sec, f, nf, 1) != 0 ||
        h3_frame_encode(&out, H3_FRAME_HEADERS,
                        (const unsigned char *)sec.data, sec.len) != 0)
        bad = 1;
    if (!bad && body_len &&
        h3_frame_encode(&out, H3_FRAME_DATA, body, body_len) != 0)
        bad = 1;
    if (!bad) {
        HpackField tr[1];
        Buffer ts = {0};
        tr[0] = (HpackField){ tname, strlen(tname), tval, strlen(tval), 0 };
        if (qpack_encode_section(&qe, &ts, tr, 1, 1) != 0 ||
            h3_frame_encode(&out, H3_FRAME_HEADERS,
                            (const unsigned char *)ts.data, ts.len) != 0)
            bad = 1;
        buffer_free(&ts);
    }
    qpack_encoder_destroy(&qe);
    if (!bad && write_all(req, (const unsigned char *)out.data, out.len) != 0)
        bad = 1;
    if (!bad && !SSL_stream_conclude(req, 0)) bad = 1;
    buffer_free(&sec);
    buffer_free(&out);
    if (bad) { SSL_free(req); return NULL; }
    return req;
}

static int request_finish(SSL *conn, SSL *req, Resp *out) {
    Buffer raw = {0};
    int eof = 0;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < 12000 && !eof; i++) {
        for (;;) {
            unsigned char tmp[8192];
            size_t n = 0;
            int r = SSL_read_ex(req, tmp, sizeof(tmp), &n);
            if (r == 1) {
                if (n && buffer_append(&raw, tmp, n) != 0) goto fail;
                continue;
            }
            int ec = SSL_get_error(req, r);
            if (ec == SSL_ERROR_ZERO_RETURN) eof = 1;
            else if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE) {
                ERR_clear_error();
                goto fail;
            }
            break;
        }
        if (eof) break;
        SSL_handle_events(conn);
        pump_incoming(conn);
        usleep(500);
    }
    if (!eof && raw.len == 0) goto fail;
    if (!g_qdec_ready) goto fail;
    feed_server_qpack(conn);
    {
        size_t pos = 0;
        Buffer body = {0};
        while (pos < raw.len) {
            H3Frame fr;
            size_t consumed = 0;
            if (h3_frame_decode((const unsigned char *)raw.data + pos,
                                raw.len - pos, &fr, &consumed) != 0) {
                buffer_free(&body);
                goto fail;
            }
            if (fr.type == H3_FRAME_HEADERS && out->nh == 0) {
                uint64_t req_ic = 0;
                int dr = -1;
                for (int tries = 0; tries < 4000; tries++) {
                    dr = qpack_decoder_decode_section(
                        &g_qdec, fr.payload, fr.payload_len, out->hdrs, 48,
                        &out->nh, 65536, &req_ic);
                    if (dr == 0) break;
                    if (dr != QPACK_ERR_BLOCKED || g_qdec_err) break;
                    SSL_handle_events(conn);
                    feed_server_qpack(conn);
                    usleep(500);
                }
                if (dr != 0) {
                    buffer_free(&body);
                    goto fail;
                }
                if (req_ic > 0) g_dyn_sections++;
                if (req_ic > 0 && g_qdec_stream) {
                    Buffer ack = {0};
                    if (qpack_encode_section_ack(
                            &ack, SSL_get_stream_id(req)) == 0)
                        write_all(g_qdec_stream, (const unsigned char *)ack.data,
                                  ack.len);
                    buffer_free(&ack);
                }
            } else if (fr.type == H3_FRAME_HEADERS) {
                uint64_t req_ic = 0;
                int dr = -1;
                for (int tries = 0; tries < 4000; tries++) {
                    dr = qpack_decoder_decode_section(
                        &g_qdec, fr.payload, fr.payload_len,
                        out->trailers, 16, &out->ntrailers, 65536, &req_ic);
                    if (dr == 0) break;
                    if (dr != QPACK_ERR_BLOCKED || g_qdec_err) break;
                    SSL_handle_events(conn);
                    feed_server_qpack(conn);
                    usleep(500);
                }
                if (dr != 0) {
                    buffer_free(&body);
                    goto fail;
                }
                if (req_ic > 0) g_dyn_sections++;
                if (req_ic > 0 && g_qdec_stream) {
                    Buffer ack = {0};
                    if (qpack_encode_section_ack(
                            &ack, SSL_get_stream_id(req)) == 0)
                        write_all(g_qdec_stream, (const unsigned char *)ack.data,
                                  ack.len);
                    buffer_free(&ack);
                }
            } else if (fr.type == H3_FRAME_DATA) {
                if (fr.payload_len &&
                    buffer_append(&body, fr.payload, fr.payload_len) != 0) {
                    buffer_free(&body);
                    goto fail;
                }
            } else {
                buffer_free(&body);
                goto fail;
            }
            pos += consumed;
        }
        out->body = (unsigned char *)body.data;
        out->blen = body.len;
    }
    for (size_t i = 0; i < out->nh; i++) {
        if (!strcmp(out->hdrs[i].name, ":status")) {
            out->status = atoi(out->hdrs[i].value);
            break;
        }
    }
    buffer_free(&raw);
    return 0;
fail:
    buffer_free(&raw);
    return -1;
}

static void test_server_streams(void) {
    int ok_ctrl = 0, ok_enc = 0, ok_dec = 0;
    for (int i = 0; i < nins; i++) {
        InStream *in = &ins[i];
        const unsigned char *d = (const unsigned char *)in->data.data;
        if (in->id == 3 && in->data.len >= 2 && d[0] == H3_STREAM_CONTROL) {
            H3Frame f;
            size_t consumed = 0;
            if (h3_frame_decode(d + 1, in->data.len - 1, &f, &consumed) == 0 &&
                f.type == H3_FRAME_SETTINGS) {
                H3Settings s;
                if (h3_settings_parse(f.payload, f.payload_len, &s) == 0 &&
                    s.has_max_field_section_size &&
                    s.max_field_section_size == 65536 &&
                    s.qpack_max_table_capacity == 0 &&
                    s.qpack_blocked_streams == 0)
                    ok_ctrl = 1;
            }
        }
        if (in->id == 7 && in->data.len >= 1 &&
            d[0] == H3_STREAM_QPACK_ENCODER)
            ok_enc = 1;
        if (in->id == 11 && in->data.len >= 1 &&
            d[0] == H3_STREAM_QPACK_DECODER)
            ok_dec = 1;
    }
    check(ok_ctrl, "server-control-settings");
    check(ok_enc && ok_dec, "server-qpack-unistreams");
}

/* Throughput load mode: keep `conc` HTTP/3 GET streams in flight for `total`
 * requests (server headers/body drained without decoding) and print one
 * H3LOAD rps=... line. Used by test/protocol_bench.py. */
static int run_load_mode(SSL *conn, int total, int conc, const char *path) {
    SSL *streams[256];
    int nactive = 0, started = 0, done = 0, failures = 0;
    struct timespec t0, t1;
    double secs, rps;
    unsigned long long total_bytes = 0;
    if (total <= 0 || conc <= 0 || conc > (int)(sizeof(streams) /
                                                sizeof(streams[0]))) {
        check(0, "h3-load-args");
        return 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (done < total && failures < 64) {
        while (nactive < conc && started < total) {
            SSL *r = request_start(conn, "GET", path, NULL, 0, NULL, 0);
            if (!r) { failures++; started++; break; }
            streams[nactive++] = r;
            started++;
        }
        SSL_handle_events(conn);
        pump_incoming(conn);
        for (int i = 0; i < nactive; ) {
            unsigned char tmp[8192];
            size_t n = 0;
            int r = SSL_read_ex(streams[i], tmp, sizeof(tmp), &n);
            if (r == 1) { total_bytes += n; i++; continue; }
            int ec = SSL_get_error(streams[i], r);
            if (ec == SSL_ERROR_WANT_READ || ec == SSL_ERROR_WANT_WRITE) {
                i++;
                continue;
            }
            if (ec == SSL_ERROR_ZERO_RETURN) {
                done++;
            } else {
                /* A stream reset/close is a failed exchange for load stats. */
                done++;
                failures++;
            }
            SSL_free(streams[i]);
            streams[i] = streams[--nactive];
        }
        if (nactive == 0 && started >= total) break;
        if (nactive == 0 && started < total) usleep(200);
    }
    while (nactive > 0) SSL_free(streams[--nactive]);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    secs = (double)(t1.tv_sec - t0.tv_sec) +
           (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    if (secs <= 0) secs = 1e-9;
    rps = (double)done / secs;
    printf("H3LOAD done=%d failures=%d seconds=%.4f rps=%.0f bytes=%llu mbps=%.1f\n",
           done, failures, secs, rps, total_bytes,
           (double)total_bytes / secs / (1024.0 * 1024.0));
    fflush(stdout);
    return failures ? 1 : 0;
}

/* Graceful-shutdown GOAWAY probe mode: make one request, tell the harness
 * we are ready, then wait for the server control stream GOAWAY frame. */
static int run_goaway_mode(SSL *conn) {
    Resp r;
    int ok;
    int seen_goaway = 0, have_type = 0;
    size_t parse_off = 1;
    uint64_t last_id = UINT64_MAX;
    memset(&r, 0, sizeof(r));
    SSL *req = request_start(conn, "GET", "/index.html", NULL, 0, NULL, 0);
    ok = req && request_finish(conn, req, &r) == 0 && r.status == 200;
    if (req) SSL_free(req);
    resp_free(&r);
    printf("H3C-READY\n");
    fflush(stdout);
    for (int it = 0; it < 1200 && !seen_goaway; it++) {
        SSL_handle_events(conn);
        pump_incoming(conn);
        for (int i = 0; i < nins; i++) {
            InStream *in = &ins[i];
            const unsigned char *d = (const unsigned char *)in->data.data;
            if (in->id != 3 || in->data.len < 1 || d[0] != H3_STREAM_CONTROL)
                continue;
            if (!have_type) {
                parse_off = 1;
                have_type = 1;
            }
            while (parse_off < in->data.len) {
                H3Frame fr;
                size_t consumed = 0;
                int dr = h3_frame_decode(d + parse_off,
                                         in->data.len - parse_off, &fr,
                                         &consumed);
                if (dr != 0) break;
                parse_off += consumed;
                if (fr.type == H3_FRAME_GOAWAY) {
                    size_t ct = 0;
                    if (h3_varint_decode(fr.payload, fr.payload_len,
                                         &last_id, &ct) == 0 &&
                        ct == fr.payload_len) {
                        seen_goaway = 1;
                        break;
                    }
                }
            }
        }
        usleep(10000);
    }
    check(ok && seen_goaway && last_id == 0, "server-goaway-graceful");
    return failures ? 1 : 0;
}

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 18171;
    int fd = BIO_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0);
    BIO_socket_nbio(fd, 1);
    BIO *bio = BIO_new_dgram(fd, 0);
    BIO_ADDR *sa = BIO_ADDR_new();
    struct in_addr ina = {0};
    ina.s_addr = htonl(0x7f000001UL);
    BIO_ADDR_rawmake(sa, AF_INET, &ina, sizeof(ina), htons((short)port));
    int peer_rc = BIO_dgram_set_peer(bio, sa);
    (void)peer_rc;
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL *conn = SSL_new(ctx);
    unsigned char alpn[] = { 2, 'h', '3' };
    SSL_set_alpn_protos(conn, alpn, sizeof(alpn));
    SSL_set_incoming_stream_policy(conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
    SSL_set0_rbio(conn, bio);
    BIO_up_ref(bio);
    SSL_set0_wbio(conn, bio);
    SSL_set_blocking_mode(conn, 0);

    check(wait_connect(conn) == 0, "quic-tls13-handshake");
    if (failures) return 1;
    const unsigned char *sel = NULL;
    unsigned int sellen = 0;
    SSL_get0_alpn_selected(conn, &sel, &sellen);
    check(sel && sellen == 2 && memcmp(sel, "h3", 2) == 0, "alpn-h3");
    int is_load = argc > 3 && !strcmp(argv[2], "load");
    qpack_decoder_init(&g_qdec, 1024);
    g_qdec_ready = 1;

    /* Open client control + QPACK encoder/decoder uni streams. */
    {
        SSL *ctrl = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
        SSL *qenc = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
        SSL *qdec = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
        int ok = ctrl && qenc && qdec;
        g_qdec_stream = qdec;
        if (ok) {
            Buffer b = {0};
            H3Settings cs;
            unsigned char t;
            h3_settings_defaults(&cs);
            cs.max_field_section_size = 65536;
            cs.has_max_field_section_size = 1;
            cs.qpack_max_table_capacity = is_load ? 0 : 1024;
            cs.qpack_blocked_streams = is_load ? 0 : 16;
            cs.h3_datagram = 1;
            cs.enable_webtransport = 1;
            cs.wt_initial_max_streams_uni = 16;
            cs.wt_initial_max_streams_bidi = 16;
            cs.wt_initial_max_data = 4u * 1024u * 1024u;
            t = H3_STREAM_CONTROL;
            ok = buffer_append(&b, &t, 1) == 0 &&
                 h3_settings_encode_frame(&b, &cs) == 0 &&
                 write_all(ctrl, (const unsigned char *)b.data, b.len) == 0;
            buffer_free(&b);
            t = H3_STREAM_QPACK_ENCODER;
            if (ok) ok = write_all(qenc, &t, 1) == 0;
            t = H3_STREAM_QPACK_DECODER;
            if (ok) ok = write_all(qdec, &t, 1) == 0;
        }
        check(ok, "client-control-qpack-streams");
    }

    if (is_load) {
        int total = atoi(argv[3]);
        int conc = argc > 4 ? atoi(argv[4]) : 8;
        const char *path = argc > 5 ? argv[5] : "/index.html";
        int lrc = run_load_mode(conn, total, conc, path);
        SSL_free(conn);
        SSL_CTX_free(ctx);
        BIO_ADDR_free(sa);
        return lrc;
    }

    if (argc > 2 && !strcmp(argv[2], "goaway")) {
        int grc = run_goaway_mode(conn);
        for (int i = 0; i < nins; i++) {
            SSL_free(ins[i].ssl);
            buffer_free(&ins[i].data);
        }
        qpack_decoder_destroy(&g_qdec);
        g_qdec_ready = 0;
        SSL_free(conn);
        SSL_CTX_free(ctx);
        BIO_ADDR_free(sa);
        return grc;
    }

    /* GET 200. */
    Resp r;
    memset(&r, 0, sizeof(r));
    char etag[128] = "";
    SSL *req = request_start(conn, "GET", "/index.html", NULL, 0, NULL, 0);
    check(req && request_finish(conn, req, &r) == 0, "get-200-response");
    if (req) SSL_free(req);
    check(r.status == 200 && r.blen == sizeof(INDEX_BODY) - 1 &&
          memcmp(r.body, INDEX_BODY, r.blen) == 0,
          "get-200-body");
    const char *ct = resp_header(&r, "content-type");
    check(ct && strstr(ct, "text/html"), "get-200-content-type");
    {
        char want_alt[64];
        snprintf(want_alt, sizeof(want_alt), "h3=\":%d\"", port);
        const char *alt = resp_header(&r, "alt-svc");
        check(alt && strstr(alt, want_alt) != NULL, "get-200-alt-svc");
    }
    const char *et = resp_header(&r, "etag");
    if (et && strlen(et) < sizeof(etag)) strcpy(etag, et);

    /* Pump incoming streams (server control/QPACK) before freeing response. */
    for (int i = 0; i < 50 && nins < 3; i++) {
        SSL_handle_events(conn);
        pump_incoming(conn);
        usleep(1000);
    }
    test_server_streams();
    resp_free(&r);

    /* Built-in health/metrics endpoints bridged over HTTP/3. */
    req = request_start(conn, "GET", "/healthz", NULL, 0, NULL, 0);
    check(req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
          resp_body_has(&r, "\"status\":\"unavailable\"") == 0 &&
          resp_body_has(&r, "\"status\":\"ok\""),
          "get-healthz-json");
    if (req) SSL_free(req);
    resp_free(&r);
    req = request_start(conn, "GET", "/metrics", NULL, 0, NULL, 0);
    check(req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
          resp_body_has(&r, "# TYPE minnow_requests_total counter") &&
          resp_body_has(&r, "minnow_up 1"),
          "get-metrics-prometheus");
    {
        const char *mct = resp_header(&r, "content-type");
        check(mct && strstr(mct, "text/plain") != NULL,
              "get-metrics-content-type");
    }
    if (req) SSL_free(req);
    resp_free(&r);

    /* 404. */
    req = request_start(conn, "GET", "/missing", NULL, 0, NULL, 0);
    check(req && request_finish(conn, req, &r) == 0 && r.status == 404 &&
          r.blen == 9 && memcmp(r.body, "Not Found", 9) == 0,
          "get-404");
    if (req) SSL_free(req);
    resp_free(&r);

    /* HEAD. */
    req = request_start(conn, "HEAD", "/index.html", NULL, 0, NULL, 0);
    check(req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
          r.blen == 0, "head-200-empty-body");
    if (req) SSL_free(req);
    resp_free(&r);

    /* Range 206. */
    {
        Extra ex[] = { { "range", "bytes=0-5" } };
        req = request_start(conn, "GET", "/index.html", ex, 1, NULL, 0);
        check(req && request_finish(conn, req, &r) == 0 && r.status == 206 &&
              r.blen == 6 && memcmp(r.body, INDEX_BODY, 6) == 0,
              "get-range-206");
        const char *cr = resp_header(&r, "content-range");
        check(cr && !strncmp(cr, "bytes 0-5/", 10), "get-range-content-range");
        if (req) SSL_free(req);
        resp_free(&r);
    }

    /* Conditional If-None-Match 304. */
    if (etag[0]) {
        Extra ex[] = { { "if-none-match", etag } };
        req = request_start(conn, "GET", "/index.html", ex, 1, NULL, 0);
        check(req && request_finish(conn, req, &r) == 0 && r.status == 304 &&
              r.blen == 0, "get-if-none-match-304");
        if (req) SSL_free(req);
        resp_free(&r);
    } else {
        check(0, "get-if-none-match-304");
    }

    /* POST -> 405 with DATA body (content-length matches). */
    {
        const unsigned char body[] = "abc";
        req = request_start(conn, "POST", "/index.html", NULL, 0, body, 3);
        check(req && request_finish(conn, req, &r) == 0 && r.status == 405,
              "post-405");
        if (req) SSL_free(req);
        resp_free(&r);
    }

    /* Large static body split over multiple 1-RTT STREAM packets. */
    {
        req = request_start(conn, "GET", "/large.txt", NULL, 0, NULL, 0);
        int ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
                 r.blen == 5000;
        if (ok) {
            for (size_t i = 0; i < 5000; i++)
                if (r.body[i] != (unsigned char)('A' + (i % 26))) { ok = 0; break; }
        }
        check(ok, "get-large-multipacket-body");
        if (req) SSL_free(req);
        resp_free(&r);
    }

    /* Static file larger than the old 4 MiB one-shot response cap: must be
     * streamed from disk in bounded chunks. */
    {
        req = request_start(conn, "GET", "/large5m.bin", NULL, 0, NULL, 0);
        int ok = req && request_finish(conn, req, &r) == 0 &&
                 r.status == 200 && r.blen == 5u * 1024u * 1024u;
        if (ok) {
            for (size_t i = 0; i < r.blen; i++) {
                if (r.body[i] != (unsigned char)((i * 7 + 3) & 0xff)) {
                    ok = 0;
                    break;
                }
            }
        }
        check(ok, "get-5m-streamed-body");
        if (req) SSL_free(req);
        resp_free(&r);
    }

    /* More sequential request streams than the fixed per-connection slot
     * table: finished slots must be recycled. */
    {
        int many_ok = 1;
        for (int i = 0; i < 80; i++) {
            SSL *mq = request_start(conn, "GET", "/index.html", NULL, 0,
                                     NULL, 0);
            Resp mr;
            memset(&mr, 0, sizeof(mr));
            if (!mq || request_finish(conn, mq, &mr) != 0 ||
                mr.status != 200 || mr.blen != sizeof(INDEX_BODY) - 1) {
                many_ok = 0;
                if (mq) SSL_free(mq);
                resp_free(&mr);
                break;
            }
            SSL_free(mq);
            resp_free(&mr);
        }
        check(many_ok, "get-80-sequential-streams");
    }

    /* Request bodies above the initial per-stream QUIC receive window
     * (256 KiB advertised) and above the initial connection window (1 MiB). */
    {
        const size_t blen = 400000;
        unsigned char *big = malloc(blen);
        int ok = big != NULL;
        if (ok) {
            for (size_t i = 0; i < blen; i++)
                big[i] = (unsigned char)(i & 0xff);
            for (int rep = 0; rep < 3 && ok; rep++) {
                req = request_start(conn, "POST", "/index.html", NULL, 0, big,
                                     blen);
                ok = req && request_finish(conn, req, &r) == 0 &&
                     r.status == 405;
                if (req) SSL_free(req);
                resp_free(&r);
            }
        }
        check(ok, "post-3x400k-body-flow-control");
        free(big);
    }

    /* Two concurrent request streams on the same QUIC connection. */
    {
        SSL *q1 = request_start(conn, "GET", "/index.html", NULL, 0, NULL, 0);
        SSL *q2 = request_start(conn, "GET", "/missing", NULL, 0, NULL, 0);
        Resp a, b;
        memset(&a, 0, sizeof(a));
        memset(&b, 0, sizeof(b));
        int ok1 = q1 && request_finish(conn, q1, &a) == 0 &&
                  a.status == 200 && a.blen == sizeof(INDEX_BODY) - 1;
        int ok2 = q2 && request_finish(conn, q2, &b) == 0 && b.status == 404;
        check(ok1 && ok2, "concurrent-two-requests");
        if (q1) SSL_free(q1);
        if (q2) SSL_free(q2);
        resp_free(&a);
        resp_free(&b);
    }

    /* Two concurrent streamed file responses on the same connection: both
     * must stream their full bodies from separately owned file descriptors
     * (fresh stream slots must not close another request's cached fd). */
    {
        const size_t flen = 160u * 1024u;
        SSL *q1 = request_start(conn, "GET", "/stream.bin", NULL, 0, NULL, 0);
        SSL *q2 = request_start(conn, "GET", "/stream.bin", NULL, 0, NULL, 0);
        Resp a, b;
        memset(&a, 0, sizeof(a));
        memset(&b, 0, sizeof(b));
        int ok1 = q1 && request_finish(conn, q1, &a) == 0 &&
                  a.status == 200 && a.blen == flen;
        int ok2 = q2 && request_finish(conn, q2, &b) == 0 &&
                  b.status == 200 && b.blen == flen;
        if (ok1)
            ok1 = a.body[0] == 5 && a.body[a.blen - 1] ==
                  (unsigned char)(((flen - 1) * 13 + 5) & 0xff);
        if (ok2)
            ok2 = b.body[0] == 5 && b.body[b.blen - 1] ==
                  (unsigned char)(((flen - 1) * 13 + 5) & 0xff);
        check(ok1 && ok2, "concurrent-two-streamed-files");
        if (q1) SSL_free(q1);
        if (q2) SSL_free(q2);
        resp_free(&a);
        resp_free(&b);
    }

    /* Proxy route over HTTP/3: GET, POST + request trailers, status pass
     * through, and a >256 KiB streamed response. */
    {
        req = request_start(conn, "GET", "/node/echo", NULL, 0, NULL, 0);
        int ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
                 resp_body_has(&r, "\"addr\":\"127.0.0.1\"") &&
                 resp_body_has(&r, "\"url\":\"/node/echo\"");
        check(ok, "h3-proxy-get");
        if (req) SSL_free(req);
        resp_free(&r);

        {
            const unsigned char pb[] = "h3-proxy-body-data";
            req = request_send_trailers(conn, "POST", "/node/echo", pb,
                                        sizeof(pb) - 1, "x-h3-trailer",
                                        "trailer-ok");
            ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
                 resp_body_has(&r, "\"body\":\"h3-proxy-body-data\"") &&
                 resp_body_has(&r, "\"x-h3-trailer\":\"trailer-ok\"");
            check(ok, "h3-proxy-post-trailers");
            if (req) SSL_free(req);
            resp_free(&r);
        }

        req = request_start(conn, "GET", "/node/status/404", NULL, 0, NULL, 0);
        ok = req && request_finish(conn, req, &r) == 0 && r.status == 404 &&
             resp_body_has(&r, "status 404");
        check(ok, "h3-proxy-status-passthrough");
        if (req) SSL_free(req);
        resp_free(&r);

        req = request_start(conn, "GET", "/node/big", NULL, 0, NULL, 0);
        ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
             r.blen == 512u * 1024u;
        if (ok) {
            for (size_t i = 0; i < r.blen; i++)
                if (r.body[i] != 0x5a) { ok = 0; break; }
        }
        check(ok, "h3-proxy-streamed-large");
        if (req) SSL_free(req);
        resp_free(&r);

        req = request_start(conn, "GET", "/down/x", NULL, 0, NULL, 0);
        ok = req && request_finish(conn, req, &r) == 0 && r.status == 502;
        check(ok, "h3-proxy-backend-down-502");
        if (req) SSL_free(req);
        resp_free(&r);

        /* Upstream chunked response trailers forwarded over HTTP/3 (small
         * buffered response and >256 KiB streamed response). */
        req = request_start(conn, "GET", "/node/trailers", NULL, 0, NULL, 0);
        ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
             r.blen == 13 && memcmp(r.body, "hello-trailer", 13) == 0 &&
             r.ntrailers >= 1;
        {
            const char *th = resp_trailer(&r, "x-h3-end");
            ok = ok && th && strcmp(th, "done") == 0;
        }
        check(ok, "h3-proxy-response-trailers-buffered");
        if (req) SSL_free(req);
        resp_free(&r);

        req = request_start(conn, "GET", "/node/trailers-big", NULL, 0, NULL, 0);
        ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
             r.blen == 20u * 16384u && r.ntrailers >= 1;
        if (ok) {
            for (size_t i = 0; i < r.blen; i++)
                if (r.body[i] != 0x41) { ok = 0; break; }
        }
        {
            const char *th = resp_trailer(&r, "x-h3-end");
            const char *ts = resp_trailer(&r, "x-h3-start");
            ok = ok && th && strcmp(th, "done-big") == 0 &&
                 ts && strcmp(ts, "begin") == 0;
        }
        check(ok, "h3-proxy-response-trailers-streamed");
        if (req) SSL_free(req);
        resp_free(&r);
    }

    /* FastCGI route over HTTP/3: GET, POST body echo, streamed large body. */
    {
        req = request_start(conn, "GET", "/php/demo?x=1", NULL, 0, NULL, 0);
        int ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
                 resp_body_has(&r, "fcgi-responder ok") &&
                 resp_body_has(&r, "script=/php/demo");
        check(ok, "h3-fastcgi-get");
        if (req) SSL_free(req);
        resp_free(&r);

        {
            const unsigned char fb[] = "fastcgi-h3-body";
            req = request_start(conn, "POST", "/php/post", NULL, 0, fb,
                                sizeof(fb) - 1);
            ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
                 resp_body_has(&r, "body_len=15") &&
                 resp_body_has(&r, "body=fastcgi-h3-body");
            check(ok, "h3-fastcgi-post-body");
            if (req) SSL_free(req);
            resp_free(&r);
        }

        req = request_start(conn, "GET", "/php/?mode=bigcl", NULL, 0, NULL, 0);
        ok = req && request_finish(conn, req, &r) == 0 && r.status == 200 &&
             r.blen == 600u * 1024u;
        if (ok) {
            for (size_t i = 0; i < r.blen; i++)
                if (r.body[i] != "0123456789abcdef"[i % 16]) { ok = 0; break; }
        }
        check(ok, "h3-fastcgi-streamed-large");
        if (req) SSL_free(req);
        resp_free(&r);
    }

    /* RFC 9220 WebSocket extended CONNECT over HTTP/3: server opens the ws
     * backend tunnel and relays DATA frame payloads both ways. */
    {
        Extra proto[] = { { ":protocol", "websocket" } };
        SSL *ws = request_send(conn, "CONNECT", "/ws", proto, 1, NULL, 0, 0);
        Resp wr;
        Buffer raw = {0};
        int got = 0;
        memset(&wr, 0, sizeof(wr));
        if (ws) {
            for (int i = 0; i < 4000 && !got; i++) {
                unsigned char tmp[4096];
                size_t n = 0;
                int rr = SSL_read_ex(ws, tmp, sizeof(tmp), &n);
                if (rr == 1) {
                    buffer_append(&raw, tmp, n);
                    while (raw.len) {
                        H3Frame fr;
                        size_t consumed = 0;
                        if (h3_frame_decode((const unsigned char *)raw.data,
                                            raw.len, &fr, &consumed) == 0) {
                            if (fr.type == H3_FRAME_HEADERS) {
                                QpackDecoder qd;
                                qpack_decoder_init(&qd, 0);
                                if (qpack_decoder_decode_section(&qd, fr.payload,
                                        fr.payload_len, wr.hdrs, 48, &wr.nh,
                                        65536, NULL) == 0) {
                                    for (size_t j = 0; j < wr.nh; j++)
                                        if (!strcmp(wr.hdrs[j].name, ":status"))
                                            wr.status = atoi(wr.hdrs[j].value);
                                    got = 1;
                                }
                                qpack_decoder_destroy(&qd);
                            }
                            if (consumed <= raw.len) {
                                memmove(raw.data, raw.data + consumed,
                                        raw.len - consumed);
                                raw.len -= consumed;
                                if (raw.data) raw.data[raw.len] = 0;
                            } else break;
                            if (got) break;
                        } else break;
                    }
                    continue;
                }
                int ec = SSL_get_error(ws, rr);
                if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
                    break;
                SSL_handle_events(conn);
                usleep(500);
            }
        }
        check(got && wr.status == 200, "h3-ws-connect-200");
        resp_free(&wr);
        if (ws) {
            Buffer out = {0};
            const char *msg = "ws-over-h3-echo";
            int ok = h3_frame_encode(&out, H3_FRAME_DATA,
                                     (const unsigned char *)msg,
                                     strlen(msg)) == 0 &&
                     write_all(ws, (const unsigned char *)out.data,
                               out.len) == 0;
            int seen = 0;
            buffer_free(&out);
            if (ok) raw.len = 0;
            for (int i = 0; i < 5000 && ok && !seen; i++) {
                unsigned char tmp[1024];
                size_t n = 0;
                int rr = SSL_read_ex(ws, tmp, sizeof(tmp), &n);
                if (rr == 1) {
                    size_t pos = 0;
                    if (buffer_append(&raw, tmp, n) != 0) { ok = 0; break; }
                    while (pos < raw.len) {
                        H3Frame fr;
                        size_t consumed = 0;
                        if (h3_frame_decode(
                                (const unsigned char *)raw.data + pos,
                                raw.len - pos, &fr, &consumed) != 0)
                            break;
                        if (fr.type == H3_FRAME_DATA && fr.payload_len == 15 &&
                            memcmp(fr.payload, "ws-over-h3-echo", 15) == 0)
                            seen = 1;
                        pos += consumed;
                    }
                    if (pos) {
                        size_t left = raw.len - pos;
                        if (left) memmove(raw.data, raw.data + pos, left);
                        raw.len = left;
                    }
                    continue;
                }
                int ec = SSL_get_error(ws, rr);
                if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
                    break;
                SSL_handle_events(conn);
                usleep(1000);
            }
            check(ok && seen, "h3-ws-data-echo");
            buffer_free(&raw);
            SSL_stream_conclude(ws, 0);
            SSL_free(ws);
        } else {
            buffer_free(&raw);
            check(0, "h3-ws-data-echo");
        }
    }

    /* WebTransport over HTTP/3: extended CONNECT, WT bidi stream echo,
     * WT uni stream, capsule session close (draft-ietf-webtrans-http3-17). */
    {
        Extra proto[] = { { ":protocol", "webtransport-h3" } };
        SSL *wc = request_send(conn, "CONNECT", "/wt", proto, 1, NULL, 0, 0);
        Resp cr;
        memset(&cr, 0, sizeof(cr));
        int got_headers = 0;
        Buffer raw = {0};
        if (wc) {
            for (int i = 0; i < 5000 && !got_headers; i++) {
                unsigned char tmp[4096];
                size_t n = 0;
                int r = SSL_read_ex(wc, tmp, sizeof(tmp), &n);
                if (r == 1) {
                    buffer_append(&raw, tmp, n);
                    if (raw.len) {
                        H3Frame fr;
                        size_t consumed = 0;
                        if (h3_frame_decode((const unsigned char *)raw.data,
                                            raw.len, &fr, &consumed) == 0 &&
                            fr.type == H3_FRAME_HEADERS) {
                            QpackDecoder qd;
                            qpack_decoder_init(&qd, 0);
                            if (qpack_decoder_decode_section(&qd, fr.payload,
                                    fr.payload_len, cr.hdrs, 48, &cr.nh,
                                    65536, NULL) == 0) {
                                for (size_t j = 0; j < cr.nh; j++)
                                    if (!strcmp(cr.hdrs[j].name, ":status"))
                                        cr.status = atoi(cr.hdrs[j].value);
                                got_headers = 1;
                            }
                            qpack_decoder_destroy(&qd);
                        }
                    }
                    continue;
                }
                int ec = SSL_get_error(wc, r);
                if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
                    break;
                SSL_handle_events(conn);
                pump_incoming(conn);
                usleep(500);
            }
        }
        check(got_headers && cr.status == 200, "wt-connect-200");
        resp_free(&cr);
        buffer_free(&raw);
        uint64_t sid = wc ? SSL_get_stream_id(wc) : UINT64_MAX;
        check(wc && (sid & 3u) == 0, "wt-session-id-client-bidi");

        /* Bidirectional WebTransport stream: 0x41 signal, session ID, data;
         * server echoes payload back on the stream. */
        SSL *wb = wc ? SSL_new_stream(conn, 0) : NULL;
        if (wb) {
            Buffer b = {0};
            uint8_t vb[16];
            int n;
            n = h3_varint_encode(vb, sizeof(vb), H3_WT_STREAM_SIGNAL);
            buffer_append(&b, vb, (size_t)n);
            n = h3_varint_encode(vb, sizeof(vb), sid);
            buffer_append(&b, vb, (size_t)n);
            buffer_append(&b, "ping-wt", 7);
            int wok = write_all(wb, (const unsigned char *)b.data, b.len) == 0;
            buffer_free(&b);
            Buffer echo = {0};
            for (int i = 0; i < 5000 && echo.len < 7; i++) {
                unsigned char tmp[256];
                size_t nread = 0;
                int r = SSL_read_ex(wb, tmp, sizeof(tmp), &nread);
                if (r == 1) { buffer_append(&echo, tmp, nread); continue; }
                int ec = SSL_get_error(wb, r);
                if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
                    break;
                SSL_handle_events(conn);
                usleep(500);
            }
            check(wok && echo.len == 7 && memcmp(echo.data, "ping-wt", 7) == 0,
                  "wt-bidi-echo");
            buffer_free(&echo);
            SSL_stream_conclude(wb, 0);
            int eof = 0;
            for (int i = 0; i < 5000 && !eof; i++) {
                unsigned char tmp[64];
                size_t nread = 0;
                int r = SSL_read_ex(wb, tmp, sizeof(tmp), &nread);
                if (r == 1) continue;
                int ec = SSL_get_error(wb, r);
                if (ec == SSL_ERROR_ZERO_RETURN) eof = 1;
                else if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
                    break;
                SSL_handle_events(conn);
                usleep(500);
            }
            check(eof, "wt-bidi-fin");
            SSL_free(wb);
        } else {
            check(0, "wt-bidi-echo");
            check(0, "wt-bidi-fin");
        }
        /* Unidirectional WebTransport stream: stream type 0x54 + session ID. */
        if (wc) {
            SSL *wu = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
            Buffer b = {0};
            uint8_t vb[16];
            int n = h3_varint_encode(vb, sizeof(vb), H3_STREAM_WEBTRANSPORT);
            buffer_append(&b, vb, (size_t)n);
            n = h3_varint_encode(vb, sizeof(vb), sid);
            buffer_append(&b, vb, (size_t)n);
            buffer_append(&b, "wt-uni", 6);
            check(wu && write_all(wu, (const unsigned char *)b.data, b.len) == 0 &&
                  SSL_stream_conclude(wu, 0), "wt-uni-stream-sent");
            buffer_free(&b);
            if (wu) SSL_free(wu);
        } else {
            check(0, "wt-uni-stream-sent");
        }
        /* Server-initiated WebTransport streams: trigger via the built-in
         * demo markers; the server opens server-uni (0x54) and server-bidi
         * (0x41) streams within the client-granted stream limits. */
        if (wc) {
            SSL *trig = SSL_new_stream(conn, 0);
            Buffer b = {0};
            uint8_t vb[16];
            int n = h3_varint_encode(vb, sizeof(vb), H3_WT_STREAM_SIGNAL);
            buffer_append(&b, vb, (size_t)n);
            n = h3_varint_encode(vb, sizeof(vb), sid);
            buffer_append(&b, vb, (size_t)n);
            buffer_append(&b, "open-uni:hello-uni", 18);
            int ok = trig && write_all(trig, (const unsigned char *)b.data,
                                       b.len) == 0 && SSL_stream_conclude(trig, 0);
            buffer_free(&b);
            int got_srv_uni = 0, srv_uni_id = -1;
            for (int i = 0; i < 8000 && ok && !got_srv_uni; i++) {
                SSL_handle_events(conn);
                pump_incoming(conn);
                for (int k = 0; k < nins; k++) {
                    InStream *in = &ins[k];
                    if (in->id == 15 &&
                        in->data.len >= 9 + 3 &&
                        memmem(in->data.data, in->data.len,
                               "hello-uni", 9) != NULL) {
                        got_srv_uni = 1;
                        srv_uni_id = (int)in->id;
                        break;
                    }
                }
                usleep(500);
            }
            check(ok && got_srv_uni && srv_uni_id == 15,
                  "wt-server-initiated-uni-stream");
            if (trig) SSL_free(trig);

            SSL *trig2 = SSL_new_stream(conn, 0);
            Buffer b2 = {0};
            n = h3_varint_encode(vb, sizeof(vb), H3_WT_STREAM_SIGNAL);
            buffer_append(&b2, vb, (size_t)n);
            n = h3_varint_encode(vb, sizeof(vb), sid);
            buffer_append(&b2, vb, (size_t)n);
            buffer_append(&b2, "open-bidi:hello-bidi", 20);
            int ok2 = trig2 && write_all(trig2, (const unsigned char *)b2.data,
                                         b2.len) == 0 && SSL_stream_conclude(trig2, 0);
            buffer_free(&b2);
            int got_srv_bidi = 0, srv_idx = -1, srv_id2 = -1;
            for (int i = 0; i < 8000 && ok2 && !got_srv_bidi; i++) {
                SSL_handle_events(conn);
                pump_incoming(conn);
                for (int k = 0; k < nins; k++) {
                    InStream *in = &ins[k];
                    if (in->id == 1 && in->data.len >= 10 + 3 &&
                        memmem(in->data.data, in->data.len,
                               "hello-bidi", 10) != NULL) {
                        got_srv_bidi = 1;
                        srv_idx = k;
                        srv_id2 = (int)in->id;
                        break;
                    }
                }
                usleep(500);
            }
            int bidi_echo_ok = 0;
            if (got_srv_bidi && srv_idx >= 0) {
                InStream *in = &ins[srv_idx];
                const char *reply = "client-reply";
                if (write_all(in->ssl, (const unsigned char *)reply,
                              strlen(reply)) == 0) {
                    for (int i = 0; i < 8000 && !bidi_echo_ok; i++) {
                        SSL_handle_events(conn);
                        pump_incoming(conn);
                        if (in->data.len >= 10 + 3 + strlen(reply) &&
                            memmem(in->data.data, in->data.len,
                                   "client-reply", strlen(reply)) != NULL)
                            bidi_echo_ok = 1;
                        usleep(500);
                    }
                }
            }
            check(ok2 && got_srv_bidi && srv_id2 == 1 && bidi_echo_ok,
                  "wt-server-initiated-bidi-stream-echo");
            if (trig2) SSL_free(trig2);
        } else {
            check(0, "wt-server-initiated-uni-stream");
            check(0, "wt-server-initiated-bidi-stream-echo");
        }
        /* Close session with WT_CLOSE_SESSION capsule on CONNECT DATA stream;
         * server must send FIN on the CONNECT stream. */
        if (wc) {
            uint8_t code[4] = { 0, 0, 0, 0 };
            Buffer cap = {0}, frame = {0}, vb = {0};
            uint8_t hb[16];
            int n = h3_varint_encode(hb, sizeof(hb), H3_WT_CLOSE_SESSION);
            buffer_append(&cap, hb, (size_t)n);
            n = h3_varint_encode(hb, sizeof(hb), 4);
            buffer_append(&cap, hb, (size_t)n);
            buffer_append(&cap, code, 4);
            h3_frame_encode(&frame, H3_FRAME_DATA,
                            (const unsigned char *)cap.data, cap.len);
            check(write_all(wc, (const unsigned char *)frame.data,
                            frame.len) == 0, "wt-close-capsule-sent");
            SSL_stream_conclude(wc, 0);
            buffer_free(&cap); buffer_free(&frame); buffer_free(&vb);
            int eof = 0;
            for (int i = 0; i < 5000 && !eof; i++) {
                unsigned char tmp[128];
                size_t nread = 0;
                int r = SSL_read_ex(wc, tmp, sizeof(tmp), &nread);
                if (r == 1) continue;
                int ec = SSL_get_error(wc, r);
                if (ec == SSL_ERROR_ZERO_RETURN) eof = 1;
                else if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
                    break;
                SSL_handle_events(conn);
                usleep(500);
            }
            check(eof, "wt-close-session-fin");
            SSL_free(wc);
        } else {
            check(0, "wt-close-capsule-sent");
            check(0, "wt-close-session-fin");
        }
    }

    feed_server_qpack(conn);
    check(g_qenc_off > 1, "server-qpack-dynamic-encoder-stream");
    check(g_dyn_sections > 0, "server-qpack-dynamic-references");

    /* RESET_STREAM cancels an open extended-CONNECT tunnel/stream without
     * killing the QUIC connection or the next request. */
    {
        Extra proto[] = { { ":protocol", "websocket" } };
        SSL *rs = request_send(conn, "CONNECT", "/ws", proto, 1, NULL, 0, 0);
        SSL_STREAM_RESET_ARGS ra;
        int cancelled = 0, after_ok = 0;
        if (rs) {
            for (int i = 0; i < 100; i++) {
                unsigned char tmp[256];
                size_t n = 0;
                SSL_handle_events(conn);
                pump_incoming(conn);
                if (SSL_read_ex(rs, tmp, sizeof(tmp), &n) == 1) continue;
                usleep(1000);
            }
            memset(&ra, 0, sizeof(ra));
            ra.quic_error_code = 0x010c;
            cancelled = SSL_stream_reset(rs, &ra, sizeof(ra)) == 1;
            SSL_free(rs);
            usleep(20000);
        }
        {
            SSL *ar = request_start(conn, "GET", "/index.html", NULL, 0, NULL, 0);
            after_ok = ar && request_finish(conn, ar, &r) == 0 &&
                       r.status == 200 && r.blen == sizeof(INDEX_BODY) - 1;
            if (ar) SSL_free(ar);
            resp_free(&r);
        }
        check(cancelled && after_ok, "reset-stream-cancel");
    }

    /* Client-initiated QUIC key update: update send keys and verify the
     * connection continues serving requests. */
    {
        int ku_ok = 0, req_ok = 0;
        for (int i = 0; i < 2000 && !ku_ok; i++) {
            SSL_handle_events(conn);
            if (SSL_key_update(conn, SSL_KEY_UPDATE_NOT_REQUESTED) == 1) {
                ku_ok = 1;
                break;
            }
            ERR_clear_error();
            usleep(1000);
        }
        if (ku_ok) {
            SSL_handle_events(conn);
            SSL *kr = request_start(conn, "GET", "/index.html", NULL, 0, NULL, 0);
            int rfr = kr ? request_finish(conn, kr, &r) : -99;
            req_ok = kr && rfr == 0 && r.status == 200 &&
                     r.blen == sizeof(INDEX_BODY) - 1;
            if (kr) SSL_free(kr);
            resp_free(&r);
        }
        check(ku_ok && req_ok, "client-key-update");
    }

    /* Abuse: DATA frame before HEADERS on a request stream must make the
     * server close the connection (H3_FRAME_UNEXPECTED) without crashing. */
    {
        SSL *bad = SSL_new_stream(conn, 0);
        int closed = 0;
        if (bad) {
            const unsigned char badframe[] = { 0x00, 0x01, 'x' };
            if (write_all(bad, badframe, sizeof(badframe)) != 0 ||
                !SSL_stream_conclude(bad, 0))
                closed = 0;
            for (int i = 0; i < 4000 && !closed; i++) {
                unsigned char tmp[64];
                size_t nread = 0;
                int r = SSL_read_ex(bad, tmp, sizeof(tmp), &nread);
                if (r == 1) continue;
                int ec = SSL_get_error(bad, r);
                if (ec == SSL_ERROR_ZERO_RETURN) closed = 1;
                else if (ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE)
                    closed = 1;
                SSL_handle_events(conn);
                usleep(500);
            }
            SSL_free(bad);
        }
        check(closed, "malformed-data-before-headers-closes");
    }

    for (int i = 0; i < nins; i++) {
        SSL_free(ins[i].ssl);
        buffer_free(&ins[i].data);
    }
    qpack_decoder_destroy(&g_qdec);
    g_qdec_ready = 0;
    SSL_free(conn);
    SSL_CTX_free(ctx);
    BIO_ADDR_free(sa);
    if (failures) {
        fprintf(stderr, "%d HTTP/3 interop check(s) failed\n", failures);
        return 1;
    }
    return 0;
}
