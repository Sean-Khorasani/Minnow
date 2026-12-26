/* Deterministic fuzz-lite harness for Minnow's hand-rolled parsers.
 *
 * Runs random and seed-mutated inputs through HTTP/1, HPACK, HTTP/2, QPACK,
 * HTTP/3, QUIC and recovery codecs. Build with `make fuzz` (ASan/UBSan when
 * supported). Any crash, sanitizer report, hang or unbounded allocation fails
 * the run. Usage: ./test/fuzz_lite [iterations]
 */
#include "http.h"
#include "hpack.h"
#include "http2.h"
#include "http3.h"
#include "gateway.h"
#include "qpack.h"
#include "quic.h"
#include "quic_recovery.h"
#include "util.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}
static unsigned rndn(unsigned n) { return n ? (unsigned)(rnd64() % n) : 0; }

static volatile uint64_t sink;
static size_t max_len = 512;

static size_t gen_buf(uint8_t *buf, const uint8_t *seed, size_t seedlen) {
    size_t len = rndn((unsigned)max_len + 1);
    size_t mode = rndn(4);
    if (seed && seedlen && mode == 0) {
        /* mutate a seed */
        len = seedlen + rndn(9) - 4;
        if (len > max_len) len = max_len;
        memcpy(buf, seed, seedlen < len ? seedlen : len);
        if (len > seedlen) {
            size_t extra = len - seedlen;
            for (size_t i = 0; i < extra; i++) buf[seedlen + i] = (uint8_t)rnd64();
        }
        int flips = 1 + (int)rndn(6);
        for (int i = 0; i < flips && len; i++)
            buf[rndn((unsigned)len)] ^= (uint8_t)(1u << rndn(8));
        return len;
    }
    for (size_t i = 0; i < len; i++) {
        if (mode == 1 && rndn(3) == 0) buf[i] = (uint8_t)rndn(128);
        else buf[i] = (uint8_t)rnd64();
    }
    return len;
}

typedef struct {
    int calls;
} DummyCtx;

static int dummy_send(void *arg, uint64_t id, const uint8_t *d, size_t n,
                      int fin) {
    DummyCtx *c = (DummyCtx *)arg;
    (void)id; (void)d; (void)n; (void)fin;
    if (c) c->calls++;
    return 0;
}
static int dummy_serve(void *arg, const H3Request *req, H3Response *resp) {
    DummyCtx *c = (DummyCtx *)arg;
    (void)req;
    if (c) c->calls++;
    memset(resp, 0, sizeof(*resp));
    resp->status = 200;
    return 0;
}
static void dummy_wt_stream(void *a, uint64_t s, uint64_t id, int u,
                            const uint8_t *d, size_t n, int f) {
    (void)a; (void)s; (void)id; (void)u; (void)d; (void)n; (void)f;
}
static void dummy_wt_dgram(void *a, uint64_t s, const uint8_t *d, size_t n) {
    (void)a; (void)s; (void)d; (void)n;
}
static int dummy_send_dgram(void *a, const uint8_t *d, size_t n) {
    (void)a; (void)d; (void)n; return 0;
}

static void fuzz_http(int iters) {
    static const uint8_t seed[] =
        "GET /index.html?x=1 HTTP/1.1\r\nHost: alpha.local\r\n"
        "Accept-Encoding: gzip, br;q=0.5\r\nContent-Length: 3\r\n\r\nabc";
    for (int i = 0; i < iters; i++) {
        uint8_t buf[2048];
        size_t len = gen_buf(buf, seed, sizeof(seed) - 1);
        HttpRequest req;
        int r;
        char path[512];
        Slice q;
        AcceptEncoding ae;
        http_decode_path((Slice){ (const char *)buf, len }, path,
                         sizeof(path), &q);
        http_accept_encoding_parse((Slice){ (const char *)buf, len }, 1, &ae);
        http_parse_date((Slice){ (const char *)buf, len }, &(uint64_t){0});
        http_decode_available_dictionary((Slice){ (const char *)buf, len },
                                         (uint8_t[32]){0});
        char sf[64]; size_t sfl = 0;
        http_parse_sf_string((Slice){ (const char *)buf, len }, sf, sizeof(sf),
                             &sfl);
        r = http_parse(&req, (const char *)buf, len, 8192, 65536);
        if (r == 0) {
            HttpHeaderIter hit;
            Slice n, v;
            int guard = 0;
            http_header_iter_init(&req, (const char *)buf, &hit);
            while (http_header_next(&hit, &n, &v) && guard++ < 256)
                sink += n.n + v.n;
        } else {
            sink += (uint64_t)(r + 4);
        }
    }
    printf("FUZZ-PASS http1-parser (%d inputs)\n", iters);
}

static void fuzz_hpack(int iters) {
    for (int i = 0; i < iters; i++) {
        uint8_t buf[1024];
        size_t len = gen_buf(buf, NULL, 0);
        Hpack h;
        HHeader hdrs[32];
        size_t n = 0, pos = 0, v = 0;
        hpack_init(&h, rndn(8192));
        hpack_set_max_table_size(&h, rndn(8192));
        sink += (uint64_t)hpack_decode_int(buf, len, &pos, 1 + rndn(8), &v);
        {
            char *ds = NULL;
            size_t dl = 0;
            if (hpack_decode_str(buf, len, &pos, &ds, &dl, 4096) == 0)
                free(ds);
        }
        if (hpack_decode(&h, buf, len, hdrs, 32, &n, 65536) == 0) {
            hpack_validate_request(hdrs, n, rndn(2));
            hpack_headers_free(hdrs, n);
        }
        hpack_destroy(&h);
    }
    printf("FUZZ-PASS hpack (%d inputs)\n", iters);
}

static void fuzz_http2(int iters) {
    static const uint8_t seed[] = {
        0, 0, 4, 1, 0, 0, 0, 0, 3, 0x82, 0x86, 0x84, 0x41, 0x03
    };
    for (int i = 0; i < iters; i++) {
        uint8_t buf[1024];
        size_t len = gen_buf(buf, seed, sizeof(seed));
        struct H2Conn *h2 = http2_conn_create(64, 65536);
        if (!h2) { sink++; continue; }
        size_t off = 0;
        http2_preface_partial(buf, len);
        for (int k = 0; k < 8 && off < len; k++) {
            H2Frame f;
            size_t consumed = 0;
            int r = http2_frame_parse(h2, buf + off, len - off, &consumed, &f);
            if (r == 1 && consumed) off += consumed;
            else break;
        }
        http2_conn_destroy(h2);
    }
    printf("FUZZ-PASS http2-frame (%d inputs)\n", iters);
}

static void fuzz_qpack(int iters) {
    for (int i = 0; i < iters; i++) {
        uint8_t buf[1024];
        size_t len = gen_buf(buf, NULL, 0);
        QpackDecoder dec;
        QpackEncoder enc;
        HHeader hdrs[16];
        size_t n = 0;
        qpack_decoder_init(&dec, rndn(4096));
        qpack_encoder_init(&enc);
        qpack_decoder_feed_encoder(&dec, buf, len);
        qpack_decoder_decode_section(&dec, buf, len, hdrs, 16, &n, 8192, NULL);
        if (n) hpack_headers_free(hdrs, n);
        qpack_encoder_feed_decoder(&enc, buf, len);
        qpack_static_find_name((const char *)buf, len < 64 ? len : 64);
        qpack_static_find((const char *)buf, len < 32 ? len : 32,
                          (const char *)buf, len < 32 ? len : 32);
        qpack_encoder_destroy(&enc);
        qpack_decoder_destroy(&dec);
    }
    printf("FUZZ-PASS qpack (%d inputs)\n", iters);
}

static void fuzz_http3(int iters) {
    for (int i = 0; i < iters; i++) {
        uint8_t buf[1024];
        size_t len = gen_buf(buf, NULL, 0);
        H3Frame f;
        size_t consumed = 0;
        H3Settings s;
        h3_frame_decode(buf, len, &f, &consumed);
        h3_settings_parse(buf, len, &s);
        h3_varint_decode(buf, len, &(uint64_t){0}, &consumed);
        if (i % 4 == 0) {
            DummyCtx dc = {0};
            H3Callbacks cb;
            H3Conn *h3;
            memset(&cb, 0, sizeof(cb));
            cb.arg = &dc;
            cb.send_stream = dummy_send;
            cb.serve = dummy_serve;
            cb.wt_stream = dummy_wt_stream;
            cb.wt_datagram = dummy_wt_dgram;
            cb.send_datagram = dummy_send_dgram;
            h3 = h3_conn_new(&cb, NULL);
            if (h3) {
                h3_conn_start(h3);
                uint64_t id = (rndn(2) ? 2 : 0) + 4 * rndn(8);
                h3_conn_on_stream(h3, id, 0, buf, len, rndn(2));
                if (len) h3_conn_on_datagram(h3, buf, len);
                h3_conn_destroy(h3);
            }
        }
    }
    printf("FUZZ-PASS http3 (%d inputs)\n", iters);
}

static void fuzz_quic(int iters) {
    for (int i = 0; i < iters; i++) {
        uint8_t buf[1024];
        size_t len = gen_buf(buf, NULL, 0);
        QuicHeader h;
        QuicTransportParams tp;
        QuicFrame f;
        uint64_t v = 0;
        size_t consumed = 0;
        quic_varint_decode(buf, len, &v, &consumed);
        quic_varint_encode(buf[0] ? buf : buf, len, v);
        quic_header_parse(buf, len, rndn(21), &h);
        quic_transport_params_decode(buf, len, &tp);
        if (len && quic_frame_decode(buf, len, &f, &consumed) == 0)
            sink += consumed;
        {
            QuicCryptoStream cs;
            uint8_t out[64];
            quic_crypto_init(&cs);
            if (len > 8) {
                uint64_t off = rnd64() % 8000;
                quic_crypto_receive(&cs, off, buf, len < 64 ? len : 64);
                quic_crypto_consume(&cs, out, sizeof(out));
            }
        }
        {
            QuicStreamSet ss;
            uint64_t id = (rndn(2) ? 2 : 0) + 4 * rndn(30);
            quic_streams_init(&ss, 1, 1 << 20, 1 << 20, 1 << 16, 1 << 16);
            quic_streams_on_stream(&ss, id, rnd64() % 1000,
                                   len < 100 ? len : 100, rndn(2), &v);
        }
    }
    printf("FUZZ-PASS quic (%d inputs)\n", iters);
}

static void fuzz_recovery(int iters) {
    QuicRecovery r;
    QuicAckRange ranges[4];
    quic_recovery_init(&r, NULL, 1200);
    uint64_t now = 1000000;
    for (int i = 0; i < iters; i++) {
        int op = (int)rndn(5);
        int space = (int)rndn(3);
        now += rndn(5000);
        if (op == 0) {
            uint64_t pn = rnd64() % 10000, len = rndn(4),
                     sz = 1 + rndn(1400);
            quic_recovery_on_packet_sent(&r, space, pn, now, sz,
                                         (int)rndn(2), (int)rndn(2),
                                         rnd64());
            ranges[len].lo = pn; ranges[len].hi = pn;
        } else if (op == 1) {
            size_t nr = 1 + rndn(4);
            for (size_t k = 0; k < nr; k++) {
                uint64_t a = rnd64() % 10000, b = rnd64() % 10000;
                ranges[k].lo = a < b ? a : b;
                ranges[k].hi = a < b ? b : a;
            }
            quic_recovery_on_ack(&r, space, rnd64() % 10000, rndn(50000),
                                 now, ranges, nr);
        } else if (op == 2) {
            quic_recovery_detect_lost(&r, now);
        } else if (op == 3) {
            int sp = 0;
            uint64_t pt = quic_recovery_pto_time(&r, &sp);
            if (pt && pt <= now) quic_recovery_on_pto(&r, sp, now);
        } else {
            quic_recovery_can_send(&r, rndn(1200));
        }
        /* Keep sent table from filling during long fuzz runs. */
        if (r.sent_count > 220) quic_recovery_discard_space(&r, space);
    }
    printf("FUZZ-PASS quic-recovery (%d ops)\n", iters);
}

static void fuzz_gateway(int iters) {
    static const uint8_t seed[] =
        "POST /api/v1?x=1 HTTP/1.1\r\nHost: a\r\n"
        "X-API-Key: secret-one\r\nX-MF-Key-Id: signer1\r\n"
        "X-MF-Timestamp: 1700000000\r\n"
        "X-MF-Signature: v1=0000000000000000000000000000000000000000000000000000000000000000\r\n"
        "Content-Length: 4\r\n\r\nbody";
    MfGateway gw;
    mf_gateway_init(&gw);
    for (int i = 0; i < iters; i++) {
        uint8_t buf[2048];
        size_t len = gen_buf(buf, seed, sizeof(seed) - 1);
        Site site;
        MfGatewayResult res;
        MfGatewayVars vars;
        char hdrval[256];
        memset(&site, 0, sizeof(site));
        site.api_auth = 1;
        snprintf(site.api_key_header, sizeof(site.api_key_header), "X-API-Key");
        snprintf(site.api_keys[0].id, sizeof(site.api_keys[0].id), "client-a");
        snprintf(site.api_keys[0].secret, sizeof(site.api_keys[0].secret),
                 "secret-one");
        site.api_key_count = 1;
        site.rate_limit_count = 1;
        site.rate_limits[0].limit = 2;
        site.rate_limits[0].window = 60;
        site.rate_limits[0].scope = (unsigned)rndn(3);
        site.request_signing = 1;
        site.signing_max_skew = 300;
        snprintf(site.signing_keys[0].id, sizeof(site.signing_keys[0].id),
                 "signer1");
        snprintf(site.signing_keys[0].secret,
                 sizeof(site.signing_keys[0].secret), "sign-secret");
        site.signing_key_count = 1;
        snprintf(site.req_header_set[0].name,
                 sizeof(site.req_header_set[0].name), "X-GW-Key");
        snprintf(site.req_header_set[0].value,
                 sizeof(site.req_header_set[0].value), "$api_key_id");
        site.req_header_set_count = 1;
        snprintf(site.req_header_remove[0],
                 sizeof(site.req_header_remove[0]), "X-API-Key");
        site.req_header_remove_count = 1;
        snprintf(site.resp_header_set[0].name,
                 sizeof(site.resp_header_set[0].name), "X-GW-Id");
        snprintf(site.resp_header_set[0].value,
                 sizeof(site.resp_header_set[0].value), "$api_key_id");
        site.resp_header_set_count = 1;
        snprintf(site.resp_body_replace[0].match,
                 sizeof(site.resp_body_replace[0].match), "hello");
        snprintf(site.resp_body_replace[0].replace,
                 sizeof(site.resp_body_replace[0].replace), "HI");
        site.resp_body_replace_count = 1;
        memset(&res, 0, sizeof(res));
        sink += (uint64_t)(mf_gateway_header_get((const char *)buf, len,
                                                 "X-API-Key", hdrval,
                                                 sizeof(hdrval)) + 1);
        sink += (uint64_t)mf_gateway_authenticate(&site, (const char *)buf,
                                                  len, &res);
        sink += (uint64_t)mf_gateway_rate_limit(&gw, &site, 0, "127.0.0.1",
                                                res.api_key_id, rnd64(),
                                                &res);
        sink += (uint64_t)mf_gateway_check_signature(
            &gw, &site, (const char *)buf, len, "POST", 4, "/api/v1?x=1", 10,
            "body", 4, 1700000000ULL + rndn(600), &res);
        memset(&vars, 0, sizeof(vars));
        vars.api_key_id = "client-a";
        vars.client_ip = "127.0.0.1";
        vars.request_id = "req";
        vars.method = "POST"; vars.method_len = 4;
        vars.path = "/api/v1"; vars.path_len = 7;
        {
            Buffer out = {0};
            if (mf_gateway_build_request_headers(&site, (const char *)buf,
                                                 len, &vars, &out) == 0)
                sink += (uint64_t)out.len;
            buffer_free(&out);
        }
        {
            Buffer resp = {0};
            buffer_append(&resp, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 42);
            if (len > 4)
                buffer_append(&resp, (const char *)buf, len < 256 ? len : 256);
            sink += (uint64_t)mf_gateway_filter_response(&site, &resp, &vars);
            buffer_free(&resp);
        }
        (void)rnd64();
    }
    printf("FUZZ-PASS gateway (%d inputs)\n", iters);
}

int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 2000;
    if (iters < 1) iters = 1;
    if (iters > 100000) iters = 100000;
    fuzz_http(iters);
    fuzz_hpack(iters);
    fuzz_http2(iters);
    fuzz_qpack(iters);
    fuzz_http3(iters);
    fuzz_quic(iters);
    fuzz_recovery(iters);
    fuzz_gateway(iters);
    printf("FUZZ-OK sink=%llu\n", (unsigned long long)sink);
    return 0;
}
