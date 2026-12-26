/* libFuzzer / AFL++ persistent harness for Minnow parsers and gateway code.
 *
 * Build with `make fuzz-libfuzzer` (clang -fsanitize=fuzzer,address,undefined)
 * or `make fuzz-afl` (afl-clang-fast, falls back to plain clang if AFL++ is
 * not installed). Each input byte selects one parser; remaining bytes are the
 * input. No leaks: every allocation is freed on all exits. */
#include "gateway.h"
#include "hpack.h"
#include "http.h"
#include "http2.h"
#include "http3.h"
#include "qpack.h"
#include "quic.h"
#include "quic_recovery.h"
#include "util.h"

#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct { int calls; } DummyCtx;
static int dummy_send(void *a, uint64_t id, const uint8_t *d, size_t n,
                      int fin) {
    DummyCtx *c = (DummyCtx *)a;
    (void)id; (void)d; (void)n; (void)fin;
    if (c) c->calls++;
    return 0;
}
static int dummy_serve(void *a, const H3Request *req, H3Response *resp) {
    DummyCtx *c = (DummyCtx *)a;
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

static void target_http(const uint8_t *d, size_t n) {
    HttpRequest req;
    char path[512];
    Slice q;
    AcceptEncoding ae;
    char sf[64];
    size_t sfl = 0;
    http_decode_path((Slice){(const char *)d, n}, path, sizeof(path), &q);
    http_accept_encoding_parse((Slice){(const char *)d, n}, 1, &ae);
    http_parse_date((Slice){(const char *)d, n}, &(uint64_t){0});
    http_decode_available_dictionary((Slice){(const char *)d, n},
                                     (uint8_t[32]){0});
    http_parse_sf_string((Slice){(const char *)d, n}, sf, sizeof(sf), &sfl);
    if (http_parse(&req, (const char *)d, n, 8192, 65536) == 0) {
        HttpHeaderIter it;
        Slice nm, val;
        int guard = 0;
        http_header_iter_init(&req, (const char *)d, &it);
        while (http_header_next(&it, &nm, &val) && guard++ < 256)
            (void)nm; (void)val;
    }
}

static void target_hpack(const uint8_t *d, size_t n) {
    Hpack h;
    HHeader hdrs[32];
    size_t count = 0, pos = 0, v = 0;
    hpack_init(&h, n % 8193);
    hpack_set_max_table_size(&h, (n * 31) % 8193);
    if (n > 0) (void)hpack_decode_int(d, n, &pos, 1 + (n % 8), &v);
    {
        char *ds = NULL;
        size_t dl = 0;
        if (n > 1 && hpack_decode_str(d, n, &pos, &ds, &dl, 4096) == 0)
            free(ds);
    }
    if (hpack_decode(&h, d, n, hdrs, 32, &count, 65536) == 0) {
        hpack_validate_request(hdrs, count, (int)(n & 1));
        hpack_headers_free(hdrs, count);
    }
    hpack_destroy(&h);
}

static void target_http2(const uint8_t *d, size_t n) {
    struct H2Conn *h2 = http2_conn_create(64, 65536);
    size_t off = 0;
    int k;
    if (!h2) return;
    http2_preface_partial(d, n);
    for (k = 0; k < 8 && off < n; k++) {
        H2Frame f;
        size_t consumed = 0;
        if (http2_frame_parse(h2, d + off, n - off, &consumed, &f) == 1 &&
            consumed)
            off += consumed;
        else
            break;
    }
    http2_conn_destroy(h2);
}

static void target_qpack(const uint8_t *d, size_t n) {
    QpackDecoder dec;
    QpackEncoder enc;
    HHeader hdrs[16];
    size_t count = 0;
    qpack_decoder_init(&dec, n % 4097);
    qpack_encoder_init(&enc);
    qpack_decoder_feed_encoder(&dec, d, n);
    qpack_decoder_decode_section(&dec, d, n, hdrs, 16, &count, 8192, NULL);
    if (count) hpack_headers_free(hdrs, count);
    qpack_encoder_feed_decoder(&enc, d, n);
    qpack_static_find_name((const char *)d, n < 64 ? n : 64);
    qpack_static_find((const char *)d, n < 32 ? n : 32,
                      (const char *)d, n < 32 ? n : 32);
    qpack_encoder_destroy(&enc);
    qpack_decoder_destroy(&dec);
}

static void target_http3(const uint8_t *d, size_t n) {
    H3Frame f;
    H3Settings s;
    size_t consumed = 0;
    uint64_t v = 0;
    h3_frame_decode(d, n, &f, &consumed);
    h3_settings_parse(d, n, &s);
    h3_varint_decode(d, n, &v, &consumed);
    {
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
            h3_conn_on_stream(h3, 0, 0, d, n, (int)(n & 1));
            if (n) h3_conn_on_datagram(h3, d, n);
            h3_conn_destroy(h3);
        }
    }
}

static void target_quic(const uint8_t *d, size_t n) {
    QuicHeader h;
    QuicTransportParams tp;
    QuicFrame f;
    QuicCryptoStream cs;
    QuicStreamSet ss;
    uint8_t out[64];
    uint64_t v = 0;
    size_t consumed = 0;
    quic_varint_decode(d, n, &v, &consumed);
    if (n) quic_varint_encode(out, sizeof(out), v);
    quic_header_parse(d, n, (int)(n % 22), &h);
    quic_transport_params_decode(d, n, &tp);
    if (n && quic_frame_decode(d, n, &f, &consumed) == 0) (void)consumed;
    quic_crypto_init(&cs);
    if (n > 8) {
        quic_crypto_receive(&cs, v % 8000, d, n < 64 ? n : 64);
        quic_crypto_consume(&cs, out, sizeof(out));
    }
    quic_streams_init(&ss, 1, 1u << 20, 1u << 20, 1u << 16, 1u << 16);
    quic_streams_on_stream(&ss, (v & 1 ? 2 : 0) + 4 * (v % 30), v % 1000,
                           n < 100 ? n : 100, (int)(n & 1), &v);
}

static void target_recovery(const uint8_t *d, size_t n) {
    QuicRecovery r;
    QuicAckRange ranges[4];
    uint64_t now = 1000000;
    size_t i;
    quic_recovery_init(&r, NULL, 1200);
    for (i = 0; i + 1 < n && i < 64; i += 2) {
        unsigned op = d[i] % 4;
        unsigned space = d[i + 1] % 3;
        uint64_t pn = ((uint64_t)d[i] << 8) | d[i + 1];
        now += d[i] * 1000u;
        if (op == 0) {
            quic_recovery_on_packet_sent(&r, space, pn, now, 1200,
                                         (int)(d[i] & 1), (int)(d[i + 1] & 1),
                                         pn + 1);
        } else if (op == 1) {
            ranges[0].lo = ranges[0].hi = pn;
            quic_recovery_on_ack(&r, space, pn, 0, now, ranges, 1);
        } else if (op == 2) {
            quic_recovery_detect_lost(&r, now);
        } else {
            int sp = 0;
            uint64_t pt = quic_recovery_pto_time(&r, &sp);
            if (pt && pt <= now) quic_recovery_on_pto(&r, sp, now);
        }
        if (r.sent_count > 220) quic_recovery_discard_space(&r, space);
    }
}

static void target_gateway(const uint8_t *d, size_t n) {
    Site site;
    MfGateway gw;
    MfGatewayResult res;
    MfGatewayVars vars;
    Buffer req = {0}, resp = {0};
    char raw[1024], hdr[128];
    size_t len = n < 512 ? n : 512;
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
    site.rate_limits[0].scope = (unsigned)(n % 3);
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
    snprintf(site.resp_body_replace[0].match,
             sizeof(site.resp_body_replace[0].match), "hello");
    snprintf(site.resp_body_replace[0].replace,
             sizeof(site.resp_body_replace[0].replace), "HI");
    site.resp_body_replace_count = 1;
    mf_gateway_init(&gw);
    memcpy(raw, "GET / HTTP/1.1\r\n", 16);
    memcpy(raw + 16, d, len);
    memcpy(raw + 16 + len, "\r\n\r\n", 4);
    (void)mf_gateway_header_get(raw, 20 + len, "X-API-Key", hdr, sizeof(hdr));
    (void)mf_gateway_authenticate(&site, raw, 20 + len, &res);
    (void)mf_gateway_rate_limit(&gw, &site, 0, "127.0.0.1", res.api_key_id,
                                n * 1000ULL, &res);
    (void)mf_gateway_check_signature(&gw, &site, raw, 20 + len, "GET", 3, "/", 1,
                                     (const char *)d, len, 1700000000ULL,
                                     &res);
    memset(&vars, 0, sizeof(vars));
    vars.api_key_id = "client-a";
    vars.client_ip = "127.0.0.1";
    vars.request_id = "req";
    vars.method = "GET"; vars.method_len = 3;
    vars.path = "/"; vars.path_len = 1;
    (void)mf_gateway_build_request_headers(&site, raw, 20 + len, &vars, &req);
    buffer_free(&req);
    buffer_append(&resp, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                  strlen("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"));
    buffer_append(&resp, (const char *)d, len);
    (void)mf_gateway_filter_response(&site, &resp, &vars);
    buffer_free(&resp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0) return 0;
    switch (data[0] % 8) {
    case 0: target_http(data + 1, size - 1); break;
    case 1: target_hpack(data + 1, size - 1); break;
    case 2: target_http2(data + 1, size - 1); break;
    case 3: target_qpack(data + 1, size - 1); break;
    case 4: target_http3(data + 1, size - 1); break;
    case 5: target_quic(data + 1, size - 1); break;
    case 6: target_recovery(data + 1, size - 1); break;
    default: target_gateway(data + 1, size - 1); break;
    }
    return 0;
}


#ifdef MF_AFL_DRIVER
#include <unistd.h>
int main(void) {
    uint8_t buf[8192];
#ifdef __AFL_HAVE_MANUAL_CONTROL
    __AFL_INIT();
#endif
    while (__AFL_LOOP(1000)) {
        ssize_t n = read(0, buf, sizeof(buf));
        if (n <= 0) break;
        LLVMFuzzerTestOneInput(buf, (size_t)n);
    }
    return 0;
}
#endif
