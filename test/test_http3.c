/* Unit tests for HTTP/3 (RFC 9114) framing, SETTINGS, stream state machine,
 * QPACK integration, reassembly and error handling via callback harness. */
#include "http3.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *name) {
    if (cond) printf("UNIT-PASS %s\n", name);
    else { printf("UNIT-FAIL %s\n", name); failures++; }
}

typedef struct {
    uint64_t id;
    Buffer data;
    int fin;
} SentChunk;

typedef struct {
    SentChunk sent[64];
    size_t nsent;
    int serve_calls;
    int send_fail;
    char method[16];
    char path[256];
    char authority[128];
    unsigned char body[4096];
    size_t body_len;
    int resp_status;
    int echo_body;
    const char *resp_body;
    /* WebTransport / HTTP Datagram captures */
    int wt_calls;
    int wt_fin_seen;
    int wt_is_uni;
    uint64_t wt_session;
    uint64_t wt_stream;
    unsigned char wt_data[256];
    size_t wt_len;
    int dg_calls;
    uint64_t dg_session;
    unsigned char dg_data[256];
    size_t dg_len;
    unsigned char out_dg[256];
    size_t out_dg_len;
    int is_connect;
    char protocol[32];
    int defer_serve;
    int connect_calls;
    int connect_fin;
    unsigned char connect_buf[64];
    size_t connect_len;
    char req_trailer[32];
    char req_trailer_val[32];
} TestCtx;

static void ctx_free(TestCtx *ctx) {
    size_t i;
    for (i = 0; i < ctx->nsent; i++) buffer_free(&ctx->sent[i].data);
    ctx->nsent = 0;
}

static int test_send(void *arg, uint64_t id, const uint8_t *data, size_t len,
                     int fin) {
    TestCtx *ctx = (TestCtx *)arg;
    SentChunk *c;
    if (ctx->send_fail) return -1;
    if (ctx->nsent >= sizeof(ctx->sent) / sizeof(ctx->sent[0])) return -1;
    c = &ctx->sent[ctx->nsent++];
    memset(c, 0, sizeof(*c));
    c->id = id;
    c->fin = fin;
    if (len && buffer_append(&c->data, data, len) != 0) return -1;
    return 0;
}

static char *dupstr(const char *s, size_t n) {
    char *p = malloc(n + 1);
    if (!p) return NULL;
    if (n) memcpy(p, s, n);
    p[n] = 0;
    return p;
}

static void test_wt_stream_cb(void *arg, uint64_t session_id,
                              uint64_t stream_id, int is_uni,
                              const uint8_t *data, size_t len, int fin) {
    TestCtx *ctx = (TestCtx *)arg;
    ctx->wt_calls++;
    ctx->wt_session = session_id;
    ctx->wt_stream = stream_id;
    ctx->wt_is_uni = is_uni;
    if (len) {
        size_t room = sizeof(ctx->wt_data) - ctx->wt_len;
        if (len > room) len = room;
        memcpy(ctx->wt_data + ctx->wt_len, data, len);
        ctx->wt_len += len;
    }
    if (fin) ctx->wt_fin_seen = 1;
}

static void test_wt_datagram_cb(void *arg, uint64_t session_id,
                                const uint8_t *data, size_t len) {
    TestCtx *ctx = (TestCtx *)arg;
    ctx->dg_calls++;
    ctx->dg_session = session_id;
    if (len > sizeof(ctx->dg_data)) len = sizeof(ctx->dg_data);
    if (len) memcpy(ctx->dg_data, data, len);
    ctx->dg_len = len;
}

static int test_send_datagram_cb(void *arg, const uint8_t *data, size_t len) {
    TestCtx *ctx = (TestCtx *)arg;
    if (ctx->send_fail || len > sizeof(ctx->out_dg)) return -1;
    if (len) memcpy(ctx->out_dg, data, len);
    ctx->out_dg_len = len;
    return 0;
}

static void test_connect_data_cb(void *arg, uint64_t stream_id,
                                 const uint8_t *data, size_t len, int fin) {
    TestCtx *ctx = (TestCtx *)arg;
    (void)stream_id;
    ctx->connect_calls++;
    if (fin) ctx->connect_fin = 1;
    if (len && ctx->connect_len + len <= sizeof(ctx->connect_buf)) {
        memcpy(ctx->connect_buf + ctx->connect_len, data, len);
        ctx->connect_len += len;
    }
}

static int test_serve(void *arg, const H3Request *req, H3Response *resp) {
    TestCtx *ctx = (TestCtx *)arg;
    const char *body = "hello";
    size_t blen = 5;
    const char *ct = "text/plain";
    ctx->serve_calls++;
    memcpy(ctx->method, req->method ? req->method : "",
           req->method_len < sizeof(ctx->method) - 1 ? req->method_len
                                                     : sizeof(ctx->method) - 1);
    memcpy(ctx->path, req->path ? req->path : "",
           req->path_len < sizeof(ctx->path) - 1 ? req->path_len
                                                 : sizeof(ctx->path) - 1);
    memcpy(ctx->authority, req->authority ? req->authority : "",
           req->authority_len < sizeof(ctx->authority) - 1
               ? req->authority_len : sizeof(ctx->authority) - 1);
    ctx->body_len = req->body_len < sizeof(ctx->body) ? req->body_len
                                                      : sizeof(ctx->body);
    if (ctx->body_len) memcpy(ctx->body, req->body, ctx->body_len);
    ctx->is_connect = req->is_connect;
    if (req->trailer_count && req->trailers && req->trailers[0].name) {
        size_t nl = req->trailers[0].name_len < sizeof(ctx->req_trailer) - 1
                        ? req->trailers[0].name_len : sizeof(ctx->req_trailer) - 1;
        size_t vl = req->trailers[0].value_len < sizeof(ctx->req_trailer_val) - 1
                        ? req->trailers[0].value_len : sizeof(ctx->req_trailer_val) - 1;
        memcpy(ctx->req_trailer, req->trailers[0].name, nl);
        ctx->req_trailer[nl] = 0;
        memcpy(ctx->req_trailer_val, req->trailers[0].value, vl);
        ctx->req_trailer_val[vl] = 0;
    }
    if (ctx->defer_serve && !req->is_connect) {
        resp->status = 0;
        resp->body = NULL;
        return H3_SERVE_DEFERRED;
    }
    ctx->protocol[0] = 0;
    if (req->protocol && req->protocol_len < sizeof(ctx->protocol)) {
        memcpy(ctx->protocol, req->protocol, req->protocol_len);
        ctx->protocol[req->protocol_len] = 0;
    }
    if (req->is_connect) {
        resp->status = ctx->resp_status ? ctx->resp_status : 200;
        return 0;
    }
    resp->status = ctx->resp_status ? ctx->resp_status : 200;
    resp->headers = calloc(1, sizeof(HHeader));
    if (!resp->headers) return -1;
    resp->headers[0].name = dupstr("content-type", 12);
    resp->headers[0].name_len = 12;
    resp->headers[0].value = dupstr(ct, strlen(ct));
    resp->headers[0].value_len = strlen(ct);
    resp->header_count = 1;
    if (ctx->echo_body) {
        body = (const char *)req->body;
        blen = req->body_len;
    } else if (ctx->resp_body) {
        body = ctx->resp_body;
        blen = strlen(body);
    }
    resp->body = blen ? malloc(blen) : NULL;
    if (blen && !resp->body) return -1;
    if (blen) memcpy(resp->body, body, blen);
    resp->body_len = blen;
    return 0;
}

static H3Conn *make_conn(TestCtx *ctx, H3Settings *local) {
    H3Callbacks cb;
    memset(ctx, 0, sizeof(*ctx));
    memset(&cb, 0, sizeof(cb));
    cb.arg = ctx;
    cb.send_stream = test_send;
    cb.serve = test_serve;
    cb.connect_data = test_connect_data_cb;
    cb.wt_stream = test_wt_stream_cb;
    cb.wt_datagram = test_wt_datagram_cb;
    cb.send_datagram = test_send_datagram_cb;
    return h3_conn_new(&cb, local);
}

static int find_sent(TestCtx *ctx, uint64_t id, int idx, SentChunk **out) {
    size_t i;
    int seen = 0;
    for (i = 0; i < ctx->nsent; i++) {
        if (ctx->sent[i].id == id) {
            if (seen == idx) { *out = &ctx->sent[i]; return 1; }
            seen++;
        }
    }
    return 0;
}

static void test_varint_frame_codec(void) {
    int ok = 1;
    struct { uint64_t v; size_t n; uint8_t b[8]; } cases[] = {
        {0, 1, {0x00}},
        {63, 1, {0x3f}},
        {64, 2, {0x40, 0x40}},
        {16383, 2, {0x7f, 0xff}},
        {16384, 4, {0x80, 0x00, 0x40, 0x00}},
        {1073741823ULL, 4, {0xbf, 0xff, 0xff, 0xff}},
        {1073741824ULL, 8, {0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00}},
        {((uint64_t)1 << 62) - 1, 8, {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff}},
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t b[8];
        uint64_t v = 0;
        size_t consumed = 0;
        if (h3_varint_len(cases[i].v) != cases[i].n) ok = 0;
        if (h3_varint_encode(b, sizeof(b), cases[i].v) != (int)cases[i].n) ok = 0;
        if (memcmp(b, cases[i].b, cases[i].n) != 0) ok = 0;
        if (h3_varint_decode(cases[i].b, cases[i].n, &v, &consumed) != 0 ||
            v != cases[i].v || consumed != cases[i].n) ok = 0;
    }
    /* Truncated varints need more data. */
    {
        uint8_t t[2] = { 0x40 };
        uint64_t v; size_t c;
        if (h3_varint_decode(t, 1, &v, &c) != 1) ok = 0;
        t[0] = 0x80; t[1] = 0x00;
        if (h3_varint_decode(t, 2, &v, &c) != 1) ok = 0;
        if (h3_varint_encode((uint8_t[8]){0}, 1, 64) != -1) ok = 0;
        if (h3_varint_len(((uint64_t)1 << 62)) != 0) ok = 0;
    }
    /* Frame roundtrip + incomplete. */
    {
        Buffer out = {0};
        uint8_t payload[] = { 1, 2, 3, 4, 5 };
        H3Frame f;
        size_t consumed = 0;
        if (h3_frame_encode(&out, 0x21, payload, sizeof(payload)) != 0) ok = 0;
        if (h3_frame_decode((const uint8_t *)out.data, out.len, &f,
                            &consumed) != 0) ok = 0;
        if (f.type != 0x21 || f.payload_len != 5 ||
            memcmp(f.payload, payload, 5) != 0 ||
            consumed != out.len) ok = 0;
        if (h3_frame_decode((const uint8_t *)out.data, out.len - 1, &f,
                            &consumed) != 1) ok = 0;
        buffer_free(&out);
    }
    check(ok, "http3-varint-frame-codec");
}

static void test_settings_codec(void) {
    int ok = 1;
    H3Settings s, p;
    Buffer out = {0};
    H3Frame f;
    size_t consumed = 0;
    uint64_t rc;
    h3_settings_defaults(&s);
    s.qpack_max_table_capacity = 0;
    s.qpack_blocked_streams = 0;
    s.max_field_section_size = 65536;
    s.has_max_field_section_size = 1;
    s.enable_connect_protocol = 1;
    s.h3_datagram = 1;
    s.enable_webtransport = 1;
    s.wt_initial_max_streams_uni = 16;
    s.wt_initial_max_streams_bidi = 16;
    s.wt_initial_max_data = 1048576;
    if (h3_settings_encode_frame(&out, &s) != 0) ok = 0;
    if (h3_frame_decode((const uint8_t *)out.data, out.len, &f,
                        &consumed) != 0 || f.type != H3_FRAME_SETTINGS)
        ok = 0;
    rc = h3_settings_parse(f.payload, f.payload_len, &p);
    if (rc != 0 || p.max_field_section_size != 65536 ||
        !p.has_max_field_section_size || p.qpack_max_table_capacity != 0 ||
        p.enable_connect_protocol != 1 || p.h3_datagram != 1 ||
        p.enable_webtransport != 1 || p.wt_initial_max_streams_uni != 16 ||
        p.wt_initial_max_streams_bidi != 16 ||
        p.wt_initial_max_data != 1048576)
        ok = 0;
    buffer_free(&out);

    /* Unknown/reserved settings ignored; HTTP/2 reserved ids error; duplicate
     * ids error; malformed booleans error; truncated pair frame error. */
    {
        /* id 0x21 value 7 (unknown reserved) + id 0x06 value 1234 */
        uint8_t payload[] = { 0x21, 0x07, 0x06, 0x44, 0xd2 };
        rc = h3_settings_parse(payload, sizeof(payload), &p);
        if (rc != 0 || p.max_field_section_size != 1234 ||
            !p.has_max_field_section_size) ok = 0;
    }
    {
        uint8_t dup[] = { 0x06, 0x01, 0x06, 0x02 };
        if (h3_settings_parse(dup, sizeof(dup), &p) != H3_ERR_SETTINGS_ERROR)
            ok = 0;
    }
    {
        uint8_t h2res[] = { 0x02, 0x00 };
        if (h3_settings_parse(h2res, sizeof(h2res), &p) != H3_ERR_SETTINGS_ERROR)
            ok = 0;
    }
    {
        uint8_t badbool[] = { 0x08, 0x02 };
        if (h3_settings_parse(badbool, sizeof(badbool), &p) != H3_ERR_SETTINGS_ERROR)
            ok = 0;
        {
            uint8_t bad_dg[] = { 0x33, 0x02 };
            if (h3_settings_parse(bad_dg, sizeof(bad_dg), &p) !=
                H3_ERR_SETTINGS_ERROR) ok = 0;
        }
    }
    {
        uint8_t trunc[] = { 0x06, 0x40 };
        if (h3_settings_parse(trunc, sizeof(trunc), &p) != H3_ERR_FRAME_ERROR)
            ok = 0;
    }
    check(ok, "http3-settings-codec");
}

static void test_start_control_streams(void) {
    TestCtx ctx;
    H3Settings local;
    H3Conn *h3;
    SentChunk *ctrl, *enc, *dec;
    H3Frame f;
    size_t consumed = 0, pos = 0;
    H3Settings parsed;
    int ok = 1;
    memset(&local, 0, sizeof(local));
    local.max_field_section_size = 65536;
    local.has_max_field_section_size = 1;
    h3 = make_conn(&ctx, &local);
    if (!h3) ok = 0;
    if (h3_conn_start(h3) != 0) ok = 0;
    if (ctx.nsent != 3) ok = 0;
    if (!find_sent(&ctx, 3, 0, &ctrl) || !find_sent(&ctx, 7, 0, &enc) ||
        !find_sent(&ctx, 11, 0, &dec)) ok = 0;
    if (ok) {
        if (ctrl->fin || enc->fin || dec->fin) ok = 0;
        if (ctrl->data.len < 2 || (uint8_t)ctrl->data.data[0] != 0x00) ok = 0;
        if (h3_frame_decode((const uint8_t *)ctrl->data.data + 1,
                            ctrl->data.len - 1, &f, &consumed) != 0 ||
            f.type != H3_FRAME_SETTINGS || consumed != ctrl->data.len - 1)
            ok = 0;
        if (h3_settings_parse(f.payload, f.payload_len, &parsed) != 0 ||
            !parsed.has_max_field_section_size ||
            parsed.max_field_section_size != 65536) ok = 0;
        if ((uint8_t)enc->data.data[0] != H3_STREAM_QPACK_ENCODER) ok = 0;
        if ((uint8_t)dec->data.data[0] != H3_STREAM_QPACK_DECODER) ok = 0;
        if (h3_conn_control_stream_id(h3) != 3 ||
            h3_conn_qpack_encoder_stream_id(h3) != 7 ||
            h3_conn_qpack_decoder_stream_id(h3) != 11) ok = 0;
    }
    /* Idempotent start. */
    if (h3_conn_start(h3) != 0 || ctx.nsent != 3) ok = 0;
    /* Accessors for local settings. */
    if (ok && h3_conn_local_settings(h3)->max_field_section_size != 65536)
        ok = 0;
    (void)pos;
    h3_conn_destroy(h3);
    ctx_free(&ctx);
    check(ok, "http3-start-control-streams");
}

static void feed_client_control(H3Conn *h3, const H3Settings *cs, int qpack_streams) {
    Buffer b = {0};
    uint8_t type = 0, qt = 0;
    if (buffer_append(&b, &type, 1) == 0)
        h3_settings_encode_frame(&b, cs);
    h3_conn_on_stream(h3, 2, 0, (const uint8_t *)b.data, b.len, 0);
    buffer_free(&b);
    if (qpack_streams) {
        qt = H3_STREAM_QPACK_ENCODER;
        h3_conn_on_stream(h3, 6, 0, &qt, 1, 0);
        qt = H3_STREAM_QPACK_DECODER;
        h3_conn_on_stream(h3, 10, 0, &qt, 1, 0);
    }
}

static int append_varint(Buffer *out, uint64_t v) {
    uint8_t b[8];
    int n = h3_varint_encode(b, sizeof(b), v);
    if (n < 0) return -1;
    return buffer_append(out, b, (size_t)n);
}

static int append_capsule_u64(Buffer *out, uint64_t type, uint64_t value) {
    Buffer v = {0};
    int r = 0;
    if (append_varint(&v, value) != 0 ||
        append_varint(out, type) != 0 ||
        append_varint(out, (uint64_t)v.len) != 0 ||
        (v.len && buffer_append(out, v.data, v.len)) != 0)
        r = -1;
    buffer_free(&v);
    return r;
}

static int build_request_block(const HpackField *fields, size_t n, Buffer *out) {
    QpackEncoder enc;
    Buffer sec = {0};
    int r;
    qpack_encoder_init(&enc);
    if (qpack_encode_section(&enc, &sec, fields, n, 1) != 0) {
        qpack_encoder_destroy(&enc);
        return -1;
    }
    qpack_encoder_destroy(&enc);
    r = h3_frame_encode(out, H3_FRAME_HEADERS, (const uint8_t *)sec.data,
                        sec.len);
    buffer_free(&sec);
    return r;
}

static int decode_response_stream(SentChunk *chunk, HHeader *out,
                                  size_t outcap, size_t *outcount,
                                  unsigned char *body, size_t bodycap,
                                  size_t *body_len) {
    QpackDecoder dec;
    const uint8_t *p = (const uint8_t *)chunk->data.data;
    size_t left = chunk->data.len, pos = 0, cnt = 0, blen = 0;
    int ok = 1, got_headers = 0;
    qpack_decoder_init(&dec, 0);
    while (pos < left) {
        H3Frame f;
        size_t consumed = 0;
        if (h3_frame_decode(p + pos, left - pos, &f, &consumed) != 0) {
            ok = 0; break;
        }
        if (f.type == H3_FRAME_HEADERS && !got_headers) {
            if (qpack_decoder_decode_section(&dec, f.payload, f.payload_len,
                                             out, outcap, &cnt, 65536, NULL) != 0)
                ok = 0;
            got_headers = 1;
        } else if (f.type == H3_FRAME_DATA) {
            if (blen + f.payload_len > bodycap) { ok = 0; break; }
            memcpy(body + blen, f.payload, f.payload_len);
            blen += f.payload_len;
        } else {
            ok = 0;
        }
        pos += consumed;
    }
    *outcount = cnt;
    *body_len = blen;
    qpack_decoder_destroy(&dec);
    return ok;
}

static void test_request_response_basic(void) {
    TestCtx ctx;
    H3Settings local, cs;
    H3Conn *h3;
    static const HpackField fields[] = {
        { ":method", 7, "GET", 3, 0 },
        { ":scheme", 7, "https", 5, 0 },
        { ":authority", 10, "alpha.local", 11, 0 },
        { ":path", 5, "/index.html", 11, 0 },
        { "user-agent", 10, "minnow-test", 11, 0 },
    };
    Buffer req = {0};
    SentChunk *chunk = NULL;
    HHeader rh[8];
    size_t n = 0, blen = 0;
    unsigned char body[64];
    int ok = 1, i, saw_status = 0;
    memset(&local, 0, sizeof(local));
    local.max_field_section_size = 65536;
    local.has_max_field_section_size = 1;
    h3 = make_conn(&ctx, &local);
    if (h3_conn_start(h3) != 0) ok = 0;
    h3_settings_defaults(&cs);
    cs.max_field_section_size = 32768;
    cs.has_max_field_section_size = 1;
    cs.qpack_max_table_capacity = 0;
    feed_client_control(h3, &cs, 1);
    if (!h3_conn_peer_settings_received(h3) ||
        h3_conn_peer_settings(h3)->max_field_section_size != 32768) ok = 0;
    if (build_request_block(fields, 5, &req) != 0) ok = 0;
    if (h3_conn_on_stream(h3, 0, 0, (const uint8_t *)req.data, req.len, 1) != 0)
        ok = 0;
    buffer_free(&req);
    if (ctx.serve_calls != 1 || strcmp(ctx.method, "GET") != 0 ||
        strcmp(ctx.path, "/index.html") != 0 ||
        strcmp(ctx.authority, "alpha.local") != 0 || ctx.body_len != 0) ok = 0;
    if (!find_sent(&ctx, 0, 0, &chunk) || !chunk->fin) {
        ok = 0;
    } else {
        if (!decode_response_stream(chunk, rh, 8, &n, body, sizeof(body), &blen))
            ok = 0;
        for (i = 0; i < (int)n; i++) {
            if (rh[i].name_len == 7 &&
                memcmp(rh[i].name, ":status", 7) == 0 &&
                rh[i].value_len == 3 && memcmp(rh[i].value, "200", 3) == 0)
                saw_status = 1;
        }
        if (!saw_status || blen != 5 || memcmp(body, "hello", 5) != 0)
            ok = 0;
        hpack_headers_free(rh, n);
    }
    check(ok, "http3-request-response-basic");
    h3_conn_destroy(h3);
    ctx_free(&ctx);
}

static void test_request_out_of_order(void) {
    TestCtx ctx;
    H3Settings local;
    H3Conn *h3;
    static const HpackField fields[] = {
        { ":method", 7, "GET", 3, 0 },
        { ":scheme", 7, "https", 5, 0 },
        { ":authority", 10, "alpha.local", 11, 0 },
        { ":path", 5, "/ooo", 4, 0 },
    };
    Buffer req = {0};
    size_t total, a, b;
    int ok = 1;
    memset(&local, 0, sizeof(local));
    h3 = make_conn(&ctx, &local);
    if (h3_conn_start(h3) != 0) ok = 0;
    feed_client_control(h3, (H3Settings *)&(H3Settings){0}, 0);
    if (build_request_block(fields, 4, &req) != 0) ok = 0;
    total = req.len;
    if (total < 8) ok = 0;
    a = total / 3;
    b = 2 * total / 3;
    /* Send tail first with FIN, then middle, then head. */
    if (h3_conn_on_stream(h3, 0, b, (const uint8_t *)req.data + b,
                          total - b, 1) != 0) ok = 0;
    if (ctx.serve_calls != 0) ok = 0;
    if (h3_conn_on_stream(h3, 0, a, (const uint8_t *)req.data + a,
                          b - a, 0) != 0) ok = 0;
    if (ctx.serve_calls != 0) ok = 0;
    if (h3_conn_on_stream(h3, 0, 0, (const uint8_t *)req.data, a, 0) != 0)
        ok = 0;
    if (ctx.serve_calls != 1 || strcmp(ctx.path, "/ooo") != 0) ok = 0;
    buffer_free(&req);
    check(ok, "http3-request-out-of-order-reassembly");
    h3_conn_destroy(h3);
    ctx_free(&ctx);
}

static uint64_t feed_simple(H3Conn *h3, uint64_t id, Buffer *b, int fin) {
    return h3_conn_on_stream(h3, id, 0, (const uint8_t *)b->data, b->len, fin);
}

static void test_control_stream_errors(void) {
    int ok = 1;
    /* Missing SETTINGS: first control frame is GOAWAY. */
    {
        TestCtx ctx;
        H3Conn *h3 = make_conn(&ctx, NULL);
        Buffer b = {0}; uint8_t type = 0x00, payload[1] = { 0x00 };
        buffer_append(&b, &type, 1);
        h3_frame_encode(&b, H3_FRAME_GOAWAY, payload, 1);
        if (feed_simple(h3, 2, &b, 0) != H3_ERR_MISSING_SETTINGS) ok = 0;
        if (h3_conn_error(h3) != H3_ERR_MISSING_SETTINGS) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Second SETTINGS frame -> FRAME_UNEXPECTED. */
    {
        TestCtx ctx;
        H3Conn *h3 = make_conn(&ctx, NULL);
        Buffer b = {0}; uint8_t type = 0x00;
        buffer_append(&b, &type, 1);
        h3_settings_encode_frame(&b, &(H3Settings){0});
        h3_settings_encode_frame(&b, &(H3Settings){0});
        if (feed_simple(h3, 2, &b, 0) != H3_ERR_FRAME_UNEXPECTED) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Duplicate control stream -> STREAM_CREATION_ERROR. */
    {
        TestCtx ctx;
        H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_CONTROL;
        if (h3_conn_on_stream(h3, 2, 0, &t, 1, 0) != 0) ok = 0;
        if (h3_conn_on_stream(h3, 6, 0, &t, 1, 0) !=
            H3_ERR_STREAM_CREATION_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Client push stream -> STREAM_CREATION_ERROR. */
    {
        TestCtx ctx;
        H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_PUSH;
        if (h3_conn_on_stream(h3, 2, 0, &t, 1, 0) !=
            H3_ERR_STREAM_CREATION_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Closing control/QPACK critical streams -> CLOSED_CRITICAL_STREAM. */
    {
        TestCtx ctx;
        H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t buf[64];
        Buffer b = {0};
        uint8_t t = H3_STREAM_CONTROL;
        buffer_append(&b, &t, 1);
        h3_settings_encode_frame(&b, &(H3Settings){0});
        memcpy(buf, b.data, b.len);
        if (h3_conn_on_stream(h3, 2, 0, buf, b.len, 1) !=
            H3_ERR_CLOSED_CRITICAL_STREAM) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* DATA on control stream after SETTINGS -> FRAME_UNEXPECTED. */
    {
        TestCtx ctx;
        H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_CONTROL;
        Buffer b = {0};
        buffer_append(&b, &t, 1);
        h3_settings_encode_frame(&b, &(H3Settings){0});
        h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)"x", 1);
        if (h3_conn_on_stream(h3, 2, 0, (const uint8_t *)b.data, b.len, 0) !=
            H3_ERR_FRAME_UNEXPECTED) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Unknown/reserved extension frames on control ignored. */
    {
        TestCtx ctx;
        H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_CONTROL;
        Buffer b = {0};
        buffer_append(&b, &t, 1);
        h3_settings_encode_frame(&b, &(H3Settings){0});
        h3_frame_encode(&b, 0x21, (const uint8_t *)"abc", 3);
        h3_frame_encode(&b, 0x1234, NULL, 0);
        if (h3_conn_on_stream(h3, 2, 0, (const uint8_t *)b.data, b.len, 0) != 0)
            ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* HTTP/2 reserved frame type 0x02 on control -> FRAME_UNEXPECTED. */
    {
        TestCtx ctx;
        H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_CONTROL;
        Buffer b = {0};
        buffer_append(&b, &t, 1);
        h3_settings_encode_frame(&b, &(H3Settings){0});
        h3_frame_encode(&b, 0x02, NULL, 0);
        if (h3_conn_on_stream(h3, 2, 0, (const uint8_t *)b.data, b.len, 0) !=
            H3_ERR_FRAME_UNEXPECTED) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    check(ok, "http3-control-stream-errors");
}

static void test_request_errors(void) {
    int ok = 1;
    /* DATA before HEADERS -> FRAME_UNEXPECTED. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        Buffer b = {0};
        h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)"x", 1);
        if (feed_simple(h3, 0, &b, 1) != H3_ERR_FRAME_UNEXPECTED) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Empty request stream FIN -> REQUEST_INCOMPLETE. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        if (h3_conn_on_stream(h3, 0, 0, NULL, 0, 1) !=
            H3_ERR_REQUEST_INCOMPLETE) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Missing :path -> MESSAGE_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        static const HpackField f[] = {
            { ":method", 7, "GET", 3, 0 },
            { ":scheme", 7, "https", 5, 0 },
            { ":authority", 10, "alpha.local", 11, 0 },
        };
        Buffer b = {0};
        build_request_block(f, 3, &b);
        if (feed_simple(h3, 0, &b, 1) != H3_ERR_MESSAGE_ERROR) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Uppercase regular field -> MESSAGE_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        static const HpackField f[] = {
            { ":method", 7, "GET", 3, 0 },
            { ":scheme", 7, "https", 5, 0 },
            { ":authority", 10, "alpha.local", 11, 0 },
            { ":path", 5, "/", 1, 0 },
            { "User-Agent", 10, "x", 1, 0 },
        };
        Buffer b = {0};
        build_request_block(f, 5, &b);
        if (feed_simple(h3, 0, &b, 1) != H3_ERR_MESSAGE_ERROR) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Content-Length mismatch -> MESSAGE_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        static const HpackField f[] = {
            { ":method", 7, "POST", 4, 0 },
            { ":scheme", 7, "https", 5, 0 },
            { ":authority", 10, "alpha.local", 11, 0 },
            { ":path", 5, "/submit", 7, 0 },
            { "content-length", 14, "5", 1, 0 },
        };
        Buffer b = {0};
        build_request_block(f, 5, &b);
        h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)"abc", 3);
        if (feed_simple(h3, 0, &b, 1) != H3_ERR_MESSAGE_ERROR) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Truncated frame at FIN -> FRAME_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t bad[] = { 0x01, 0x05, 0x00, 0x01 };
        if (h3_conn_on_stream(h3, 0, 0, bad, sizeof(bad), 1) !=
            H3_ERR_FRAME_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* DATA after trailer HEADERS -> FRAME_UNEXPECTED. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        static const HpackField f[] = {
            { ":method", 7, "GET", 3, 0 },
            { ":scheme", 7, "https", 5, 0 },
            { ":authority", 10, "alpha.local", 11, 0 },
            { ":path", 5, "/", 1, 0 },
        };
        static const HpackField tr[] = { { "x-tr", 4, "1", 1, 0 } };
        Buffer b = {0};
        QpackEncoder enc; Buffer sec = {0};
        build_request_block(f, 4, &b);
        qpack_encoder_init(&enc);
        qpack_encode_section(&enc, &sec, tr, 1, 0);
        qpack_encoder_destroy(&enc);
        h3_frame_encode(&b, H3_FRAME_HEADERS, (const uint8_t *)sec.data, sec.len);
        buffer_free(&sec);
        h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)"x", 1);
        if (feed_simple(h3, 0, &b, 1) != H3_ERR_FRAME_UNEXPECTED) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* SETTINGS frame on request stream -> FRAME_UNEXPECTED. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        Buffer b = {0};
        h3_settings_encode_frame(&b, &(H3Settings){0});
        if (feed_simple(h3, 0, &b, 1) != H3_ERR_FRAME_UNEXPECTED) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    check(ok, "http3-request-error-paths");
}

static void test_request_body_trailers_and_unknown(void) {
    TestCtx ctx;
    H3Conn *h3;
    static const HpackField f[] = {
        { ":method", 7, "POST", 4, 0 },
        { ":scheme", 7, "https", 5, 0 },
        { ":authority", 10, "alpha.local", 11, 0 },
        { ":path", 5, "/upload", 7, 0 },
        { "content-length", 14, "5", 1, 0 },
    };
    static const HpackField tr[] = {
        { "x-trailer", 9, "done", 4, 0 },
    };
    Buffer b = {0};
    int ok = 1;
    h3 = make_conn(&ctx, NULL);
    ctx.echo_body = 1;
    if (build_request_block(f, 5, &b) != 0) ok = 0;
    h3_frame_encode(&b, 0x21, (const uint8_t *)"pad", 3); /* ignored reserved */
    h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)"abc", 3);
    h3_frame_encode(&b, 0x1234, NULL, 0); /* unknown ignored */
    h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)"de", 2);
    {
        QpackEncoder enc;
        Buffer sec = {0};
        qpack_encoder_init(&enc);
        if (qpack_encode_section(&enc, &sec, tr, 1, 0) != 0) ok = 0;
        qpack_encoder_destroy(&enc);
        if (h3_frame_encode(&b, H3_FRAME_HEADERS, (const uint8_t *)sec.data,
                            sec.len) != 0) ok = 0;
        buffer_free(&sec);
    }
    if (feed_simple(h3, 0, &b, 1) != 0) ok = 0;
    buffer_free(&b);
    if (ctx.serve_calls != 1 || ctx.body_len != 5 ||
        memcmp(ctx.body, "abcde", 5) != 0) ok = 0;
    /* Echo response body is the request body. */
    {
        SentChunk *chunk;
        HHeader rh[8]; size_t n = 0, blen = 0; unsigned char body[64];
        if (!find_sent(&ctx, 0, 0, &chunk) ||
            !decode_response_stream(chunk, rh, 8, &n, body, sizeof(body),
                                    &blen) ||
            blen != 5 || memcmp(body, "abcde", 5) != 0) ok = 0;
        if (n) hpack_headers_free(rh, n);
    }
    check(ok, "http3-request-body-trailers-unknown-frames");
    h3_conn_destroy(h3); ctx_free(&ctx);
}

static void test_qpack_stream_errors(void) {
    int ok = 1;
    /* Encoder stream Set Capacity 1 while local max table capacity is 0. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_QPACK_ENCODER;
        uint8_t bad = 0x21; /* Set Capacity = 1 */
        if (h3_conn_on_stream(h3, 2, 0, &t, 1, 0) != 0) ok = 0;
        if (h3_conn_on_stream(h3, 2, 1, &bad, 1, 0) !=
            H3_ERR_QPACK_ENCODER_STREAM_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Decoder stream Insert Count Increment 0 invalid. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_QPACK_DECODER;
        uint8_t bad = 0x00;
        if (h3_conn_on_stream(h3, 2, 0, &t, 1, 0) != 0) ok = 0;
        if (h3_conn_on_stream(h3, 2, 1, &bad, 1, 0) !=
            H3_ERR_QPACK_DECODER_STREAM_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* QPACK decompression failure on request HEADERS. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        Buffer b = {0};
        uint8_t badsec[] = { 0x00, 0x00, 0xff, 0x24 }; /* static index 99 */
        h3_frame_encode(&b, H3_FRAME_HEADERS, badsec, sizeof(badsec));
        if (feed_simple(h3, 0, &b, 1) != H3_ERR_QPACK_DECOMPRESSION_FAILED) ok = 0;
        buffer_free(&b); h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Closing QPACK encoder stream -> CLOSED_CRITICAL_STREAM. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_QPACK_ENCODER;
        if (h3_conn_on_stream(h3, 2, 0, &t, 1, 1) !=
            H3_ERR_CLOSED_CRITICAL_STREAM) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Duplicate QPACK encoder stream -> STREAM_CREATION_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t t = H3_STREAM_QPACK_ENCODER;
        if (h3_conn_on_stream(h3, 2, 0, &t, 1, 0) != 0) ok = 0;
        if (h3_conn_on_stream(h3, 6, 0, &t, 1, 0) !=
            H3_ERR_STREAM_CREATION_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Server-initiated (odd) stream id from peer -> STREAM_CREATION_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, NULL);
        uint8_t x = 0;
        if (h3_conn_on_stream(h3, 1, 0, &x, 1, 0) !=
            H3_ERR_STREAM_CREATION_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    check(ok, "http3-qpack-and-stream-errors");
}


static void test_http3_datagrams_and_webtransport(void) {
    TestCtx ctx;
    H3Conn *h3;
    H3Settings local, cs;
    static const HpackField cf[] = {
        { ":method", 7, "CONNECT", 7, 0 },
        { ":scheme", 7, "https", 5, 0 },
        { ":authority", 10, "alpha.local", 11, 0 },
        { ":path", 5, "/wt", 3, 0 },
        { ":protocol", 9, "webtransport-h3", 15, 0 },
    };
    Buffer req = {0}, b = {0};
    SentChunk *chunk = NULL;
    HHeader rh[8];
    size_t n = 0, blen = 0, req_len = 0, pos = 0;
    unsigned char body[64];
    int ok = 1;
    memset(&local, 0, sizeof(local));
    local.max_field_section_size = 65536;
    local.has_max_field_section_size = 1;
    local.enable_connect_protocol = 1;
    local.h3_datagram = 1;
    local.enable_webtransport = 1;
    local.wt_initial_max_streams_uni = 16;
    local.wt_initial_max_streams_bidi = 16;
    local.wt_initial_max_data = 1048576;
    h3 = make_conn(&ctx, &local);
    if (!h3 || h3_conn_start(h3) != 0) ok = 0;

    /* CONNECT before client SETTINGS must wait (server may not process WT
     * requests until client settings arrive). */
    if (build_request_block(cf, 5, &req) != 0) ok = 0;
    req_len = req.len;
    if (h3_conn_on_stream(h3, 0, 0, (const uint8_t *)req.data, req.len, 0) != 0)
        ok = 0;
    if (ctx.serve_calls != 0 || h3_conn_wt_session_active(h3, 0) != 0 ||
        find_sent(&ctx, 0, 0, &chunk)) ok = 0;

    h3_settings_defaults(&cs);
    cs.h3_datagram = 1;
    {
        Buffer ctl = {0};
        uint8_t t = H3_STREAM_CONTROL;
        buffer_append(&ctl, &t, 1);
        h3_settings_encode_frame(&ctl, &cs);
        if (h3_conn_on_stream(h3, 2, 0, (const uint8_t *)ctl.data,
                              ctl.len, 0) != 0) ok = 0;
        buffer_free(&ctl);
    }
    /* Settings arrival resumes the pending CONNECT and registers session 0;
     * 2xx CONNECT response HEADERS keeps the stream open (fin=0). */
    if (ctx.serve_calls != 1 || !ctx.is_connect ||
        strcmp(ctx.protocol, "webtransport-h3") != 0 ||
        h3_conn_wt_session_active(h3, 0) != 1) ok = 0;
    if (!find_sent(&ctx, 0, 0, &chunk) || chunk->fin) {
        ok = 0;
    } else if (!decode_response_stream(chunk, rh, 8, &n, body, sizeof(body),
                                       &blen)) {
        ok = 0;
    } else {
        int saw200 = 0;
        for (size_t i = 0; i < n; i++)
            if (!strcmp(rh[i].name, ":status") &&
                !strcmp(rh[i].value, "200")) saw200 = 1;
        if (!saw200) ok = 0;
        hpack_headers_free(rh, n);
    }

    /* Client bidirectional WebTransport stream: varint 0x41, session ID,
     * raw payload. */
    {
        Buffer wt = {0};
        append_varint(&wt, H3_WT_STREAM_SIGNAL);
        append_varint(&wt, 0);
        buffer_append(&wt, "ping", 4);
        if (h3_conn_on_stream(h3, 4, 0, (const uint8_t *)wt.data, wt.len, 0) != 0)
            ok = 0;
        if (ctx.wt_calls != 1 || ctx.wt_session != 0 || ctx.wt_stream != 4 ||
            ctx.wt_is_uni != 0 || ctx.wt_len != 4 ||
            memcmp(ctx.wt_data, "ping", 4) != 0 || ctx.wt_fin_seen) ok = 0;
        if (h3_conn_on_stream(h3, 4, wt.len, NULL, 0, 1) != 0) ok = 0;
        if (!ctx.wt_fin_seen) ok = 0;
        buffer_free(&wt);
    }
    /* Client unidirectional WebTransport stream type 0x54. */
    {
        Buffer wt = {0};
        append_varint(&wt, H3_STREAM_WEBTRANSPORT);
        append_varint(&wt, 0);
        buffer_append(&wt, "up", 2);
        if (h3_conn_on_stream(h3, 6, 0, (const uint8_t *)wt.data, wt.len, 1) != 0)
            ok = 0;
        if (ctx.wt_stream != 6 || ctx.wt_is_uni != 1 || ctx.wt_len != 6 ||
            memcmp(ctx.wt_data + 4, "up", 2) != 0 || !ctx.wt_fin_seen) ok = 0;
        buffer_free(&wt);
    }

    /* HTTP Datagram send (quarter stream id 0 + payload) and receive. */
    if (h3_conn_wt_send_datagram(h3, 0, (const uint8_t *)"dg", 2) != 0) ok = 0;
    if (ctx.out_dg_len != 3 || ctx.out_dg[0] != 0x00 ||
        memcmp(ctx.out_dg + 1, "dg", 2) != 0) ok = 0;
    {
        uint8_t dg[6] = { 0x00, 'p', 'o', 'n', 'g', '!' };
        if (h3_conn_on_datagram(h3, dg, sizeof(dg)) != 0) ok = 0;
        if (ctx.dg_calls != 1 || ctx.dg_session != 0 || ctx.dg_len != 5 ||
            memcmp(ctx.dg_data, "pong!", 5) != 0) ok = 0;
    }

    /* Capsules on the CONNECT stream: known flow-control and drain capsules
     * accepted; WT_CLOSE_SESSION closes the session and sends FIN. */
    {
        Buffer cap = {0}, val = {0};
        append_varint(&val, 4096);
        append_varint(&cap, H3_WT_MAX_DATA);
        append_varint(&cap, val.len);
        buffer_append(&cap, val.data, val.len);
        buffer_free(&val);
        append_varint(&cap, H3_WT_DRAIN_SESSION);
        append_varint(&cap, 0);
        h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)cap.data, cap.len);
        if (h3_conn_on_stream(h3, 0, req_len, (const uint8_t *)b.data,
                              b.len, 0) != 0) ok = 0;
        pos = req_len + b.len;
        if (!h3_conn_wt_session_active(h3, 0)) ok = 0;
        buffer_free(&b);
        buffer_free(&cap);
    }
    {
        Buffer cap = {0};
        uint8_t code[4] = { 0, 0, 0, 0 };
        append_varint(&cap, H3_WT_CLOSE_SESSION);
        append_varint(&cap, 4);
        buffer_append(&cap, code, 4);
        h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)cap.data, cap.len);
        if (h3_conn_on_stream(h3, 0, pos, (const uint8_t *)b.data,
                              b.len, 0) != 0) ok = 0;
        pos += b.len;
        if (h3_conn_wt_session_active(h3, 0)) ok = 0;
        if (!find_sent(&ctx, 0, 1, &chunk) || !chunk->fin ||
            chunk->data.len != 0) ok = 0;
        buffer_free(&b);
        buffer_free(&cap);
    }
    /* Data after WT_CLOSE_SESSION on the CONNECT stream is malformed. */
    {
        Buffer cap = {0};
        append_varint(&cap, H3_WT_DRAIN_SESSION);
        append_varint(&cap, 0);
        h3_frame_encode(&b, H3_FRAME_DATA, (const uint8_t *)cap.data, cap.len);
        if (h3_conn_on_stream(h3, 0, pos, (const uint8_t *)b.data,
                              b.len, 0) != H3_ERR_MESSAGE_ERROR) ok = 0;
        buffer_free(&b);
        buffer_free(&cap);
    }
    buffer_free(&req);
    h3_conn_destroy(h3);
    ctx_free(&ctx);
    check(ok, "http3-datagrams-and-webtransport");
}

static void test_http3_datagram_errors(void) {
    int ok = 1;
    H3Settings local, cs;
    memset(&local, 0, sizeof(local));
    local.h3_datagram = 1;
    local.enable_connect_protocol = 1;
    local.enable_webtransport = 1;
    local.has_max_field_section_size = 1;
    local.max_field_section_size = 65536;

    /* Datagram before peer SETTINGS -> H3_DATAGRAM_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, &local);
        uint8_t dg[] = { 0x00, 'x' };
        if (h3_conn_on_datagram(h3, dg, sizeof(dg)) != H3_ERR_DATAGRAM_ERROR)
            ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Truncated datagram payload (empty) -> H3_DATAGRAM_ERROR; quarter stream
     * ID > 2^60-1 -> H3_DATAGRAM_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, &local);
        uint8_t q[8];
        int n = h3_varint_encode(q, sizeof(q), (uint64_t)1 << 60);
        if (h3_conn_on_datagram(h3, NULL, 0) != H3_ERR_DATAGRAM_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
        h3 = make_conn(&ctx, &local);
        h3_settings_defaults(&cs); cs.h3_datagram = 1;
        {
            Buffer ctl = {0}; uint8_t t = H3_STREAM_CONTROL;
            buffer_append(&ctl, &t, 1); h3_settings_encode_frame(&ctl, &cs);
            h3_conn_on_stream(h3, 2, 0, (const uint8_t *)ctl.data, ctl.len, 0);
            buffer_free(&ctl);
        }
        if (n <= 0 || h3_conn_on_datagram(h3, q, (size_t)n) !=
            H3_ERR_DATAGRAM_ERROR) ok = 0;
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* Datagram associated with a plain GET request -> H3_DATAGRAM_ERROR. */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, &local);
        static const HpackField gf[] = {
            { ":method", 7, "GET", 3, 0 },
            { ":scheme", 7, "https", 5, 0 },
            { ":authority", 10, "alpha.local", 11, 0 },
            { ":path", 5, "/", 1, 0 },
        };
        Buffer req = {0};
        uint8_t dg[] = { 0x00, 'x' };
        h3_settings_defaults(&cs); cs.h3_datagram = 1;
        {
            Buffer ctl = {0}; uint8_t t = H3_STREAM_CONTROL;
            buffer_append(&ctl, &t, 1); h3_settings_encode_frame(&ctl, &cs);
            h3_conn_on_stream(h3, 2, 0, (const uint8_t *)ctl.data, ctl.len, 0);
            buffer_free(&ctl);
        }
        build_request_block(gf, 4, &req);
        if (h3_conn_on_stream(h3, 0, 0, (const uint8_t *)req.data, req.len, 0) != 0)
            ok = 0;
        if (h3_conn_on_datagram(h3, dg, sizeof(dg)) != H3_ERR_DATAGRAM_ERROR)
            ok = 0;
        buffer_free(&req);
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* WebTransport stream with an invalid session ID (not client-bidi). */
    {
        TestCtx ctx; H3Conn *h3 = make_conn(&ctx, &local);
        Buffer wt = {0};
        append_varint(&wt, H3_WT_STREAM_SIGNAL);
        append_varint(&wt, 1);
        if (h3_conn_on_stream(h3, 0, 0, (const uint8_t *)wt.data, wt.len, 0) !=
            H3_ERR_ID_ERROR) ok = 0;
        buffer_free(&wt);
        h3_conn_destroy(h3); ctx_free(&ctx);
    }
    /* WT_ENABLED > 1 is a SETTINGS_ERROR. */
    {
        H3Settings s;
        uint8_t bad[16];
        size_t bn = 0;
        int n1 = h3_varint_encode(bad, sizeof(bad), H3_SETTINGS_WT_ENABLED);
        int n2 = h3_varint_encode(bad + n1, sizeof(bad) - (size_t)n1, 2);
        bn = (size_t)(n1 + n2);
        if (n1 < 0 || n2 < 0 ||
            h3_settings_parse(bad, bn, &s) != H3_ERR_SETTINGS_ERROR)
            ok = 0;
    }
    check(ok, "http3-datagram-webtransport-errors");
}

static void test_async_response_and_trailers(void) {
    TestCtx ctx;
    H3Settings local, cs;
    H3Conn *h3;
    static const HpackField fields[] = {
        { ":method", 7, "POST", 4, 0 },
        { ":scheme", 7, "https", 5, 0 },
        { ":authority", 10, "alpha.local", 11, 0 },
        { ":path", 5, "/async", 6, 0 },
    };
    static const HpackField trfields[] = {
        { "x-trailer", 9, "tv", 2, 0 },
    };
    static const HHeader rh1[] = {
        { (char *)"x-test", 6, (char *)"one", 3 },
    };
    static const HHeader rh2[] = {
        { (char *)"x-end", 5, (char *)"yes", 3 },
    };
    static const HHeader rh3[] = {
        { (char *)"x-sync", 6, (char *)"ok", 2 },
    };
    Buffer req1 = {0}, req2 = {0}, resp = {0};
    size_t pos, body_len = 0;
    int ok = 1, got_status = 0, got_rh1 = 0, got_tr = 0;
    unsigned char body[64];

    memset(&ctx, 0, sizeof(ctx));
    memset(&local, 0, sizeof(local));
    local.max_field_section_size = 65536;
    local.has_max_field_section_size = 1;
    h3 = make_conn(&ctx, &local);
    ctx.defer_serve = 1;
    if (!h3 || h3_conn_start(h3) != 0) ok = 0;
    h3_settings_defaults(&cs);
    cs.max_field_section_size = 65536;
    cs.has_max_field_section_size = 1;
    feed_client_control(h3, &cs, 1);

    if (build_request_block(fields, 4, &req1) != 0) ok = 0;
    if (h3_frame_encode(&req1, H3_FRAME_DATA,
                        (const uint8_t *)"abc", 3) != 0) ok = 0;
    if (build_request_block(trfields, 1, &req1) != 0) ok = 0;
    if (h3_conn_on_stream(h3, 0, 0, (const uint8_t *)req1.data,
                          req1.len, 1) != 0) ok = 0;
    if (ctx.serve_calls != 1 ||
        strcmp(ctx.req_trailer, "x-trailer") != 0 ||
        strcmp(ctx.req_trailer_val, "tv") != 0 ||
        ctx.body_len != 3) ok = 0;
    {
        SentChunk *none = NULL;
        if (find_sent(&ctx, 0, 0, &none)) ok = 0;
    }
    if (h3_conn_respond_headers(h3, 0, 200, rh1, 1) != 0) ok = 0;
    if (h3_conn_send_data(h3, 0, (const uint8_t *)"hello", 5, 0) != 0) ok = 0;
    if (h3_conn_send_trailers(h3, 0, rh2, 1, 1) != 0) ok = 0;
    for (int i = 0; i < 32; i++) {
        SentChunk *c = NULL;
        if (!find_sent(&ctx, 0, i, &c)) break;
        if (i == 0 && c->fin) ok = 0;
        if (c->data.len && buffer_append(&resp, c->data.data, c->data.len) != 0)
            ok = 0;
    }
    {
        QpackDecoder qd;
        qpack_decoder_init(&qd, 0);
        pos = 0;
        while (pos < resp.len) {
            H3Frame fr;
            size_t consumed = 0;
            if (h3_frame_decode((const uint8_t *)resp.data + pos,
                                resp.len - pos, &fr, &consumed) != 0) {
                ok = 0; break;
            }
            if (fr.type == H3_FRAME_HEADERS) {
                HHeader hh[4];
                size_t nh = 0;
                if (qpack_decoder_decode_section(&qd, fr.payload, fr.payload_len,
                                                 hh, 4, &nh, 65536, NULL) != 0) {
                    ok = 0; break;
                }
                for (size_t k = 0; k < nh; k++) {
                    if (hh[k].name_len == 7 &&
                        !memcmp(hh[k].name, ":status", 7) &&
                        hh[k].value_len == 3 &&
                        !memcmp(hh[k].value, "200", 3)) got_status = 1;
                    if (hh[k].name_len == 6 &&
                        !memcmp(hh[k].name, "x-test", 6)) got_rh1 = 1;
                    if (hh[k].name_len == 5 &&
                        !memcmp(hh[k].name, "x-end", 5)) got_tr = 1;
                }
                hpack_headers_free(hh, nh);
            } else if (fr.type == H3_FRAME_DATA) {
                if (body_len + fr.payload_len > sizeof(body)) { ok = 0; break; }
                memcpy(body + body_len, fr.payload, fr.payload_len);
                body_len += fr.payload_len;
            }
            pos += consumed;
        }
        qpack_decoder_destroy(&qd);
    }
    if (!got_status || !got_rh1 || !got_tr || body_len != 5 ||
        memcmp(body, "hello", 5) != 0) ok = 0;

    if (build_request_block(fields, 4, &req2) != 0) ok = 0;
    if (h3_conn_on_stream(h3, 4, 0, (const uint8_t *)req2.data,
                          req2.len, 1) != 0) ok = 0;
    if (h3_conn_respond(h3, 4, 201, rh3, 1,
                        (const uint8_t *)"ok", 2, 1) != 0) ok = 0;
    {
        Buffer all = {0};
        QpackDecoder qd;
        int st201 = 0, gotx = 0;
        for (int i = 0; i < 8; i++) {
            SentChunk *c = NULL;
            if (!find_sent(&ctx, 4, i, &c)) break;
            if (c->data.len && buffer_append(&all, c->data.data, c->data.len))
                ok = 0;
        }
        qpack_decoder_init(&qd, 0);
        pos = 0;
        while (pos < all.len) {
            H3Frame fr;
            size_t consumed = 0;
            if (h3_frame_decode((const uint8_t *)all.data + pos,
                                all.len - pos, &fr, &consumed) != 0) {
                ok = 0; break;
            }
            if (fr.type == H3_FRAME_HEADERS) {
                HHeader hh[4];
                size_t nh = 0;
                if (qpack_decoder_decode_section(&qd, fr.payload,
                        fr.payload_len, hh, 4, &nh, 65536, NULL) == 0) {
                    for (size_t k = 0; k < nh; k++) {
                        if (hh[k].name_len == 7 &&
                            !memcmp(hh[k].name, ":status", 7) &&
                            hh[k].value_len == 3 &&
                            !memcmp(hh[k].value, "201", 3)) st201 = 1;
                        if (hh[k].name_len == 6 &&
                            !memcmp(hh[k].name, "x-sync", 6)) gotx = 1;
                    }
                    hpack_headers_free(hh, nh);
                } else ok = 0;
            }
            pos += consumed;
        }
        qpack_decoder_destroy(&qd);
        if (!st201 || !gotx) ok = 0;
        buffer_free(&all);
    }
    buffer_free(&req1);
    buffer_free(&req2);
    buffer_free(&resp);
    h3_conn_destroy(h3);
    ctx_free(&ctx);
    check(ok, "http3-async-response-trailers");

    {
        TestCtx c2;
        H3Settings l2, s2;
        H3Conn *h;
        static const HpackField cf[] = {
            { ":method", 7, "CONNECT", 7, 0 },
            { ":scheme", 7, "https", 5, 0 },
            { ":authority", 10, "alpha.local", 11, 0 },
            { ":path", 5, "/ws", 3, 0 },
            { ":protocol", 9, "websocket", 9, 0 },
        };
        Buffer rb = {0}, db = {0};
        int cok = 1;
        size_t off;
        SentChunk *sc = NULL;
        memset(&c2, 0, sizeof(c2));
        memset(&l2, 0, sizeof(l2));
        l2.max_field_section_size = 65536;
        l2.has_max_field_section_size = 1;
        h = make_conn(&c2, &l2);
        if (!h || h3_conn_start(h) != 0) cok = 0;
        h3_settings_defaults(&s2);
        s2.enable_connect_protocol = 1;
        feed_client_control(h, &s2, 1);
        if (build_request_block(cf, 5, &rb) != 0) cok = 0;
        if (h3_conn_on_stream(h, 0, 0, (const uint8_t *)rb.data, rb.len, 0) != 0)
            cok = 0;
        if (!h3_conn_peer_settings_received(h)) cok = 0;
        if (h3_frame_encode(&db, H3_FRAME_DATA,
                            (const uint8_t *)"wsdata", 6) != 0) cok = 0;
        off = rb.len;
        if (h3_conn_on_stream(h, 0, off, (const uint8_t *)db.data,
                              db.len, 0) != 0) cok = 0;
        if (c2.connect_calls != 1 || c2.connect_len != 6 ||
            memcmp(c2.connect_buf, "wsdata", 6) != 0 || c2.connect_fin != 0)
            cok = 0;
        if (h3_conn_send_data(h, 0, (const uint8_t *)"reply", 5, 0) != 0)
            cok = 0;
        if (!find_sent(&c2, 0, 0, &sc)) cok = 0;
        if (h3_conn_on_stream(h, 0, off + db.len, NULL, 0, 1) != 0) cok = 0;
        if (c2.connect_calls != 2 || c2.connect_fin != 1) cok = 0;
        if (h3_conn_send_data(h, 0, NULL, 0, 1) != 0) cok = 0;
        buffer_free(&rb);
        buffer_free(&db);
        h3_conn_destroy(h);
        ctx_free(&c2);
        check(cok, "http3-connect-data-callback");
    }
}

static void test_wt_capsule_flow_control(void) {
    TestCtx ctx;
    H3Settings local, cs;
    H3Conn *h3;
    static const HpackField cf[] = {
        { ":method", 7, "CONNECT", 7, 0 },
        { ":scheme", 7, "https", 5, 0 },
        { ":authority", 10, "alpha.local", 11, 0 },
        { ":path", 5, "/wt", 3, 0 },
        { ":protocol", 9, "webtransport-h3", 15, 0 },
    };
    Buffer req = {0}, cap = {0}, frame = {0};
    size_t req_len, pos;
    uint64_t v = 0, used = 0;
    SentChunk *sc = NULL;
    int ok = 1;

    memset(&local, 0, sizeof(local));
    local.max_field_section_size = 65536;
    local.has_max_field_section_size = 1;
    local.enable_connect_protocol = 1;
    local.h3_datagram = 1;
    local.enable_webtransport = 1;
    local.wt_initial_max_streams_uni = 2;
    local.wt_initial_max_streams_bidi = 2;
    local.wt_initial_max_data = 8;
    h3 = make_conn(&ctx, &local);
    if (!h3 || h3_conn_start(h3) != 0) ok = 0;
    h3_settings_defaults(&cs);
    cs.max_field_section_size = 65536;
    cs.has_max_field_section_size = 1;
    cs.h3_datagram = 1;
    cs.enable_webtransport = 1;
    cs.wt_initial_max_streams_bidi = 1;
    cs.wt_initial_max_streams_uni = 1;
    cs.wt_initial_max_data = 5;
    feed_client_control(h3, &cs, 1);
    if (build_request_block(cf, 5, &req) != 0) ok = 0;
    req_len = req.len;
    if (h3_conn_on_stream(h3, 0, 0, (const uint8_t *)req.data, req.len, 0) != 0)
        ok = 0;
    if (!h3_conn_wt_session_active(h3, 0)) ok = 0;

    /* Peer-granted limits: one bidi, one uni, 5 data bytes. */
    if (h3_conn_wt_session_limits(h3, 0, &v, NULL, NULL, &used) != 0 ||
        v != 5 || used != 0)
        ok = 0;
    if (h3_conn_wt_open_stream(h3, 0, 0) != 1) ok = 0;
    if (!find_sent(&ctx, 1, 0, &sc) || sc->data.len != 3 ||
        (uint8_t)sc->data.data[0] != 0x40 ||
        (uint8_t)sc->data.data[1] != H3_WT_STREAM_SIGNAL ||
        (uint8_t)sc->data.data[2] != 0)
        ok = 0;
    if (h3_conn_wt_open_stream(h3, 0, 0) != 0) ok = 0; /* limit 1 */
    if (h3_conn_wt_open_stream(h3, 0, 1) != 15) ok = 0;
    if (!find_sent(&ctx, 15, 0, &sc) || sc->data.len != 3 ||
        (uint8_t)sc->data.data[0] != 0x40 ||
        (uint8_t)sc->data.data[1] != H3_STREAM_WEBTRANSPORT ||
        (uint8_t)sc->data.data[2] != 0)
        ok = 0;
    if (h3_conn_wt_open_stream(h3, 0, 1) != 0) ok = 0; /* limit 1 */
    if (h3_conn_wt_send_stream(h3, 1, (const uint8_t *)"abc", 3, 0) != 0) ok = 0;
    if (h3_conn_wt_send_stream(h3, 1, (const uint8_t *)"def", 3, 0) != -1)
        ok = 0; /* 6 > 5 */
    h3_conn_wt_session_limits(h3, 0, &v, NULL, NULL, &used);
    if (v != 5 || used != 3) ok = 0;

    /* Client raises MAX_DATA to 20 and MAX_STREAMS_BIDI to 2 by capsule. */
    {
        Buffer capb = {0};
        int n;
        append_capsule_u64(&capb, H3_WT_MAX_DATA, 20);
        h3_frame_encode(&frame, H3_FRAME_DATA,
                        (const uint8_t *)capb.data, capb.len);
        if (h3_conn_on_stream(h3, 0, req_len, (const uint8_t *)frame.data,
                              frame.len, 0) != 0)
            ok = 0;
        pos = req_len + frame.len;
        buffer_free(&capb);
        buffer_free(&frame);
        append_capsule_u64(&capb, H3_WT_MAX_STREAMS_BIDI, 2);
        h3_frame_encode(&frame, H3_FRAME_DATA,
                        (const uint8_t *)capb.data, capb.len);
        if (h3_conn_on_stream(h3, 0, pos, (const uint8_t *)frame.data,
                              frame.len, 0) != 0)
            ok = 0;
        pos += frame.len;
        buffer_free(&capb);
        buffer_free(&frame);
        (void)n;
    }
    h3_conn_wt_session_limits(h3, 0, &v, NULL, NULL, &used);
    if (v != 20 || used != 3) ok = 0;
    if (h3_conn_wt_send_stream(h3, 1, (const uint8_t *)"def", 3, 0) != 0) ok = 0;
    h3_conn_wt_session_limits(h3, 0, &v, NULL, NULL, &used);
    if (used != 6) ok = 0;
    if (h3_conn_wt_open_stream(h3, 0, 0) != 5) ok = 0; /* new limit 2 */

    /* Client data on a server-initiated bidi stream reaches wt_stream and
     * counts against local receive limits (8 bytes across all WT streams). */
    if (h3_conn_on_stream(h3, 1, 0, (const uint8_t *)"cli", 3, 0) != 0 ||
        ctx.wt_calls < 1 || ctx.wt_session != 0 || ctx.wt_is_uni != 0)
        ok = 0;

    /* Local rx limits: 8 bytes total; valid WT bidi streams use ids 4/8. */
    {
        Buffer wt = {0};
        append_varint(&wt, H3_WT_STREAM_SIGNAL);
        append_varint(&wt, 0);
        buffer_append(&wt, "1234", 4);
        if (h3_conn_on_stream(h3, 4, 0, (const uint8_t *)wt.data,
                              wt.len, 0) != 0)
            ok = 0;
        buffer_free(&wt);
    }
    {
        Buffer wt = {0};
        append_varint(&wt, H3_WT_STREAM_SIGNAL);
        append_varint(&wt, 0);
        buffer_append(&wt, "12345", 5); /* 3+4+5 > 8 */
        if (h3_conn_on_stream(h3, 8, 0, (const uint8_t *)wt.data,
                              wt.len, 0) != H3_ERR_WT_FLOW_CONTROL_ERROR)
            ok = 0;
        buffer_free(&wt);
    }

    buffer_free(&req);
    h3_conn_destroy(h3);
    ctx_free(&ctx);

    /* Decreasing a peer-granted limit is a flow-control error. */
    {
        TestCtx c3;
        H3Settings l3, s3;
        H3Conn *h3d;
        Buffer r3 = {0}, cb = {0}, fr = {0};
        size_t off;
        int dok = 1;
        memset(&l3, 0, sizeof(l3));
        l3.max_field_section_size = 65536;
        l3.has_max_field_section_size = 1;
        l3.enable_connect_protocol = 1;
        l3.h3_datagram = 1;
        l3.enable_webtransport = 1;
        l3.wt_initial_max_streams_bidi = 2;
        l3.wt_initial_max_streams_uni = 2;
        l3.wt_initial_max_data = 64;
        h3d = make_conn(&c3, &l3);
        if (!h3d || h3_conn_start(h3d) != 0) dok = 0;
        h3_settings_defaults(&s3);
        s3.h3_datagram = 1;
        s3.enable_webtransport = 1;
        s3.wt_initial_max_streams_bidi = 2;
        s3.wt_initial_max_streams_uni = 2;
        s3.wt_initial_max_data = 20;
        feed_client_control(h3d, &s3, 1);
        if (build_request_block(cf, 5, &r3) != 0) dok = 0;
        if (h3_conn_on_stream(h3d, 0, 0, (const uint8_t *)r3.data,
                              r3.len, 0) != 0)
            dok = 0;
        off = r3.len;
        append_capsule_u64(&cb, H3_WT_MAX_DATA, 30);
        h3_frame_encode(&fr, H3_FRAME_DATA,
                        (const uint8_t *)cb.data, cb.len);
        if (h3_conn_on_stream(h3d, 0, off, (const uint8_t *)fr.data,
                              fr.len, 0) != 0)
            dok = 0;
        off += fr.len;
        buffer_free(&cb); buffer_free(&fr);
        append_capsule_u64(&cb, H3_WT_MAX_DATA, 4);
        h3_frame_encode(&fr, H3_FRAME_DATA,
                        (const uint8_t *)cb.data, cb.len);
        if (h3_conn_on_stream(h3d, 0, off, (const uint8_t *)fr.data,
                              fr.len, 0) != H3_ERR_WT_FLOW_CONTROL_ERROR)
            dok = 0;
        buffer_free(&cb); buffer_free(&fr);
        buffer_free(&r3);
        h3_conn_destroy(h3d);
        ctx_free(&c3);
        check(dok, "wt-decreasing-limit-rejected");
    }

    /* Local stream-count limit: second incoming WT bidi stream exceeds 1. */
    {
        TestCtx c2;
        H3Settings l2, s2;
        H3Conn *h2;
        Buffer r2 = {0}, wt = {0};
        int cok = 1;
        memset(&l2, 0, sizeof(l2));
        l2.max_field_section_size = 65536;
        l2.has_max_field_section_size = 1;
        l2.enable_connect_protocol = 1;
        l2.h3_datagram = 1;
        l2.enable_webtransport = 1;
        l2.wt_initial_max_streams_bidi = 1;
        l2.wt_initial_max_streams_uni = 1;
        l2.wt_initial_max_data = 64;
        h2 = make_conn(&c2, &l2);
        if (!h2 || h3_conn_start(h2) != 0) cok = 0;
        h3_settings_defaults(&s2);
        s2.h3_datagram = 1;
        s2.enable_webtransport = 1;
        s2.wt_initial_max_streams_bidi = 4;
        s2.wt_initial_max_streams_uni = 4;
        s2.wt_initial_max_data = 64;
        feed_client_control(h2, &s2, 1);
        if (build_request_block(cf, 5, &r2) != 0) cok = 0;
        if (h3_conn_on_stream(h2, 0, 0, (const uint8_t *)r2.data,
                              r2.len, 0) != 0)
            cok = 0;
        append_varint(&wt, H3_WT_STREAM_SIGNAL);
        append_varint(&wt, 0);
        buffer_append(&wt, "a", 1);
        if (h3_conn_on_stream(h2, 4, 0, (const uint8_t *)wt.data,
                              wt.len, 0) != 0)
            cok = 0;
        if (h3_conn_on_stream(h2, 8, 0, (const uint8_t *)wt.data,
                              wt.len, 0) != H3_ERR_WT_FLOW_CONTROL_ERROR)
            cok = 0;
        buffer_free(&wt);
        buffer_free(&r2);
        h3_conn_destroy(h2);
        ctx_free(&c2);
        check(cok, "wt-incoming-stream-limit");
    }

    buffer_free(&cap);
    check(ok, "http3-wt-capsule-flow-control");
}

static void test_goaway_and_drain(void) {
    TestCtx ctx;
    H3Settings local, cs;
    H3Conn *h3;
    static const HpackField fields[] = {
        { ":method", 7, "GET", 3, 0 },
        { ":scheme", 7, "https", 5, 0 },
        { ":authority", 10, "alpha.local", 11, 0 },
        { ":path", 5, "/", 1, 0 },
    };
    static const HHeader rh[] = {
        { (char *)"content-type", 12, (char *)"text/plain", 10 },
    };
    Buffer req = {0};
    SentChunk *ctrl = NULL;
    size_t before;
    int ok = 1;

    memset(&local, 0, sizeof(local));
    local.max_field_section_size = 65536;
    local.has_max_field_section_size = 1;
    h3 = make_conn(&ctx, &local);
    ctx.defer_serve = 1;
    if (!h3 || h3_conn_start(h3) != 0) ok = 0;
    h3_settings_defaults(&cs);
    feed_client_control(h3, &cs, 1);

    /* One request starts and is deferred. */
    if (build_request_block(fields, 4, &req) != 0) ok = 0;
    if (h3_conn_on_stream(h3, 0, 0, (const uint8_t *)req.data,
                          req.len, 1) != 0) ok = 0;
    if (ctx.serve_calls != 1 || h3_conn_last_request_stream(h3) != 0 ||
        h3_conn_active_requests(h3) != 1) ok = 0;

    /* GOAWAY advertises last stream 0 (low bits masked) on control stream. */
    if (h3_conn_send_goaway(h3, 3) != 0) ok = 0;
    if (!h3_conn_goaway_sent(h3) || h3_conn_goaway_last_stream(h3) != 0)
        ok = 0;
    if (!find_sent(&ctx, 3, 1, &ctrl)) ok = 0;
    else {
        H3Frame f;
        uint64_t id = 1;
        size_t consumed = 0;
        if (h3_frame_decode((const uint8_t *)ctrl->data.data,
                            ctrl->data.len, &f, &consumed) != 0 ||
            f.type != H3_FRAME_GOAWAY ||
            h3_varint_decode(f.payload, f.payload_len, &id, &consumed) != 0 ||
            id != 0)
            ok = 0;
    }
    before = ctx.nsent;
    if (h3_conn_send_goaway(h3, 0) != 0 || ctx.nsent != before) ok = 0;

    /* New request stream 4 after GOAWAY is ignored; no serve callback. */
    buffer_clear(&req);
    if (build_request_block(fields, 4, &req) != 0) ok = 0;
    if (h3_conn_on_stream(h3, 4, 0, (const uint8_t *)req.data,
                          req.len, 1) != 0) ok = 0;
    if (ctx.serve_calls != 1) ok = 0;

    /* Deferred response on the accepted stream still completes. */
    if (h3_conn_respond(h3, 0, 200, rh, 1,
                        (const uint8_t *)"ok", 2, 1) != 0) ok = 0;
    if (h3_conn_active_requests(h3) != 0) ok = 0;

    buffer_free(&req);
    h3_conn_destroy(h3);
    ctx_free(&ctx);
    check(ok, "http3-goaway-drain");
}

int main(void) {
    test_varint_frame_codec();
    test_settings_codec();
    test_start_control_streams();
    test_request_response_basic();
    test_request_out_of_order();
    test_control_stream_errors();
    test_request_errors();
    test_request_body_trailers_and_unknown();
    test_qpack_stream_errors();
    test_http3_datagrams_and_webtransport();
    test_http3_datagram_errors();
    test_async_response_and_trailers();
    test_goaway_and_drain();
    test_wt_capsule_flow_control();
    if (failures) {
        fprintf(stderr, "%d HTTP/3 test(s) failed\n", failures);
        return 1;
    }
    return 0;
}
