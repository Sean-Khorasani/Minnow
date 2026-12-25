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
    if (h3_settings_encode_frame(&out, &s) != 0) ok = 0;
    if (h3_frame_decode((const uint8_t *)out.data, out.len, &f,
                        &consumed) != 0 || f.type != H3_FRAME_SETTINGS)
        ok = 0;
    rc = h3_settings_parse(f.payload, f.payload_len, &p);
    if (rc != 0 || p.max_field_section_size != 65536 ||
        !p.has_max_field_section_size || p.qpack_max_table_capacity != 0)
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
    SentChunk *chunk;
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
    if (failures) {
        fprintf(stderr, "%d HTTP/3 test(s) failed\n", failures);
        return 1;
    }
    return 0;
}
