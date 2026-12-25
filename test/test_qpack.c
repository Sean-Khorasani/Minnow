/* Unit tests for QPACK (RFC 9204).
 *
 * Covers: static table + lookup, generalized N-bit prefix string literals,
 * RFC 9204 Appendix B dynamic table / encoder stream / field section vectors
 * (B.1-B.5), streaming encoder-stream feeds, literal-only encoder roundtrip
 * (static-indexed, static-name-ref, literal name, never-index, Huffman),
 * decoder-stream instruction encodings and error/blocking paths.
 */
#include "qpack.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *name) {
    if (cond) printf("UNIT-PASS %s\n", name);
    else { printf("UNIT-FAIL %s\n", name); failures++; }
}

static int hdr_eq(const HHeader *h, const char *name, const char *value) {
    size_t nl = strlen(name), vl = strlen(value);
    return h->name_len == nl && h->value_len == vl &&
           memcmp(h->name, name, nl) == 0 &&
           memcmp(h->value, value, vl) == 0;
}

static void test_static_table(void) {
    size_t len = 0;
    int ok = 1;
    if (QPACK_STATIC_COUNT != 99) ok = 0;
    if (!qpack_static_name(0, &len) || len != 10 ||
        strcmp(qpack_static_name(0, &len), ":authority") != 0) ok = 0;
    if (!qpack_static_value(0, &len) || len != 0) ok = 0;
    if (strcmp(qpack_static_name(17, &len), ":method") != 0 ||
        strcmp(qpack_static_value(17, &len), "GET") != 0) ok = 0;
    if (qpack_static_value(25, &len) == NULL || len != 3 ||
        memcmp(qpack_static_value(25, NULL), "200", 3) != 0) ok = 0;
    if (strcmp(qpack_static_value(54, &len), "text/plain;charset=utf-8") != 0) ok = 0;
    if (strcmp(qpack_static_value(98, &len), "sameorigin") != 0) ok = 0;
    if (qpack_static_name(99, &len) != NULL) ok = 0;
    if (qpack_static_find(":method", 7, "GET", 3) != 17) ok = 0;
    if (qpack_static_find(":status", 7, "200", 3) != 25) ok = 0;
    if (qpack_static_find(":path", 5, "/missing", 8) != -1) ok = 0;
    if (qpack_static_find_name("content-type", 12) != 44) ok = 0;
    if (qpack_static_find_name("x-frame-options", 15) != 97) ok = 0;
    if (qpack_static_find_name("nope", 4) != -1) ok = 0;
    check(ok, "qpack-static-table");
}

static void test_nbits_strings(void) {
    int ok = 1;
    unsigned nbits;
    for (nbits = 2; nbits <= 8; nbits++) {
        Buffer out = {0};
        uint8_t high = (uint8_t)(0xffu & ~((1u << nbits) - 1u));
        char *dec = NULL;
        size_t dlen = 0, pos = 0;
        /* 2..8: high_bits occupies bits above the string's N bits. */
        if (hpack_encode_str_nbits(&out, high, nbits, "abc/xyz", 7, 0) != 0)
            ok = 0;
        if (hpack_decode_str_nbits((const uint8_t *)out.data, out.len, &pos,
                                   nbits, &dec, &dlen, 64) != 0)
            ok = 0;
        if (!dec || dlen != 7 || memcmp(dec, "abc/xyz", 7) != 0) ok = 0;
        free(dec);
        buffer_free(&out);
        /* Huffman roundtrip with nbits (long repetitive string compresses). */
        {
            const char *s = "application/json; charset=utf-8 application/json";
            size_t sl = strlen(s);
            dec = NULL; dlen = 0; pos = 0;
            if (hpack_encode_str_nbits(&out, high, nbits, s, sl, 1) != 0)
                ok = 0;
            if (hpack_decode_str_nbits((const uint8_t *)out.data, out.len,
                                       &pos, nbits, &dec, &dlen, 256) != 0)
                ok = 0;
            if (!dec || dlen != sl || memcmp(dec, s, sl) != 0) ok = 0;
            free(dec);
            buffer_free(&out);
        }
    }
    check(ok, "qpack-nbits-string-literals");
}

static void test_rfc9204_b1(void) {
    /* Appendix B.1: ReqInsertCount=0 Base=0; literal name ref static :path
     * (index 1); value "/index.html". */
    static const uint8_t blk[] = {
        0x00, 0x00,
        0x51, 0x0b, 0x2f, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x68, 0x74, 0x6d, 0x6c
    };
    QpackDecoder dec;
    HHeader h[4];
    size_t n = 0;
    uint64_t req = 0;
    qpack_decoder_init(&dec, 0);
    int r = qpack_decoder_decode_section(&dec, blk, sizeof(blk), h, 4,
                                         &n, 0, &req);
    check(r == 0 && n == 1 && req == 0 && hdr_eq(&h[0], ":path", "/index.html"),
          "qpack-rfc9204-appendix-b1");
    hpack_headers_free(h, n);
    qpack_decoder_destroy(&dec);
}

static void test_rfc9204_b2_to_b5(void) {
    static const uint8_t b2_stream[] = {
        0x3f, 0xbd, 0x01,
        0xc0, 0x0f, 'w','w','w','.','e','x','a','m','p','l','e','.','c','o','m',
        0xc1, 0x0c, '/','s','a','m','p','l','e','/','p','a','t','h'
    };
    static const uint8_t b2_section[] = { 0x03, 0x81, 0x10, 0x11 };
    static const uint8_t b3_stream[] = {
        0x4a, 0x63, 'u','s','t','o','m','-','k','e','y', 0x0c,
        'c','u','s','t','o','m','-','v','a','l','u','e'
    };
    static const uint8_t b4_stream[] = { 0x02 };
    static const uint8_t b4_section[] = { 0x05, 0x00, 0x80, 0xc1, 0x81 };
    static const uint8_t b5_stream[] = {
        0x81, 0x0d, 'c','u','s','t','o','m','-','v','a','l','u','e','2'
    };
    QpackDecoder dec;
    HHeader h[8];
    size_t n = 0;
    uint64_t req = 0;
    int ok = 1, r;

    qpack_decoder_init(&dec, 220);
    if (qpack_decoder_feed_encoder(&dec, b2_stream, sizeof(b2_stream)) != 0)
        ok = 0;
    r = qpack_decoder_decode_section(&dec, b2_section, sizeof(b2_section),
                                     h, 8, &n, 0, &req);
    if (r != 0 || n != 2 || req != 2 ||
        !hdr_eq(&h[0], ":authority", "www.example.com") ||
        !hdr_eq(&h[1], ":path", "/sample/path")) ok = 0;
    hpack_headers_free(h, n);

    /* B.3 speculative insert with literal name. */
    if (qpack_decoder_feed_encoder(&dec, b3_stream, sizeof(b3_stream)) != 0)
        ok = 0;
    /* B.4 duplicate (relative index 2) then decode stream 8 field section
     * referencing dynamic entries 3 and 2 plus static :path /. */
    if (qpack_decoder_feed_encoder(&dec, b4_stream, sizeof(b4_stream)) != 0)
        ok = 0;
    n = 0; req = 0;
    r = qpack_decoder_decode_section(&dec, b4_section, sizeof(b4_section),
                                     h, 8, &n, 0, &req);
    if (r != 0 || n != 3 || req != 4 || req != 4 ||
        !hdr_eq(&h[0], ":authority", "www.example.com") ||
        !hdr_eq(&h[1], ":path", "/") ||
        !hdr_eq(&h[2], "custom-key", "custom-value")) ok = 0;
    hpack_headers_free(h, n);

    /* B.5 insert with dynamic name reference evicts abs index 0. After it,
     * base=5 dynamic rel 0 is abs 4 (custom-key: custom-value2). */
    if (qpack_decoder_feed_encoder(&dec, b5_stream, sizeof(b5_stream)) != 0)
        ok = 0;
    {
        static const uint8_t b5_section[] = { 0x06, 0x00, 0x80 };
        n = 0; req = 0;
        r = qpack_decoder_decode_section(&dec, b5_section,
                                         sizeof(b5_section), h, 8, &n, 0, &req);
        if (r != 0 || n != 1 || req != 5 ||
            !hdr_eq(&h[0], "custom-key", "custom-value2")) ok = 0;
        hpack_headers_free(h, n);
    }
    /* Evicted absolute index 0 must no longer resolve (relative index 3 at
     * insert count 5 -> abs 1 is oldest live; abs 0 would be rel 4). */
    {
        static const uint8_t evict_ref[] = { 0x06, 0x00, 0x84 };
        n = 0;
        r = qpack_decoder_decode_section(&dec, evict_ref, sizeof(evict_ref),
                                         h, 8, &n, 0, &req);
        if (r == 0 || n != 0) ok = 0;
    }
    check(ok, "qpack-rfc9204-appendix-b2-b5");
    qpack_decoder_destroy(&dec);
}

static void test_encoder_static_and_roundtrip(void) {
    static const HpackField req[] = {
        { ":method", 7, "GET", 3, 0 },
        { ":path", 5, "/", 1, 0 },
        { ":scheme", 7, "https", 5, 0 },
        { ":authority", 10, "example.com", 11, 0 },
        { "x-custom", 8, "alpha", 5, 0 },
        { "cookie", 6, "session=abc", 11, 1 },
        { "x-empty", 7, "", 0, 0 },
    };
    static const uint8_t expected_prefix[] = {
        0x00, 0x00, 0xd1, 0xc1, 0xd7,
        0x50, 0x0b, 'e','x','a','m','p','l','e','.','c','o','m'
    };
    QpackEncoder enc;
    QpackDecoder dec;
    Buffer out = {0};
    HHeader h[16];
    size_t n = 0, i;
    int ok = 1, r;

    qpack_encoder_init(&enc);
    qpack_decoder_init(&dec, 0);
    if (qpack_encode_section(&enc, &out, req, 7, 0) != 0) ok = 0;
    if (out.len < sizeof(expected_prefix) ||
        memcmp(out.data, expected_prefix, sizeof(expected_prefix)) != 0)
        ok = 0;
    r = qpack_decoder_decode_section(&dec, (const uint8_t *)out.data, out.len,
                                     h, 16, &n, 0, NULL);
    if (r != 0 || n != 7) ok = 0;
    else {
        for (i = 0; i < 7; i++) {
            if (h[i].name_len != req[i].name_len ||
                h[i].value_len != req[i].value_len ||
                memcmp(h[i].name, req[i].name, req[i].name_len) != 0 ||
                (req[i].value_len &&
                 memcmp(h[i].value, req[i].value, req[i].value_len) != 0))
                ok = 0;
        }
    }
    hpack_headers_free(h, n);
    buffer_free(&out);

    /* Huffman-coded roundtrip of the same field set. */
    qpack_encoder_destroy(&enc);
    qpack_encoder_init(&enc);
    n = 0;
    if (qpack_encode_section(&enc, &out, req, 7, 1) != 0) ok = 0;
    r = qpack_decoder_decode_section(&dec, (const uint8_t *)out.data, out.len,
                                     h, 16, &n, 0, NULL);
    if (r != 0 || n != 7) ok = 0;
    else {
        for (i = 0; i < 7; i++) {
            if (h[i].name_len != req[i].name_len ||
                h[i].value_len != req[i].value_len ||
                memcmp(h[i].name, req[i].name, req[i].name_len) != 0 ||
                (req[i].value_len &&
                 memcmp(h[i].value, req[i].value, req[i].value_len) != 0))
                ok = 0;
        }
    }
    hpack_headers_free(h, n);
    buffer_free(&out);
    check(ok, "qpack-encoder-static-and-roundtrip");
    qpack_encoder_destroy(&enc);
    qpack_decoder_destroy(&dec);
}

static void test_encoder_stream_partial_feed(void) {
    /* Appendix B.2 encoder stream fed one byte at a time. */
    static const uint8_t b2_stream[] = {
        0x3f, 0xbd, 0x01,
        0xc0, 0x0f, 'w','w','w','.','e','x','a','m','p','l','e','.','c','o','m',
        0xc1, 0x0c, '/','s','a','m','p','l','e','/','p','a','t','h'
    };
    static const uint8_t b2_section[] = { 0x03, 0x81, 0x10, 0x11 };
    QpackDecoder dec;
    HHeader h[4];
    size_t n = 0, i;
    int ok = 1;
    qpack_decoder_init(&dec, 220);
    for (i = 0; i < sizeof(b2_stream); i++) {
        if (qpack_decoder_feed_encoder(&dec, &b2_stream[i], 1) != 0) ok = 0;
    }
    if (qpack_decoder_encoder_pending(&dec) != 0) ok = 0;
    if (qpack_decoder_decode_section(&dec, b2_section, sizeof(b2_section),
                                     h, 4, &n, 0, NULL) != 0 ||
        n != 2 || !hdr_eq(&h[0], ":authority", "www.example.com") ||
        !hdr_eq(&h[1], ":path", "/sample/path")) ok = 0;
    hpack_headers_free(h, n);

    /* Leave a partial instruction pending then complete it. */
    {
        static const uint8_t ins[] = {
            0x4a, 0x63, 'u','s','t','o','m','-','k','e','y', 0x0c,
            'c','u','s','t','o','m','-','v','a','l','u','e'
        };
        static const uint8_t set_cap220[] = { 0x3f, 0xbd, 0x01 };
        QpackDecoder d2;
        qpack_decoder_init(&d2, 220);
        if (qpack_decoder_feed_encoder(&d2, set_cap220,
                                       sizeof(set_cap220)) != 0) ok = 0;
        if (qpack_decoder_feed_encoder(&d2, ins, 5) != 0) ok = 0;
        if (qpack_decoder_encoder_pending(&d2) != 5) ok = 0;
        if (qpack_decoder_feed_encoder(&d2, ins + 5, sizeof(ins) - 5) != 0)
            ok = 0;
        if (qpack_decoder_encoder_pending(&d2) != 0) ok = 0;
        if (d2.insert_count != 1) ok = 0;
        qpack_decoder_destroy(&d2);
    }
    check(ok, "qpack-encoder-stream-partial-feed");
    qpack_decoder_destroy(&dec);
}

static void test_decoder_stream_instructions(void) {
    Buffer out = {0};
    QpackEncoder enc;
    int ok = 1;
    static const uint8_t want_ack[] = { 0x84 };
    static const uint8_t want_cancel[] = { 0x48 };
    static const uint8_t want_inc[] = { 0x01 };
    if (qpack_encode_section_ack(&out, 4) != 0 ||
        out.len != 1 || memcmp(out.data, want_ack, 1) != 0) ok = 0;
    buffer_free(&out);
    if (qpack_encode_stream_cancel(&out, 8) != 0 ||
        out.len != 1 || memcmp(out.data, want_cancel, 1) != 0) ok = 0;
    buffer_free(&out);
    if (qpack_encode_insert_count_increment(&out, 1) != 0 ||
        out.len != 1 || memcmp(out.data, want_inc, 1) != 0) ok = 0;
    buffer_free(&out);
    if (qpack_encode_insert_count_increment(&out, 0) == 0) ok = 0;

    /* Long stream id (>=128) uses continuation bytes and round-trips through
     * the encoder-side decoder-stream validator; Section Ack must match a
     * pending dynamic field section. */
    qpack_encoder_init(&enc);
    if (qpack_encoder_set_peer_settings(&enc, 220, 4) != 0) ok = 0;
    {
        static const HpackField one[] = {
            { ":method", 7, "GET", 3, 0 },
            { "x-inc-test", 10, "value", 5, 0 },
        };
        Buffer sec = {0}, es = {0};
        size_t i;
        if (qpack_encode_section_stream(&enc, 300, &sec, one, 2, 0) != 0)
            ok = 0;
        if (qpack_encoder_take_stream(&enc, &es) != 0 || es.len == 0) ok = 0;
        if (enc.pending_count != 1 || enc.insert_count != 1) ok = 0;
        if (qpack_encode_section_ack(&out, 300) != 0) ok = 0;
        for (i = 0; i < out.len; i++) {
            if (qpack_encoder_feed_decoder(&enc,
                    (const uint8_t *)out.data + i, 1) != 0) ok = 0;
        }
        if (enc.known_received != 1 || enc.pending_count != 0) ok = 0;
        buffer_free(&out);
        /* Stream cancellation with no pending references is harmless. */
        out.len = 0;
        if (qpack_encode_stream_cancel(&out, 12) != 0) ok = 0;
        if (qpack_encoder_feed_decoder(&enc, (const uint8_t *)out.data,
                                       out.len) != 0) ok = 0;
        buffer_free(&out);
        buffer_free(&sec);
        buffer_free(&es);
    }
    qpack_encoder_destroy(&enc);

    /* Insert Count Increment needs acknowledged inserts to exist. */
    qpack_encoder_init(&enc);
    if (qpack_encoder_set_peer_settings(&enc, 220, 4) != 0) ok = 0;
    {
        static const HpackField one[] = {
            { ":method", 7, "GET", 3, 0 },
            { "x-inc-test", 10, "value", 5, 0 },
        };
        Buffer sec = {0}, es = {0};
        size_t i;
        if (qpack_encode_section_stream(&enc, 4, &sec, one, 2, 0) != 0)
            ok = 0;
        if (qpack_encoder_take_stream(&enc, &es) != 0) ok = 0;
        if (qpack_encode_insert_count_increment(&out, 1) != 0) ok = 0;
        for (i = 0; i < out.len; i++) {
            if (qpack_encoder_feed_decoder(&enc,
                    (const uint8_t *)out.data + i, 1) != 0) ok = 0;
        }
        if (enc.known_received != 1 || enc.insert_count != 1) ok = 0;
        buffer_free(&out);
        if (qpack_encode_section_ack(&out, 4) != 0) ok = 0;
        if (qpack_encoder_feed_decoder(&enc, (const uint8_t *)out.data,
                                       out.len) != 0) ok = 0;
        buffer_free(&out);
        buffer_free(&sec);
        buffer_free(&es);
    }
    qpack_encoder_destroy(&enc);

    /* Section Acknowledgment with no pending dynamic section is an error. */
    qpack_encoder_init(&enc);
    if (qpack_encode_section_ack(&out, 4) != 0) ok = 0;
    if (qpack_encoder_feed_decoder(&enc, (const uint8_t *)out.data,
                                   out.len) == 0) ok = 0;
    buffer_free(&out);
    qpack_encoder_destroy(&enc);

    /* Zero increment instruction is a decoder stream error. */
    qpack_encoder_init(&enc);
    {
        uint8_t bad = 0x00;
        if (qpack_encoder_feed_decoder(&enc, &bad, 1) == 0) ok = 0;
    }
    qpack_encoder_destroy(&enc);
    check(ok, "qpack-decoder-stream-instructions");
}


static void test_dynamic_encoder(void) {
    static const HpackField fields[] = {
        { ":method", 7, "GET", 3, 0 },
        { "x-custom", 8, "alpha-beta", 10, 0 },
        { "content-type", 12, "application/x-custom", 20, 0 },
    };
    QpackEncoder enc;
    QpackDecoder dec;
    Buffer sec = {0}, es = {0}, ds = {0};
    HHeader h[8];
    size_t n = 0, pos;
    int ok = 1, r;
    static const uint8_t cap220[] = { 0x3f, 0xbd, 0x01 };

    qpack_encoder_init(&enc);
    qpack_decoder_init(&dec, 220);
    if (qpack_encoder_set_peer_settings(&enc, 220, 0) != 0) ok = 0;
    if (qpack_encoder_take_stream(&enc, &es) != 0) ok = 0;
    if (es.len != sizeof(cap220) || memcmp(es.data, cap220, es.len) != 0)
        ok = 0;
    if (qpack_decoder_feed_encoder(&dec, cap220, sizeof(cap220)) != 0)
        ok = 0;
    buffer_free(&es);

    /* blocked_streams=0: inserts are sent but not referenced until the
     * decoder acknowledges them via Insert Count Increment. */
    if (qpack_encode_section_stream(&enc, 0, &sec, fields, 3, 0) != 0) ok = 0;
    if (sec.len < 2 || (uint8_t)sec.data[0] != 0 ||
        (uint8_t)sec.data[1] != 0) ok = 0;
    if (qpack_encoder_take_stream(&enc, &es) != 0 || es.len == 0) ok = 0;
    r = qpack_decoder_decode_section(&dec, (const uint8_t *)sec.data, sec.len,
                                     h, 8, &n, 0, NULL);
    if (r != 0 || n != 3 || !hdr_eq(&h[0], ":method", "GET") ||
        !hdr_eq(&h[1], "x-custom", "alpha-beta") ||
        !hdr_eq(&h[2], "content-type", "application/x-custom")) ok = 0;
    if (r == 0) hpack_headers_free(h, n);
    if (qpack_decoder_feed_encoder(&dec, (const uint8_t *)es.data,
                                   es.len) != 0) ok = 0;
    if (dec.insert_count != 2) ok = 0;
    buffer_free(&es);
    buffer_free(&sec);

    r = qpack_encode_insert_count_increment(&ds, 2);
    if (r != 0 || qpack_encoder_feed_decoder(&enc, (const uint8_t *)ds.data,
                                             ds.len) != 0) ok = 0;
    if (enc.known_received != 2) ok = 0;
    buffer_free(&ds);

    /* Now the same fields are dynamically indexed with no new inserts. */
    if (qpack_encode_section_stream(&enc, 4, &sec, fields, 3, 0) != 0) ok = 0;
    if (qpack_encoder_take_stream(&enc, &es) != 0 || es.len != 0) ok = 0;
    if (sec.len != 5 || (uint8_t)sec.data[0] != 0x03 ||
        (uint8_t)sec.data[1] != 0x00 ||
        (uint8_t)sec.data[2] != 0xd1 ||
        (uint8_t)sec.data[3] != 0x81 ||
        (uint8_t)sec.data[4] != 0x80) ok = 0;
    r = qpack_decoder_decode_section(&dec, (const uint8_t *)sec.data, sec.len,
                                     h, 8, &n, 0, NULL);
    if (r != 0 || n != 3 || !hdr_eq(&h[0], ":method", "GET") ||
        !hdr_eq(&h[1], "x-custom", "alpha-beta") ||
        !hdr_eq(&h[2], "content-type", "application/x-custom")) ok = 0;
    if (r == 0) hpack_headers_free(h, n);
    buffer_free(&sec);
    buffer_free(&es);
    qpack_encoder_destroy(&enc);
    qpack_decoder_destroy(&dec);
    check(ok, "qpack-dynamic-encoder-acked");
    ok = 1;

    /* blocked_streams>0: first use inserts and references immediately; the
     * decoder blocks until the encoder stream insert arrives. */
    {
        static const HpackField f2[] = {
            { ":method", 7, "POST", 4, 0 },
            { "x-new", 5, "repeat-me", 9, 0 },
        };
        QpackDecoder d2;
        HHeader h2[4];
        size_t n2 = 0;
        qpack_encoder_init(&enc);
        qpack_decoder_init(&d2, 220);
        if (qpack_encoder_set_peer_settings(&enc, 220, 2) != 0) ok = 0;
        es.len = 0;
        if (qpack_encoder_take_stream(&enc, &es) != 0) ok = 0; /* cap */
        if (qpack_encode_section_stream(&enc, 0, &sec, f2, 2, 0) != 0) ok = 0;
        if (qpack_encoder_take_stream(&enc, &es) != 0 || es.len == 0) ok = 0;
        r = qpack_decoder_decode_section(&d2, (const uint8_t *)sec.data,
                                         sec.len, h2, 4, &n2, 0, NULL);
        if (r != QPACK_ERR_BLOCKED || n2 != 0) ok = 0;
        if (qpack_decoder_feed_encoder(&d2, (const uint8_t *)es.data,
                                       es.len) != 0) ok = 0;
        r = qpack_decoder_decode_section(&d2, (const uint8_t *)sec.data,
                                         sec.len, h2, 4, &n2, 0, NULL);
        if (r != 0 || n2 != 2 || !hdr_eq(&h2[0], ":method", "POST") ||
            !hdr_eq(&h2[1], "x-new", "repeat-me")) ok = 0;
        if (r == 0) hpack_headers_free(h2, n2);
        buffer_free(&sec);
        buffer_free(&es);
        /* Section acknowledgement advances known_received. */
        ds.len = 0;
        if (qpack_encode_section_ack(&ds, 0) != 0) ok = 0;
        if (qpack_encoder_feed_decoder(&enc, (const uint8_t *)ds.data,
                                       ds.len) != 0) ok = 0;
        if (enc.known_received != enc.insert_count || enc.insert_count == 0)
            ok = 0;
        /* Stream cancellation frees a blocked-stream slot. */
        ds.len = 0;
        if (qpack_encode_stream_cancel(&ds, 4) != 0) ok = 0;
        if (qpack_encoder_feed_decoder(&enc, (const uint8_t *)ds.data,
                                       ds.len) != 0) ok = 0;
        buffer_free(&ds);
        /* Increment beyond insert_count is a decoder stream error. */
        ds.len = 0;
        if (qpack_encode_insert_count_increment(&ds, 1) != 0) ok = 0;
        if (qpack_encoder_feed_decoder(&enc, (const uint8_t *)ds.data,
                                       ds.len) == 0) ok = 0;
        buffer_free(&ds);
        qpack_encoder_destroy(&enc);
        qpack_decoder_destroy(&d2);
        pos = 0;
        (void)pos;
    }
    check(ok, "qpack-dynamic-encoder-blocked");
}

static void test_errors(void) {
    int ok = 1;

    /* Encoder stream: capacity above max, capacity 0 insert, bad static idx. */
    {
        QpackDecoder dec;
        uint8_t cap_over[] = { 0x3f, 0xbd, 0x01 }; /* capacity 220 > max 64 */
        uint8_t ins_at_zero[] = { 0xc0, 0x00 };    /* insert with cap 0 */
        uint8_t bad_static[] = { 0xff, 0x24, 0x00 }; /* static idx 99 */
        uint8_t over_cap_entry[] = {
            0x3f, 0x21, /* set capacity 64 */
            0x4a, 0x63, 'u','s','t','o','m','-','k','e','y', 0x0c,
            'c','u','s','t','o','m','-','v','a','l','u','e' /* size 54 <=64 ok */
        };
        qpack_decoder_init(&dec, 64);
        if (qpack_decoder_feed_encoder(&dec, cap_over, sizeof(cap_over)) == 0)
            ok = 0;
        qpack_decoder_destroy(&dec);

        qpack_decoder_init(&dec, 64);
        if (qpack_decoder_feed_encoder(&dec, ins_at_zero, sizeof(ins_at_zero)) == 0)
            ok = 0;
        qpack_decoder_destroy(&dec);

        qpack_decoder_init(&dec, 64);
        if (qpack_decoder_feed_encoder(&dec, bad_static, sizeof(bad_static)) == 0)
            ok = 0;
        qpack_decoder_destroy(&dec);

        qpack_decoder_init(&dec, 64);
        if (qpack_decoder_feed_encoder(&dec, over_cap_entry,
                                       sizeof(over_cap_entry)) != 0)
            ok = 0;
        if (dec.insert_count != 1 || dec.size != 54) ok = 0;
        qpack_decoder_destroy(&dec);
    }

    /* Section errors: invalid static index, invalid required insert count,
     * invalid sign/delta base, blocked, Huffman error, list limit. */
    {
        QpackDecoder dec;
        HHeader h[4];
        size_t n = 0;
        uint64_t req = 0;
        static const uint8_t bad_static[] = { 0x00, 0x00, 0xff, 0x24 };
        static const uint8_t over_wrap[] = { 0x0d, 0x00 };
        static const uint8_t bad_sign[] = { 0x03, 0x82 };
        static const uint8_t blocked[] = { 0x02, 0x00 };
        static const uint8_t bad_huff[] = { 0x00, 0x00, 0x51, 0x81, 0xff };
        static const uint8_t big_field[] = {
            0x00, 0x00, 0x51, 0x0a, 'a','b','c','d','e','f','g','h','i','j'
        };
        qpack_decoder_init(&dec, 220);
        if (qpack_decoder_decode_section(&dec, bad_static, sizeof(bad_static),
                                         h, 4, &n, 0, &req) == 0) ok = 0;
        if (qpack_decoder_decode_section(&dec, over_wrap, sizeof(over_wrap),
                                         h, 4, &n, 0, &req) == 0) ok = 0;
        if (qpack_decoder_decode_section(&dec, bad_sign, sizeof(bad_sign),
                                         h, 4, &n, 0, &req) == 0) ok = 0;
        if (qpack_decoder_decode_section(&dec, blocked, sizeof(blocked),
                                         h, 4, &n, 0, &req) != QPACK_ERR_BLOCKED)
            ok = 0;
        if (qpack_decoder_decode_section(&dec, bad_huff, sizeof(bad_huff),
                                         h, 4, &n, 0, &req) == 0) ok = 0;
        if (qpack_decoder_decode_section(&dec, big_field, sizeof(big_field),
                                         h, 4, &n, 16, &req) == 0) ok = 0;
        qpack_decoder_destroy(&dec);
    }
    check(ok, "qpack-error-paths");
}

int main(void) {
    test_static_table();
    test_nbits_strings();
    test_rfc9204_b1();
    test_rfc9204_b2_to_b5();
    test_encoder_static_and_roundtrip();
    test_encoder_stream_partial_feed();
    test_decoder_stream_instructions();
    test_dynamic_encoder();
    test_errors();
    if (failures) {
        fprintf(stderr, "%d QPACK test(s) failed\n", failures);
        return 1;
    }
    return 0;
}
