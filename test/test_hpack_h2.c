/* Unit tests for RFC 7541 HPACK and RFC 9113 HTTP/2 frame codec.
 *
 * Uses official RFC 7541 Appendix C vectors (test/hpack_vectors.h, extracted
 * verbatim from https://www.rfc-editor.org/rfc/rfc7541.txt).
 * Prints one "UNIT-PASS <group>" line per passing group (used by
 * test/run_tests.sh as individual suite checks) and exits nonzero on failure.
 */
#include "hpack.h"
#include "http2.h"
#include "hpack_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static int bytes_eq(const void *a, const void *b, size_t n) {
    return n == 0 || memcmp(a, b, n) == 0;
}

static int check_headers_and_table(const HpackVector *v, const HHeader *hdr,
                                   size_t hcount, const Hpack *hp) {
    size_t i;
    if (hcount != v->header_count) {
        fprintf(stderr, "  [%s] header count: got %zu want %u\n",
                v->id, hcount, v->header_count);
        return 0;
    }
    for (i = 0; i < hcount; i++) {
        size_t nl = strlen(v->headers[i][0]);
        size_t vl = strlen(v->headers[i][1]);
        if (hdr[i].name_len != nl || hdr[i].value_len != vl ||
            !bytes_eq(hdr[i].name, v->headers[i][0], nl) ||
            !bytes_eq(hdr[i].value, v->headers[i][1], vl)) {
            fprintf(stderr, "  [%s] header %zu mismatch (got '%.*s': '%.*s')\n",
                    v->id, i, (int)hdr[i].name_len, hdr[i].name,
                    (int)hdr[i].value_len, hdr[i].value);
            return 0;
        }
    }
    if (hpack_table_size(hp) != v->table_size ||
        hpack_table_count(hp) != v->table_count) {
        fprintf(stderr, "  [%s] table size/count got %zu/%zu want %u/%u\n",
                v->id, hpack_table_size(hp), hpack_table_count(hp),
                v->table_size, v->table_count);
        return 0;
    }
    for (i = 0; i < v->table_count; i++) {
        /* Inspect internal newest-first array through hpack struct. */
        const HDynamicEntry *de = &hp->dynamic[i];
        size_t nl = strlen(v->table[i][0]), vl = strlen(v->table[i][1]);
        if (de->name_len != nl || de->value_len != vl ||
            memcmp(de->name, v->table[i][0], nl) ||
            memcmp(de->value, v->table[i][1], vl)) {
            fprintf(stderr, "  [%s] table[%zu] mismatch\n", v->id, i);
            return 0;
        }
    }
    return 1;
}

static HpackField to_field(const char *n, const char *v, int no_index) {
    HpackField f;
    f.name = n; f.name_len = strlen(n);
    f.value = v; f.value_len = strlen(v);
    f.no_index = no_index;
    return f;
}

static int test_hpack_int(void) {
    int ok = 1;
    uint8_t buf[64];
    int n;
    size_t pos, val;

    /* RFC 7541 C.1: 10 (5-bit), 1337 (5-bit), 42 (8-bit). */
    n = hpack_encode_int(buf, sizeof(buf), 0, 5, 10);
    if (n != 1 || buf[0] != 0x0a) { fprintf(stderr, "c1.1 fail n=%d b0=%02x\n", n, buf[0]); ok = 0; }
    n = hpack_encode_int(buf, sizeof(buf), 0, 5, 1337);
    if (n != 3 || buf[0] != 0x1f || buf[1] != 0x9a || buf[2] != 0x0a) { fprintf(stderr, "c1.2 fail n=%d %02x %02x %02x\n", n, buf[0], buf[1], buf[2]); ok = 0; }
    n = hpack_encode_int(buf, sizeof(buf), 0, 8, 42);
    if (n != 1 || buf[0] != 0x2a) ok = 0;

    /* Round-trip across prefixes and high bits. */
    {
        static const size_t vals[] = {0, 1, 10, 30, 31, 32, 126, 127, 128,
                                      255, 256, 1337, 65535, 1048576, 2147483647};
        unsigned pbits;
        size_t i;
        for (pbits = 1; pbits <= 8; pbits++) {
            for (i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
                uint8_t hb = pbits <= 6 ? 0x40u : (pbits == 7 ? 0x80u : 0u);
                n = hpack_encode_int(buf, sizeof(buf), hb, pbits, vals[i]);
                pos = 0;
                if (n <= 0 || hpack_decode_int(buf, (size_t)n, &pos, pbits, &val) ||
                    val != vals[i] || pos != (size_t)n ||
                    (buf[0] & ~((1u << pbits) - 1u)) != hb) {
                    fprintf(stderr, "  int rt fail pbits=%u val=%zu\n", pbits, vals[i]);
                    ok = 0;
                }
            }
        }
    }
    /* Truncated multi-byte integer and excessive continuation. */
    buf[0] = 0x1f; pos = 0;
    if (hpack_decode_int(buf, 1, &pos, 5, &val) == 0) { fprintf(stderr, "trunc ok unexpectedly\n"); ok = 0; }
    {
        uint8_t over[] = {0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
        pos = 0;
        if (hpack_decode_int(over, sizeof(over), &pos, 5, &val) == 0) { fprintf(stderr, "over decode unexpectedly succeeded val=%zu\n", val); ok = 0; }
    }
    return ok;
}

static int test_hpack_huffman(void) {
    /* Literal for "www.example.com" from RFC C.4.1: 8c + 12 Huffman bytes. */
    static const uint8_t huff_lit[] = {
        0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
    };
    static const uint8_t allbytes[256] = {
#define B8(x) x, x+1, x+2, x+3, x+4, x+5, x+6, x+7
        B8(0), B8(8), B8(16), B8(24), B8(32), B8(40), B8(48), B8(56),
        B8(64), B8(72), B8(80), B8(88), B8(96), B8(104), B8(112), B8(120),
        B8(128), B8(136), B8(144), B8(152), B8(160), B8(168), B8(176), B8(184),
        B8(192), B8(200), B8(208), B8(216), B8(224), B8(232), B8(240), B8(248)
#undef B8
    };
    int ok = 1;
    size_t pos = 0, out_len = 0;
    char *out = NULL;
    Buffer enc = {0};

    if (hpack_decode_str(huff_lit, sizeof(huff_lit), &pos, &out, &out_len, 0) ||
        out_len != 15 || memcmp(out, "www.example.com", 15)) {
        ok = 0;
    }
    free(out); out = NULL;

    if (hpack_encode_str(&enc, "www.example.com", 15, 1)) ok = 0;
    if (enc.len != sizeof(huff_lit) || memcmp(enc.data, huff_lit, enc.len)) ok = 0;
    buffer_free(&enc);

    /* Round-trip all 256 octet values (including NUL) with Huffman enabled. */
    if (hpack_encode_str(&enc, (const char *)allbytes, 256, 1)) ok = 0;
    pos = 0;
    if (hpack_decode_str((const uint8_t *)enc.data, enc.len, &pos, &out, &out_len, 4096) ||
        out_len != 256 || memcmp(out, allbytes, 256) || pos != enc.len) ok = 0;
    free(out);
    buffer_free(&enc);

    /* Bad Huffman padding (non-zero trailing bits) must fail.
     * 0x07 Huffman encodes 5 bits '00000' + 3 ones? Build non-ones pad:
     * symbol '0' (48) has code 0x0 (5 zero bits); byte 00000 010 -> pad '010'
     * contains non-one bit -> invalid. Encoded literal: len=1 (H=1) => 0x81, byte 0x02. */
    {
        static const uint8_t badpad[] = {0x81, 0x02};
        pos = 0;
        if (hpack_decode_str(badpad, sizeof(badpad), &pos, &out, &out_len, 0) == 0) {
            ok = 0;
            free(out);
        }
    }
    /* String length claims more bytes than available. */
    {
        static const uint8_t trunc[] = {0x05, 'a', 'b'};
        pos = 0;
        if (hpack_decode_str(trunc, sizeof(trunc), &pos, &out, &out_len, 0) == 0) {
            ok = 0;
            free(out);
        }
    }
    return ok;
}

static int decode_seq(size_t first, size_t last, size_t table_max,
                      int encoder_huffman, int check_exact_encode) {
    Hpack dec, enc;
    size_t i;
    int ok = 1;
    hpack_init(&dec, table_max);
    hpack_init(&enc, table_max);

    for (i = first; i <= last; i++) {
        const HpackVector *v = &hp_vectors[i];
        HHeader hdr[64];
        size_t hcount = 0, k;
        if (hpack_decode(&dec, v->wire, v->wire_len, hdr, 64, &hcount,
                         65536) != 0) {
            fprintf(stderr, "  decode failed for %s\n", v->id);
            ok = 0;
            break;
        }
        if (!check_headers_and_table(v, hdr, hcount, &dec)) ok = 0;
        hpack_headers_free(hdr, hcount);

        {
            Hpack rt_e, rt_d;
            HpackField ef[64];
            Buffer eb = {0};
            HHeader rh[64]; size_t rc_n = 0, k2;
            for (k2 = 0; k2 < v->header_count; k2++) {
                ef[k2].name = v->headers[k2][0];
                ef[k2].name_len = strlen(v->headers[k2][0]);
                ef[k2].value = v->headers[k2][1];
                ef[k2].value_len = strlen(v->headers[k2][1]);
                ef[k2].no_index = 0;
            }
            hpack_init(&rt_e, table_max); hpack_init(&rt_d, table_max);
            if (hpack_encode(&eb, &rt_e, ef, v->header_count, 1) ||
                hpack_decode(&rt_d, (const uint8_t *)eb.data, eb.len, rh, 64, &rc_n, 65536) ||
                rc_n != v->header_count) ok = 0;
            else {
                for (k2 = 0; k2 < rc_n; k2++)
                    if (strcmp(rh[k2].name, v->headers[k2][0]) ||
                        strcmp(rh[k2].value, v->headers[k2][1])) ok = 0;
            }
            hpack_headers_free(rh, rc_n);
            buffer_free(&eb);
            hpack_destroy(&rt_e); hpack_destroy(&rt_d);
        }
        if (check_exact_encode) {
            HpackField fields[64];
            Buffer encbuf = {0};
            for (k = 0; k < v->header_count; k++) {
                fields[k].name = v->headers[k][0];
                fields[k].name_len = strlen(v->headers[k][0]);
                fields[k].value = v->headers[k][1];
                fields[k].value_len = strlen(v->headers[k][1]);
                fields[k].no_index = 0;
            }
            if (hpack_encode(&encbuf, &enc, fields, v->header_count,
                             encoder_huffman) != 0 ||
                encbuf.len != v->wire_len ||
                memcmp(encbuf.data, v->wire, v->wire_len) != 0) {
                fprintf(stderr, "  encoder bytes differ for %s (got %zu want %u)\n",
                        v->id, encbuf.len, v->wire_len);
                ok = 0;
            }
            buffer_free(&encbuf);
        }
    }
    hpack_destroy(&dec);
    hpack_destroy(&enc);
    return ok;
}

static int test_hpack_rfc_vectors(void) {
    int ok = 1;
    /* hp_vectors order: C.2.1..C.2.4 (0..3), C.3.1..3 (4..6),
     * C.4.1..3 (7..9), C.5.1..3 (10..12), C.6.1..3 (13..15). */
    if (!decode_seq(0, 0, 4096, 0, 0)) ok = 0; /* C.2 examples are independent */
    if (!decode_seq(1, 1, 4096, 0, 0)) ok = 0;
    if (!decode_seq(2, 2, 4096, 0, 0)) ok = 0;
    if (!decode_seq(3, 3, 4096, 0, 0)) ok = 0;
    if (!decode_seq(4, 6, 4096, 0, 1)) ok = 0;      /* C.3 without Huffman */
    if (!decode_seq(7, 9, 4096, 1, 1)) ok = 0;      /* C.4 with Huffman */
    if (!decode_seq(10, 12, 256, 0, 0)) ok = 0;     /* C.5 responses (256 cap) */
    if (!decode_seq(13, 15, 256, 1, 0)) ok = 0;     /* C.6 responses Huffman */

    return ok;
}

static int test_hpack_errors(void) {
    Hpack h;
    HHeader hdr[8];
    size_t count = 99;
    int ok = 1;

    hpack_init(&h, 4096);
    /* Index 0 invalid. */
    {
        static const uint8_t bad0[] = {0x80};
        if (hpack_decode(&h, bad0, sizeof(bad0), hdr, 8, &count, 4096) == 0 || count != 0) ok = 0;
    }
    /* Out-of-range index 100. */
    {
        static const uint8_t badidx[] = {0xe4};
        count = 99;
        if (hpack_decode(&h, badidx, sizeof(badidx), hdr, 8, &count, 4096) == 0 || count != 0) ok = 0;
    }
    /* Dynamic table size update after a header representation. */
    {
        static const uint8_t late_upd[] = {0x82, 0x20};
        count = 99;
        if (hpack_decode(&h, late_upd, sizeof(late_upd), hdr, 8, &count, 4096) == 0 || count != 0) ok = 0;
    }
    /* Table size update above SETTINGS max_allowed_size. */
    hpack_set_max_table_size(&h, 256);
    {
        /* 300 on 5-bit prefix: 300-31 = 269 -> 0x8d 0x02 */
        static const uint8_t big_upd[] = {0x3f, 0x8d, 0x02};
        count = 99;
        if (hpack_decode(&h, big_upd, sizeof(big_upd), hdr, 8, &count, 4096) == 0 || count != 0) ok = 0;
    }
    /* List size cap enforcement (static index 4 = ':path: /' adds 32+5+1=38). */
    hpack_set_max_table_size(&h, 4096);
    {
        static const uint8_t two_hdrs[] = {0x82, 0x84};
        count = 99;
        if (hpack_decode(&h, two_hdrs, sizeof(two_hdrs), hdr, 8, &count, 50) == 0 || count != 0) ok = 0;
        /* Also outcap = 1 must reject two headers cleanly. */
        count = 99;
        if (hpack_decode(&h, two_hdrs, sizeof(two_hdrs), hdr, 1, &count, 4096) == 0 || count != 0) ok = 0;
    }
    hpack_destroy(&h);
    return ok;
}

static int test_hpack_validate(void) {
    HHeader good[5], bad[8];
    int ok = 1;
    size_t i;

#define SET_HH(arr, idx, n, v) do { \
    (arr)[idx].name = (char *)(n); (arr)[idx].name_len = strlen(n); \
    (arr)[idx].value = (char *)(v); (arr)[idx].value_len = strlen(v); \
} while (0)
    SET_HH(good, 0, ":method", "GET");
    SET_HH(good, 1, ":scheme", "https");
    SET_HH(good, 2, ":path", "/x");
    SET_HH(good, 3, ":authority", "example.com");
    SET_HH(good, 4, "user-agent", "Unit/1.0");
    if (hpack_validate_request(good, 5, 0)) ok = 0;

    /* Missing :scheme on GET. */
    for (i = 0; i < 5; i++) bad[i] = good[i];
    bad[1] = bad[4];
    if (hpack_validate_request(bad, 4, 0) == 0) ok = 0;
    /* Pseudo after regular. */
    memcpy(bad, good, sizeof(good));
    bad[0] = good[4]; bad[4] = good[0];
    if (hpack_validate_request(bad, 5, 0) == 0) ok = 0;
    /* Uppercase header name. */
    memcpy(bad, good, sizeof(good));
    SET_HH(bad, 4, "User-Agent", "Unit/1.0");
    if (hpack_validate_request(bad, 5, 0) == 0) ok = 0;
    /* Connection header. */
    memcpy(bad, good, sizeof(good));
    SET_HH(bad, 4, "connection", "keep-alive");
    if (hpack_validate_request(bad, 5, 0) == 0) ok = 0;
    /* TE not trailers. */
    memcpy(bad, good, sizeof(good));
    SET_HH(bad, 4, "te", "gzip");
    if (hpack_validate_request(bad, 5, 0) == 0) ok = 0;
    /* Value with trailing space. */
    memcpy(bad, good, sizeof(good));
    SET_HH(bad, 4, "x-test", "abc ");
    if (hpack_validate_request(bad, 5, 0) == 0) ok = 0;
    /* TE trailers passes. */
    memcpy(bad, good, sizeof(good));
    SET_HH(bad, 4, "te", "trailers");
    if (hpack_validate_request(bad, 5, 0)) ok = 0;

    /* Extended CONNECT (RFC 8441). */
    memcpy(bad, good, sizeof(good));
    SET_HH(bad, 0, ":method", "CONNECT");
    SET_HH(bad, 4, ":protocol", "websocket");
    {
        HHeader conn5[5];
        memcpy(conn5, bad, sizeof(bad[0]) * 5);
        /* Put :protocol right after pseudo headers (index 4 is before regular user-agent replaced) */
        if (hpack_validate_request(conn5, 5, 1) != 0) {
            /* :authority was index 3, :protocol index 4 -> valid pseudo order. */
            ok = 0;
        }
        if (hpack_validate_request(conn5, 5, 0) == 0) ok = 0; /* not allowed when flag off */
    }

    /* Plain CONNECT (:method + :authority only). */
    {
        HHeader plain[2];
        SET_HH(plain, 0, ":method", "CONNECT");
        SET_HH(plain, 1, ":authority", "example.com:443");
        if (hpack_validate_request(plain, 2, 0) != 0) ok = 0;
    }
#undef SET_HH
    return ok;
}

static int test_h2_parse_valid(void) {
    H2Conn *h2 = http2_conn_create(100, 65536);
    uint8_t wire[512];
    size_t wlen = 0, consumed = 0, pos = 0;
    H2Frame f;
    int ok = 1, stage = 1;

    if (!h2) return 0;

    /* 1) Zero-length DATA with END_STREAM on stream 1. */
    {
        Buffer b = {0};
        uint8_t raw8[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        if (http2_pack_frame(&b, H2_FRAME_DATA, H2_FLAG_END_STREAM, 1, NULL, 0) ||
            http2_pack_frame(&b, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, NULL, 0) ||
            http2_pack_ping(&b, 0, raw8)) { buffer_free(&b); http2_conn_destroy(h2); return 0; }
        memcpy(wire, b.data, b.len); wlen = b.len; buffer_free(&b);
    }
    if (http2_frame_parse(h2, wire + pos, wlen - pos, &consumed, &f) != 1 ||
        f.type != H2_FRAME_DATA || f.payload_len != 0 || f.end_stream != 1 || consumed != 9) ok = 0;
    pos += consumed;
    h2->settings_ack_pending = 0;
    if (http2_frame_parse(h2, wire + pos, wlen - pos, &consumed, &f) != 1 ||
        f.type != H2_FRAME_SETTINGS || f.ack != 1 || h2->settings_ack_pending != 0) ok = 0;
    pos += consumed;
    if (http2_frame_parse(h2, wire + pos, wlen - pos, &consumed, &f) != 1 ||
        f.type != H2_FRAME_PING || f.payload_len != 8) ok = 0;
    pos += consumed;
    if (pos != wlen) ok = 0;

    if (!ok) { fprintf(stderr, "  h2 valid stage 1 failed\n"); http2_conn_destroy(h2); return 0; }
    stage = 2;
    /* Incomplete frames must return 0 without setting last_error. */
    {
        Buffer b = {0};
        static const uint8_t data3[] = "abc";
        http2_pack_frame(&b, H2_FRAME_DATA, 0, 3, data3, 3);
        if (http2_frame_parse(h2, (const uint8_t *)b.data, 5, &consumed, &f) != 0 || consumed != 0) ok = 0;
        if (http2_frame_parse(h2, (const uint8_t *)b.data, b.len - 1, &consumed, &f) != 0 || consumed != 0) ok = 0;
        if (http2_frame_parse(h2, (const uint8_t *)b.data, b.len, &consumed, &f) != 1 || f.data_len != 3 || memcmp(f.data, "abc", 3)) ok = 0;
        if (h2->last_error != 0) ok = 0;
        buffer_free(&b);
    }

    if (!ok) { fprintf(stderr, "  h2 valid stage 2 failed\n"); http2_conn_destroy(h2); return 0; }
    stage = 3;
    /* PADDED DATA and PADDED+PRIORITY HEADERS layout. */
    {
        uint8_t pdata[7] = {3, 'a', 'b', 'c', 0, 0, 0};
        Buffer b = {0};
        http2_pack_frame(&b, H2_FRAME_DATA, H2_FLAG_PADDED, 5, pdata, sizeof(pdata));
        if (http2_frame_parse(h2, (const uint8_t *)b.data, b.len, &consumed, &f) != 1 ||
            f.pad_len != 3 || f.data_len != 3 || memcmp(f.data, "abc", 3)) {
            fprintf(stderr, "  padded data fail rc/len: pad=%zu dlen=%zu\n", f.pad_len, f.data_len);
            ok = 0;
        }
        buffer_free(&b);

        {
            /* Pad Length=2, Priority(dep=5|excl, weight=10), "xyz", 2 pad bytes */
            uint8_t hpay[11] = {2, 0x80, 0, 0, 5, 10, 'x', 'y', 'z', 0, 0};
            http2_pack_frame(&b, H2_FRAME_HEADERS, H2_FLAG_PADDED | H2_FLAG_PRIORITY, 7, hpay, sizeof(hpay));
            int rc = http2_frame_parse(h2, (const uint8_t *)b.data, b.len, &consumed, &f);
            if (rc != 1 || f.priority_dep != 5 || f.priority_exclusive != 1 || f.priority_weight != 10 ||
                f.hdr_block_len != 3 || memcmp(f.hdr_block, "xyz", 3) || f.pad_len != 2) {
                fprintf(stderr, "  padded+pri fail rc=%d dep=%u excl=%d w=%u hlen=%zu pad=%zu last_err=%u\n",
                        rc, f.priority_dep, f.priority_exclusive, f.priority_weight,
                        f.hdr_block_len, f.pad_len, http2_last_error(h2));
                ok = 0;
            }
            buffer_free(&b);
        }
    }

    if (!ok) { fprintf(stderr, "  h2 valid stage 3 failed\n"); http2_conn_destroy(h2); return 0; }
    stage = 4;
    /* Unknown frame type 0xf0 must be ignored (return 1 with payload). */
    {
        Buffer b = {0};
        http2_pack_frame(&b, 0xf0, 0x42, 99, "future", 6);
        if (http2_frame_parse(h2, (const uint8_t *)b.data, b.len, &consumed, &f) != 1 ||
            f.type != 0xf0 || f.payload_len != 6 || memcmp(f.payload, "future", 6)) ok = 0;
        buffer_free(&b);
    }

    if (!ok) { fprintf(stderr, "  h2 valid stage %d failed\n", stage); http2_conn_destroy(h2); return ok; }

    /* RFC 9218 PRIORITY_UPDATE frame (type 0x10 on stream 0). */
    {
        Buffer b = {0};
        uint8_t payload[16];
        memset(payload, 0, 4);
        payload[3] = 5; /* Prioritized Element ID 5 */
        memcpy(payload + 4, "u=1, i", 6);
        if (http2_pack_frame(&b, H2_FRAME_PRIORITY_UPDATE, 0, 0, payload, 10) ||
            http2_frame_parse(h2, (const uint8_t *)b.data, b.len, &consumed,
                              &f) != 1 ||
            f.type != H2_FRAME_PRIORITY_UPDATE || f.priority_element != 5 ||
            f.priority_field_len != 6 ||
            memcmp(f.priority_field, "u=1, i", 6) != 0)
            ok = 0;
        buffer_free(&b);
        if (ok) {
            int err0 = h2->last_error;
            /* Too-short PRIORITY_UPDATE is FRAME_SIZE_ERROR; stream != 0 is
             * PROTOCOL_ERROR. */
            Buffer bad = {0};
            http2_pack_frame(&bad, H2_FRAME_PRIORITY_UPDATE, 0, 0, payload, 3);
            if (http2_frame_parse(h2, (const uint8_t *)bad.data, bad.len,
                                  &consumed, &f) != -1 ||
                h2->last_error != H2_ERR_FRAME_SIZE_ERROR)
                ok = 0;
            h2->last_error = err0;
            buffer_free(&bad);
            if (ok) {
                http2_pack_frame(&bad, H2_FRAME_PRIORITY_UPDATE, 0, 5,
                                 payload, 10);
                if (http2_frame_parse(h2, (const uint8_t *)bad.data, bad.len,
                                      &consumed, &f) != -1 ||
                    h2->last_error != H2_ERR_PROTOCOL_ERROR)
                    ok = 0;
                buffer_free(&bad);
            }
        }
        if (!ok) fprintf(stderr, "  h2 priority-update stage failed\n");
    }
    http2_conn_destroy(h2);
    return ok;
}

static int test_h2_parse_errors(void) {
    int ok = 1;
    /* Helper macro runs a fresh H2Conn parse and checks rc=-1 and error code. */
#define EXPECT_ERR(frame, flen, ecode) do { \
    H2Conn *hc = http2_conn_create(100, 65536); \
    size_t cc = 123; H2Frame ff; \
    if (!hc || http2_frame_parse(hc, (const uint8_t *)(frame), (flen), &cc, &ff) != -1 || \
        http2_last_error(hc) != (ecode)) { fprintf(stderr, "  EXPECT_ERR fail line %d rc/last_err=%u want=%d\n", __LINE__, hc ? http2_last_error(hc) : 9999, (int)(ecode)); ok = 0; } \
    http2_conn_destroy(hc); \
} while (0)

    {
        uint8_t ping_bad_sid[17] = {0, 0, 8, H2_FRAME_PING, 0, 0, 0, 0, 1};
        EXPECT_ERR(ping_bad_sid, sizeof(ping_bad_sid), H2_ERR_PROTOCOL_ERROR);
    }
    {
        uint8_t set_odd[14] = {0, 0, 5, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0};
        EXPECT_ERR(set_odd, sizeof(set_odd), H2_ERR_FRAME_SIZE_ERROR);
    }
    {
        /* SETTINGS ENABLE_PUSH=2 invalid; ENABLE_PUSH=0/1 legal from client */
        uint8_t ep[15] = {0, 0, 6, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2};
        EXPECT_ERR(ep, sizeof(ep), H2_ERR_PROTOCOL_ERROR);
        uint8_t ep0[15] = {0, 0, 6, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0};
        H2Conn *hc = http2_conn_create(100, 65536);
        size_t cc = 0; H2Frame ff;
        if (http2_frame_parse(hc, ep0, sizeof(ep0), &cc, &ff) != 1 ||
            hc->peer_enable_push != 0) ok = 0;
        http2_conn_destroy(hc);
    }
    {
        /* SETTINGS INITIAL_WINDOW_SIZE > 2^31-1 */
        uint8_t iw[15] = {0, 0, 6, H2_FRAME_SETTINGS, 0, 0, 0, 0, 0, 0, 4, 0x80, 0, 0, 0};
        EXPECT_ERR(iw, sizeof(iw), H2_ERR_FLOW_CONTROL_ERROR);
    }
    {
        /* WINDOW_UPDATE increment 0 on connection */
        uint8_t wu[13] = {0, 0, 4, H2_FRAME_WINDOW_UPDATE, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        H2Conn *hc = http2_conn_create(100, 65536);
        H2Frame ff; size_t cc = 0;
        if (http2_frame_parse(hc, wu, sizeof(wu), &cc, &ff) != -1 ||
            hc->err_is_stream || http2_last_error(hc) != H2_ERR_PROTOCOL_ERROR) ok = 0;
        http2_conn_destroy(hc);
        wu[8] = 3;
        hc = http2_conn_create(100, 65536);
        if (http2_frame_parse(hc, wu, sizeof(wu), &cc, &ff) != -1 ||
            !hc->err_is_stream || hc->err_stream_id != 3) ok = 0;
        http2_conn_destroy(hc);
    }
    {
        /* Frame larger than local max (16384) rejected from header alone. */
        uint8_t big[9] = {0, 0x40, 1, H2_FRAME_DATA, 0, 0, 0, 0, 1}; /* 16385 */
        H2Conn *hc = http2_conn_create(100, 65536);
        H2Frame ff; size_t cc = 0;
        if (http2_frame_parse(hc, big, sizeof(big), &cc, &ff) != -1 ||
            http2_last_error(hc) != H2_ERR_FRAME_SIZE_ERROR) ok = 0;
        http2_conn_destroy(hc);
    }
    {
        /* HEADERS self-dependency stream 3 -> dep 3 */
        uint8_t hp[14] = {0, 0, 5, H2_FRAME_HEADERS, 0x20, 0, 0, 0, 3, 0, 0, 0, 3, 15};
        EXPECT_ERR(hp, sizeof(hp), H2_ERR_PROTOCOL_ERROR);
    }
    {
        /* SETTINGS stream_id != 0 */
        uint8_t sp[9] = {0, 0, 0, H2_FRAME_SETTINGS, 0, 0, 0, 0, 1};
        EXPECT_ERR(sp, sizeof(sp), H2_ERR_PROTOCOL_ERROR);
    }
    /* SETTINGS INITIAL_WINDOW_SIZE delta + peer max frame application. */
    {
        H2Conn *hc = http2_conn_create(100, 65536);
        uint16_t ids[2] = {H2_SETTINGS_INITIAL_WINDOW_SIZE, H2_SETTINGS_MAX_FRAME_SIZE};
        uint32_t vals[2] = {1000, 32768};
        Buffer b = {0}; size_t cc = 0; H2Frame ff;
        http2_pack_settings(&b, ids, vals, 2);
        if (http2_frame_parse(hc, (const uint8_t *)b.data, b.len, &cc, &ff) != 1 ||
            hc->peer_initial_window_size != 1000 ||
            hc->peer_max_frame_size != 32768 ||
            hc->stream_window_delta != (int64_t)1000 - 65535 ||
            hc->settings_ack_pending != 1) ok = 0;
        buffer_free(&b);
        http2_conn_destroy(hc);
    }
#undef EXPECT_ERR
    return ok;
}

static int test_h2_build_roundtrip(void) {
    int ok = 1;
    H2Conn *hc = http2_conn_create(100, 65536);
    Hpack dec;
    HpackField fields[3];
    Buffer wire = {0}, hbb = {0};
    size_t pos = 0, consumed = 0;
    H2Frame f;
    char *bigv;
    size_t big_len = 18000, bpos = 0;

    hpack_init(&dec, 4096);
    bigv = malloc(big_len + 1);
    if (!bigv) { hpack_destroy(&dec); http2_conn_destroy(hc); return 0; }
    memset(bigv, 'x', big_len);
    bigv[big_len] = 0;

    fields[0] = to_field(":status", "200", 0);
    fields[1].name = "x-big"; fields[1].name_len = 5;
    fields[1].value = bigv; fields[1].value_len = big_len; fields[1].no_index = 1;
    fields[2] = to_field("content-type", "application/json", 0);

    /* Force split by packing max_frame_size (function clamps min to 16384,
     * and bigv ~18000 ensures at least 2 frames). */
    if (http2_pack_headers(&hc->hpack_enc, &wire, 1, 1, fields, 3, 16384, 1)) ok = 0;

    /* Collect HEADERS + CONTINUATION fragments. */
    while (pos < wire.len) {
        int prc = http2_frame_parse(hc, (const uint8_t *)wire.data + pos,
                                    wire.len - pos, &consumed, &f);
        if (prc != 1) { ok = 0; break; }
        if (f.type == H2_FRAME_HEADERS) {
            if (!f.end_stream) ok = 0;
            if (buffer_append(&hbb, f.hdr_block, f.hdr_block_len)) ok = 0;
        } else if (f.type == H2_FRAME_CONTINUATION) {
            if (buffer_append(&hbb, f.hdr_block, f.hdr_block_len)) ok = 0;
        } else {
            ok = 0;
        }
        pos += consumed;
    }
    {
        HHeader out[8];
        size_t ocount = 0;
        if (hpack_decode(&dec, (const uint8_t *)hbb.data, hbb.len, out, 8, &ocount, 65536) ||
            ocount != 3 ||
            strcmp(out[0].name, ":status") || strcmp(out[0].value, "200") ||
            out[1].name_len != 5 || memcmp(out[1].name, "x-big", 5) ||
            out[1].value_len != big_len || memcmp(out[1].value, bigv, big_len)) {
            ok = 0;
        }
        hpack_headers_free(out, ocount);
        (void)bpos;
    }

    /* Preface partial/full/mismatch. */
    if (http2_preface_partial((const uint8_t *)"PRI * HTTP", 10) != 0 ||
        http2_preface_partial((const uint8_t *)H2_PREFACE, H2_PREFACE_LEN) != 1 ||
        http2_preface_partial((const uint8_t *)"POST /", 6) != -1) ok = 0;

    free(bigv);
    buffer_free(&wire);
    buffer_free(&hbb);
    hpack_destroy(&dec);
    http2_conn_destroy(hc);
    return ok;
}

static void report(const char *group, int ok) {
    if (ok) {
        printf("UNIT-PASS %s\n", group);
    } else {
        printf("UNIT-FAIL %s\n", group);
        failures++;
    }
}

int main(void) {
    report("hpack-int", test_hpack_int());
    report("hpack-huffman", test_hpack_huffman());
    report("hpack-rfc-vectors", test_hpack_rfc_vectors());
    report("hpack-errors", test_hpack_errors());
    report("hpack-validate", test_hpack_validate());
    report("h2-frame-parse-valid", test_h2_parse_valid());
    report("h2-frame-parse-errors", test_h2_parse_errors());
    report("h2-frame-build-roundtrip", test_h2_build_roundtrip());
    return failures ? 1 : 0;
}
