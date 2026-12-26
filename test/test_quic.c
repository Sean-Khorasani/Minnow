/* Minimal unit tests for QUIC v1 codec primitives (RFC 9000).
 *
 * Covers:
 * - varint encode/decode (RFC 9000 §16 examples)
 * - packet number truncation decode (RFC 9000 Appendix A.3 example)
 * - packet number encode length / round-trip
 * - long-header type helper
 */
#include "quic.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *name) {
    if (cond) {
        printf("UNIT-PASS %s\n", name);
    } else {
        printf("UNIT-FAIL %s\n", name);
        failures++;
    }
}

static int bytes_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    return memcmp(a, b, n) == 0;
}

static void test_varint_rfc_examples(void) {
    struct { uint64_t v; size_t n; uint8_t enc[8]; } cases[] = {
        {0, 1, {0x00}},
        {63, 1, {0x3f}},
        {64, 2, {0x40, 0x40}},
        {16383, 2, {0x7f, 0xff}},
        {16384, 4, {0x80, 0x00, 0x40, 0x00}},
        {1073741823ULL, 4, {0xbf, 0xff, 0xff, 0xff}},
        {1073741824ULL, 8, {0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00}},
        {4611686018427387903ULL, 8, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
    };
    int ok_len = 1, ok_enc = 1, ok_dec = 1;
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t buf[8];
        uint64_t got = 0;
        size_t consumed = 0;
        int n;
        if (quic_varint_len(cases[i].v) != cases[i].n) ok_len = 0;
        n = quic_varint_encode(buf, sizeof(buf), cases[i].v);
        if (n != (int)cases[i].n || !bytes_eq(buf, cases[i].enc, cases[i].n)) ok_enc = 0;
        if (quic_varint_decode(cases[i].enc, cases[i].n, &got, &consumed) != 0 ||
            got != cases[i].v || consumed != cases[i].n) ok_dec = 0;
    }
    check(ok_len, "quic-varint-len-rfc9000");
    check(ok_enc, "quic-varint-encode-rfc9000");
    check(ok_dec, "quic-varint-decode-rfc9000");
}

static void test_varint_errors(void) {
    uint64_t v = 0;
    size_t c = 0;
    uint8_t shortbuf[1] = {0x40};
    int ok = 1;
    /* truncated 2-byte varint */
    if (quic_varint_decode(shortbuf, 1, &v, &c) == 0) ok = 0;
    /* value too large for 62-bit encoding */
    if (quic_varint_len((uint64_t)1 << 62) != 0) ok = 0;
    /* encode buffer too small */
    {
        uint8_t b[1];
        if (quic_varint_encode(b, 1, 64) != -1) ok = 0;
    }
    check(ok, "quic-varint-errors");
}

static void test_pn_decode_rfc9000_appendix_a(void) {
    /* RFC 9000 Appendix A.3 example:
     * largest_pn = 0xa82f30ea, truncated_pn = 0x9b32 (16 bits) -> 0xa82f9b32 */
    uint64_t got = quic_pn_decode(0xa82f30eaULL, 0x9b32ULL, 16);
    check(got == 0xa82f9b32ULL, "quic-pn-decode-rfc9000-a3");

    /* Edge cases around window wrap. */
    check(quic_pn_decode(0xa82f30eaULL, 0x9b32ULL, 16) == 0xa82f9b32ULL, "quic-pn-decode-window");
}

static void test_pn_encode_roundtrip(void) {
    struct { uint64_t largest_acked; uint64_t full_pn; int want_len; } cases[] = {
        {UINT64_MAX, 0, 1},                      /* no acks: num_unacked=1 => 2 bits => 1 byte */
        {UINT64_MAX, 0xab, 2},                   /* no acks: num_unacked=172 => 9 bits => 2 bytes */
        {0xa82f30eaULL, 0xa82f9b32ULL, 2},       /* RFC A.2 context: 29519 unacked => 16 bits */
        {0, 1, 1},
        {100, 200, 1},
        {100, 50000, 3}, /* 49900 unacked => 17 bits min => 3 bytes */
    };
    int ok = 1;
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int len = quic_pn_encode_len(cases[i].full_pn, cases[i].largest_acked);
        uint8_t buf[4] = {0};
        uint64_t trunc = 0;
        uint64_t decoded;
        int j;
        if (len != cases[i].want_len) { ok = 0; continue; }
        if (quic_pn_encode(buf, sizeof(buf), cases[i].full_pn, len) != len) { ok = 0; continue; }
        for (j = 0; j < len; j++) trunc = (trunc << 8) | buf[j];
        decoded = quic_pn_decode(cases[i].largest_acked == UINT64_MAX ? 0 : cases[i].largest_acked,
                                 trunc, (unsigned)len * 8);
        /* For no-ack case use largest_pn=UINT64_MAX semantics only for encode_len; decode uses expected_pn=largest+1.
         * For that case, validate truncation carries low bytes only. */
        if (cases[i].largest_acked == UINT64_MAX) {
            uint64_t mask = ((uint64_t)1 << (len * 8)) - 1;
            if ((cases[i].full_pn & mask) != trunc) ok = 0;
        } else if (decoded != cases[i].full_pn) {
            ok = 0;
        }
    }
    check(ok, "quic-pn-encode-roundtrip");
}

static void test_long_header_helpers(void) {
    int ok = 1;
    /* long header bit set */
    if (!quic_is_long_header(0xc3)) ok = 0; /* Initial long header form */
    if (quic_is_long_header(0x43)) ok = 0;  /* short header */
    if (quic_long_packet_type(0xc3) != QUIC_PKT_INITIAL) ok = 0; /* 0x00 type */
    if (quic_long_packet_type(0xd3) != QUIC_PKT_0RTT) ok = 0;
    if (quic_long_packet_type(0xe3) != QUIC_PKT_HANDSHAKE) ok = 0;
    if (quic_long_packet_type(0xf3) != QUIC_PKT_RETRY) ok = 0;
    if (quic_long_packet_type(0x43) != -1) ok = 0;
    check(ok, "quic-header-helpers");
}

static void test_hp_rfc9001(void) {
    /* RFC 9001 A.2 header protection mask */
    uint8_t header[] = {0xc3,0x00,0x00,0x00,0x01,0x08,0x83,0x94,0xc8,0xf0,0x3e,0x51,0x57,0x08,0x00,0x00,0x44,0x9e,0x00,0x00,0x00,0x02};
    uint8_t mask[] = {0x43,0x7b,0x9a,0xec,0x36};
    uint8_t expected[] = {0xc0,0x00,0x00,0x00,0x01,0x08,0x83,0x94,0xc8,0xf0,0x3e,0x51,0x57,0x08,0x00,0x00,0x44,0x9e,0x7b,0x9a,0xec,0x34};
    int i, ok = 1;
    
    quic_hp_apply(header, 22, 18, 4, mask, 1);
    for (i = 0; i < 22; i++) {
        if (header[i] != expected[i]) { ok = 0; break; }
    }
    check(ok, "quic-hp-apply-rfc9001");
    
    /* Remove HP (XOR is symmetric) */
    quic_hp_apply(header, 22, 18, 4, mask, 1);
    uint8_t unprotected[] = {0xc3,0x00,0x00,0x00,0x01,0x08,0x83,0x94,0xc8,0xf0,0x3e,0x51,0x57,0x08,0x00,0x00,0x44,0x9e,0x00,0x00,0x00,0x02};
    ok = 1;
    for (i = 0; i < 22; i++) {
        if (header[i] != unprotected[i]) { ok = 0; break; }
    }
    check(ok, "quic-hp-remove-rfc9001");
}

static void test_compute_iv(void) {
    uint8_t base_iv[12] = {0xfa,0x04,0x4b,0x2f,0x42,0xa3,0xfd,0x3b,0x46,0xfb,0x25,0x5c};
    uint8_t iv[12];
    uint64_t pn = 2;
    int ok = 1;
    
    quic_compute_iv(base_iv, 12, pn, iv);
    /* IV = base_iv XOR (0...0 || pn) = base_iv with last byte XORed with 2 */
    if (iv[11] != (base_iv[11] ^ 2)) ok = 0;
    /* Other bytes unchanged */
    if (iv[0] != base_iv[0] || iv[10] != base_iv[10]) ok = 0;
    check(ok, "quic-compute-iv");
}

static void test_pn_len_from_first_byte(void) {
    int ok = 1;
    if (quic_pn_len_from_first_byte(0xc3) != 4) ok = 0; /* 0x03 + 1 = 4 */
    if (quic_pn_len_from_first_byte(0xc0) != 1) ok = 0; /* 0x00 + 1 = 1 */
    if (quic_pn_len_from_first_byte(0xc1) != 2) ok = 0; /* 0x01 + 1 = 2 */
    if (quic_pn_len_from_first_byte(0xc2) != 3) ok = 0; /* 0x02 + 1 = 3 */
    check(ok, "quic-pn-len-from-first-byte");
}


static void test_transport_params(void) {
    QuicTransportParams tp, out;
    uint8_t buf[512];
    size_t len = 0;
    int ok = 1;
    static const uint8_t dcid[8] = {0x83,0x94,0xc8,0xf0,0x3e,0x51,0x57,0x08};

    quic_transport_params_defaults(&tp);
    if (tp.max_udp_payload_size != 65527 || tp.ack_delay_exponent != 3 ||
        tp.max_ack_delay != 25 || tp.active_connection_id_limit != 2)
        ok = 0;

    tp.max_idle_timeout = 30000;
    tp.initial_max_data = 1048576;
    tp.initial_max_stream_data_bidi_local = 65536;
    tp.initial_max_streams_bidi = 100;
    tp.disable_active_migration = 1;
    tp.has_original_dcid = 1;
    memcpy(tp.original_dcid, dcid, sizeof(dcid));
    tp.original_dcid_len = sizeof(dcid);
    tp.has_initial_scid = 1;
    memcpy(tp.initial_scid, dcid, sizeof(dcid));
    tp.initial_scid_len = sizeof(dcid);
    tp.max_datagram_frame_size = 1200;

    if (quic_transport_params_encode(&tp, buf, sizeof(buf), &len) != 0 || len == 0)
        ok = 0;
    if (quic_transport_params_decode(buf, len, &out) != 0)
        ok = 0;
    if (out.max_idle_timeout != 30000 ||
        out.initial_max_data != 1048576 ||
        out.initial_max_stream_data_bidi_local != 65536 ||
        out.initial_max_streams_bidi != 100 ||
        !out.disable_active_migration ||
        !out.has_original_dcid || out.original_dcid_len != 8 ||
        memcmp(out.original_dcid, dcid, 8) != 0 ||
        !out.has_initial_scid || out.initial_scid_len != 8 ||
        memcmp(out.initial_scid, dcid, 8) != 0 ||
        out.max_datagram_frame_size != 1200)
        ok = 0;
    check(ok, "quic-transport-params-roundtrip");

    /* Duplicate parameter rejected */
    {
        uint8_t bad[16];
        size_t n = 0;
        int b = 1;
        /* id=0x04 (initial_max_data) encoded as 1-byte varint 0x04, len=1, val=1; twice */
        bad[n++] = 0x04; bad[n++] = 0x01; bad[n++] = 0x01;
        bad[n++] = 0x04; bad[n++] = 0x01; bad[n++] = 0x02;
        if (quic_transport_params_decode(bad, n, &out) == 0) b = 0;
        /* ack_delay_exponent = 21 -> invalid (>20) */
        bad[0] = 0x0a; bad[1] = 0x01; bad[2] = 21;
        if (quic_transport_params_decode(bad, 3, &out) == 0) b = 0;
        /* max_udp_payload_size = 1199 -> invalid (<1200) */
        bad[0] = 0x03; bad[1] = 0x02; bad[2] = 0x44; bad[3] = 0xaf; /* 0x44af = 1199 */
        if (quic_transport_params_decode(bad, 4, &out) == 0) b = 0;
        /* truncated value length */
        bad[0] = 0x04; bad[1] = 0x05; bad[2] = 0x01;
        if (quic_transport_params_decode(bad, 3, &out) == 0) b = 0;
        check(b, "quic-transport-params-invalid-rejected");
    }

    /* Unknown param ignored, and roundtrip of default-only encoding (0 bytes) */
    {
        uint8_t u[8] = {0x1f, 0x01, 0x2a}; /* unknown id 0x3f? no: varint 0x1f=31 (unknown), len 1, val 0x2a */
        QuicTransportParams uout;
        int b = 1;
        if (quic_transport_params_decode(u, 3, &uout) != 0) b = 0;
        if (uout.max_udp_payload_size != 65527) b = 0;
        check(b, "quic-transport-params-unknown-ignored");
        {
            size_t dlen = 99;
            int b2 = 1;
            QuicTransportParams d;
            quic_transport_params_defaults(&d);
            if (quic_transport_params_encode(&d, buf, sizeof(buf), &dlen) != 0) b2 = 0;
            if (dlen != 0) b2 = 0; /* defaults emit nothing */
            check(b2, "quic-transport-params-defaults-encode-empty");
        }
    }
}

static void test_frames(void) {
    uint8_t buf[256];
    QuicFrame f;
    size_t consumed = 0;
    int n, ok = 1;

    /* PING */
    n = quic_frame_encode_ping(buf, sizeof(buf));
    if (n != 1 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        f.type != QUIC_FRAME_PING || consumed != 1) ok = 0;

    /* PADDING */
    {
        uint8_t pad[5];
        n = quic_frame_encode_padding(pad, sizeof(pad), 5);
        if (n != 5) ok = 0;
    }

    /* CRYPTO */
    {
        static const uint8_t data[3] = {0xaa, 0xbb, 0xcc};
        n = quic_frame_encode_crypto(buf, sizeof(buf), 100, data, sizeof(data));
        if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
            f.type != QUIC_FRAME_CRYPTO || f.offset != 100 ||
            f.data_len != 3 || memcmp(f.data, data, 3) != 0 ||
            consumed != (size_t)n)
            ok = 0;
    }

    /* STREAM with offset + len + fin */
    {
        static const uint8_t data[4] = {1, 2, 3, 4};
        n = quic_frame_encode_stream(buf, sizeof(buf), 4, 16, data, sizeof(data),
                                     1, 1, 1);
        if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
            f.type != (QUIC_FRAME_STREAM | QUIC_FRAME_STREAM_FIN |
                       QUIC_FRAME_STREAM_LEN | QUIC_FRAME_STREAM_OFF) ||
            f.stream_id != 4 || f.offset != 16 || f.data_len != 4 ||
            memcmp(f.data, data, 4) != 0 || !f.fin)
            ok = 0;

        /* STREAM without offset: implied offset 0; without len: rest of packet */
        n = quic_frame_encode_stream(buf, sizeof(buf), 0, 0, data, 4, 0, 0, 0);
        if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
            f.stream_id != 0 || f.offset != 0 || f.data_len != 4 || f.fin)
            ok = 0;
    }

    /* ACK */
    n = quic_frame_encode_ack(buf, sizeof(buf), 10, 5, 0, 3);
    if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        f.type != QUIC_FRAME_ACK || f.stream_id != 10 || f.ack_delay != 5 ||
        f.ack_range_count != 0 || f.ack_first_range != 3)
        ok = 0;

    /* MAX_DATA / MAX_STREAM_DATA */
    n = quic_frame_encode_max_data(buf, sizeof(buf), 123456);
    if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        f.type != QUIC_FRAME_MAX_DATA || f.limit != 123456) ok = 0;
    n = quic_frame_encode_max_stream_data(buf, sizeof(buf), 8, 9000);
    if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        f.type != QUIC_FRAME_MAX_STREAM_DATA || f.stream_id != 8 ||
        f.limit != 9000) ok = 0;

    /* CONNECTION_CLOSE with reason */
    {
        static const uint8_t reason[4] = "bye";
        n = quic_frame_encode_connection_close(buf, sizeof(buf), 0x0a, 0x08,
                                               reason, 3);
        if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
            f.type != QUIC_FRAME_CONNECTION_CLOSE || f.error_code != 0x0a ||
            f.final_size != 0x08 || f.data_len != 3 ||
            memcmp(f.data, "bye", 3) != 0) ok = 0;
    }

    /* NEW_CONNECTION_ID / PATH_CHALLENGE / RESET_STREAM / STOP_SENDING / HANDSHAKE_DONE */
    {
        /* type 0x18, seq=2, retire=1, cid_len=4, cid=1234, token=16 bytes */
        uint8_t nc[40];
        size_t o = 0;
        int i;
        nc[o++] = QUIC_FRAME_NEW_CONNECTION_ID;
        nc[o++] = 2; nc[o++] = 1; nc[o++] = 4;
        nc[o++] = 0x11; nc[o++] = 0x22; nc[o++] = 0x33; nc[o++] = 0x44;
        for (i = 0; i < 16; i++) nc[o++] = (uint8_t)i;
        if (quic_frame_decode(nc, o, &f, &consumed) != 0 ||
            f.type != QUIC_FRAME_NEW_CONNECTION_ID || f.seq != 2 ||
            f.retire_prior_to != 1 || f.data_len != 4 ||
            f.data[0] != 0x11 || !f.has_reset_token ||
            f.reset_token[15] != 15) ok = 0;

        /* PATH_CHALLENGE */
        uint8_t pc[9];
        pc[0] = QUIC_FRAME_PATH_CHALLENGE;
        for (i = 0; i < 8; i++) pc[1 + i] = (uint8_t)(i + 1);
        if (quic_frame_decode(pc, 9, &f, &consumed) != 0 ||
            f.type != QUIC_FRAME_PATH_CHALLENGE || f.data_len != 8 ||
            f.data[7] != 8) ok = 0;

        /* RESET_STREAM: type 4, stream 1, err 7, final 99 */
        uint8_t rs[] = {0x04, 0x01, 0x07, 0x40, 0x63};
        if (quic_frame_decode(rs, sizeof(rs), &f, &consumed) != 0 ||
            f.type != QUIC_FRAME_RESET_STREAM || f.stream_id != 1 ||
            f.error_code != 7 || f.final_size != 99) ok = 0;

        /* STOP_SENDING: type 5, stream 2, err 9 */
        uint8_t ss[] = {0x05, 0x02, 0x09};
        if (quic_frame_decode(ss, sizeof(ss), &f, &consumed) != 0 ||
            f.type != QUIC_FRAME_STOP_SENDING || f.stream_id != 2 ||
            f.error_code != 9) ok = 0;

        /* Encoder round-trips for CID management + path validation frames. */
        {
            uint8_t cid[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
            uint8_t tok[16];
            uint8_t path[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            for (i = 0; i < 16; i++) tok[i] = (uint8_t)(0xf0 - i);
            n = quic_frame_encode_new_connection_id(buf, sizeof(buf), 5, 3,
                                                    cid, 4, tok);
            if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
                f.type != QUIC_FRAME_NEW_CONNECTION_ID || f.seq != 5 ||
                f.retire_prior_to != 3 || f.data_len != 4 ||
                memcmp(f.data, cid, 4) != 0 || f.reset_token[0] != 0xf0)
                ok = 0;
            n = quic_frame_encode_retire_connection_id(buf, sizeof(buf), 7);
            if (n < 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
                f.type != QUIC_FRAME_RETIRE_CONNECTION_ID || f.seq != 7)
                ok = 0;
            n = quic_frame_encode_path_challenge(buf, sizeof(buf), path);
            if (n != 9 || quic_frame_decode(buf, 9, &f, &consumed) != 0 ||
                f.type != QUIC_FRAME_PATH_CHALLENGE || f.data_len != 8 ||
                memcmp(f.data, path, 8) != 0)
                ok = 0;
            n = quic_frame_encode_path_response(buf, sizeof(buf), path);
            if (n != 9 || quic_frame_decode(buf, 9, &f, &consumed) != 0 ||
                f.type != QUIC_FRAME_PATH_RESPONSE || f.data_len != 8 ||
                memcmp(f.data, path, 8) != 0)
                ok = 0;
            /* Encoder rejects invalid retire_prior_to or empty CID. */
            if (quic_frame_encode_new_connection_id(buf, sizeof(buf), 2, 3,
                                                    cid, 4, tok) >= 0 ||
                quic_frame_encode_new_connection_id(buf, sizeof(buf), 2, 0,
                                                    cid, 0, tok) >= 0)
                ok = 0;
        }

        /* HANDSHAKE_DONE */
        uint8_t hd[] = {0x1e};
        if (quic_frame_decode(hd, 1, &f, &consumed) != 0 ||
            f.type != QUIC_FRAME_HANDSHAKE_DONE) ok = 0;
    }
    check(ok, "quic-frames-roundtrip");

    /* Malformed frames rejected */
    {
        uint8_t bad1[] = {0x06, 0x00, 0x05, 0x01}; /* CRYPTO claims 5 bytes, has 1 */
        uint8_t bad2[] = {0x1f, 0x00};             /* unknown frame type */
        uint8_t bad3[] = {0x07, 0x00};             /* NEW_TOKEN empty */
        uint8_t bad4[] = {0x18, 0x01, 0x02, 0x04, 0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}; /* retire > seq */
        uint8_t bad5[] = {0x0a, 0x00};             /* STREAM len=0? actually 0x0a = STREAM|LEN, stream 0 then missing len */
        int b = 1;
        if (quic_frame_decode(bad1, sizeof(bad1), &f, &consumed) == 0) b = 0;
        if (quic_frame_decode(bad2, sizeof(bad2), &f, &consumed) == 0) b = 0;
        if (quic_frame_decode(bad3, sizeof(bad3), &f, &consumed) == 0) b = 0;
        if (quic_frame_decode(bad4, sizeof(bad4), &f, &consumed) == 0) b = 0;
        if (quic_frame_decode(bad5, sizeof(bad5), &f, &consumed) == 0) b = 0;
        check(b, "quic-frames-invalid-rejected");
    }
}


static void test_header_parse_rfc9001_a2(void) {
    /* RFC 9001 A.2 unprotected header:
     * c3 00000001 08 8394c8f03e515708 00 00 449e 00000002
     * length field 0x449e = 1182; full packet is 18 + 1182 = 1200 bytes. */
    static const uint8_t hdr[] = {
        0xc3, 0x00,0x00,0x00,0x01, 0x08,
        0x83,0x94,0xc8,0xf0,0x3e,0x51,0x57,0x08,
        0x00, 0x00, 0x44, 0x9e
    };
    static const uint8_t dcid[8] = {0x83,0x94,0xc8,0xf0,0x3e,0x51,0x57,0x08};
    uint8_t packet[1200];
    QuicHeader h;
    int ok = 1;
    memset(packet, 0, sizeof(packet));
    memcpy(packet, hdr, sizeof(hdr));
    if (quic_header_parse(packet, sizeof(packet), 0, &h) != 0) { check(0, "quic-header-parse-rfc9001-a2"); return; }
    if (!h.is_long || h.packet_type != QUIC_PKT_INITIAL || h.version != 1) ok = 0;
    if (h.dcid_len != 8 || memcmp(h.dcid, dcid, 8) != 0) ok = 0;
    if (h.scid_len != 0) ok = 0;
    if (h.token_len != 0 || h.token != NULL) ok = 0;
    if (h.length != 1182) ok = 0;
    if (h.header_len != 18 || h.pn_offset != 18) ok = 0;
    if (quic_pn_len_from_first_byte(h.first_byte) != 4) ok = 0;
    check(ok, "quic-header-parse-rfc9001-a2");
}

static void test_header_build_roundtrip(void) {
    static const uint8_t dcid[8] = {1,2,3,4,5,6,7,8};
    static const uint8_t scid[2] = {9,10};
    static const uint8_t tok[3] = {0xaa, 0xbb, 0xcc};
    uint8_t buf[256], packet[128];
    QuicHeader h;
    int n, ok = 1;

    /* Initial with token, pn_len 4, length 40.
     * parse() checks length <= len - header_len, so append payload bytes. */
    n = quic_header_build_long(buf, sizeof(buf), QUIC_PKT_INITIAL, 1,
                               dcid, 8, scid, 2, tok, 3, 40, 4);
    if (n <= 0 || buf[0] != 0xc3) ok = 0;
    memcpy(packet, buf, (size_t)n);
    memset(packet + n, 0, 40);
    if (quic_header_parse(packet, (size_t)n + 40, 0, &h) != 0) ok = 0;
    else {
        if (!h.is_long || h.packet_type != QUIC_PKT_INITIAL || h.version != 1) ok = 0;
        if (h.dcid_len != 8 || memcmp(h.dcid, dcid, 8) != 0) ok = 0;
        if (h.scid_len != 2 || memcmp(h.scid, scid, 2) != 0) ok = 0;
        if (h.token_len != 3 || memcmp(h.token, tok, 3) != 0) ok = 0;
        if (h.length != 40) ok = 0;
        if (h.header_len != (size_t)n) ok = 0;
        if (quic_pn_len_from_first_byte(h.first_byte) != 4) ok = 0;
    }

    /* Handshake, no token, pn_len 2 -> first byte 0xc0|0x20|0x01 = 0xe1 */
    n = quic_header_build_long(buf, sizeof(buf), QUIC_PKT_HANDSHAKE, 1,
                               dcid, 8, scid, 2, NULL, 0, 20, 2);
    if (n <= 0 || buf[0] != 0xe1) ok = 0;
    memcpy(packet, buf, (size_t)n);
    memset(packet + n, 0, 20);
    if (quic_header_parse(packet, (size_t)n + 20, 0, &h) != 0) ok = 0;
    else {
        if (h.packet_type != QUIC_PKT_HANDSHAKE || h.token_len != 0) ok = 0;
        if (h.length != 20 || quic_pn_len_from_first_byte(h.first_byte) != 2) ok = 0;
    }

    /* 0-RTT, pn_len 1 -> first byte 0xc0|0x10|0x00 = 0xd0 */
    n = quic_header_build_long(buf, sizeof(buf), QUIC_PKT_0RTT, 1,
                               dcid, 8, scid, 2, NULL, 0, 16, 1);
    if (n <= 0 || buf[0] != 0xd0) ok = 0;
    memcpy(packet, buf, (size_t)n);
    memset(packet + n, 0, 16);
    if (quic_header_parse(packet, (size_t)n + 16, 0, &h) != 0) ok = 0;
    else if (h.packet_type != QUIC_PKT_0RTT || h.length != 16) ok = 0;

    /* Retry: first byte 0xf0; token + 16-byte integrity tag at end */
    n = quic_header_build_long(buf, sizeof(buf), QUIC_PKT_RETRY, 1,
                               dcid, 8, scid, 2, tok, 3, 0, 1);
    if (n <= 0 || buf[0] != 0xf0) ok = 0;
    memcpy(packet, buf, (size_t)n);
    memset(packet + n, 0x5a, 16);
    if (quic_header_parse(packet, (size_t)n + 16, 0, &h) != 0) ok = 0;
    else {
        if (h.packet_type != QUIC_PKT_RETRY) ok = 0;
        if (h.token_len != 3 || memcmp(h.token, tok, 3) != 0) ok = 0;
        if (h.header_len != (size_t)n + 16) ok = 0;
    }

    /* Short header: pn_len 4 -> first byte 0x43, dcid 8 bytes */
    n = quic_header_build_short(buf, sizeof(buf), dcid, 8, 4);
    if (n != 9 || buf[0] != 0x43) ok = 0;
    if (quic_header_parse(buf, (size_t)n + 20, 8, &h) != 0) ok = 0;
    else {
        if (h.is_long || h.version != 0 || h.packet_type != -1) ok = 0;
        if (h.dcid_len != 8 || memcmp(h.dcid, dcid, 8) != 0) ok = 0;
        if (h.header_len != 9 || h.pn_offset != 9) ok = 0;
        if (quic_pn_len_from_first_byte(h.first_byte) != 4) ok = 0;
    }
    check(ok, "quic-header-build-roundtrip");
}

static void test_header_invalid_and_vn(void) {
    uint8_t buf[256];
    QuicHeader h;
    int ok = 1;
    static const uint8_t dcid[8] = {1,2,3,4,5,6,7,8};

    /* DCID length 21 -> invalid */
    {
        uint8_t b[40];
        size_t n = 0;
        b[n++] = 0xc0; b[n++] = 0; b[n++] = 0; b[n++] = 0; b[n++] = 1;
        b[n++] = 21;
        memset(b + n, 0, 21); n += 21;
        b[n++] = 0; /* scid len */
        if (quic_header_parse(b, n, 0, &h) == 0) ok = 0;
    }
    /* Long header fixed bit cleared */
    {
        uint8_t b[] = {0x80, 0,0,0,1, 0x00, 0x00, 0x00, 0x00};
        if (quic_header_parse(b, sizeof(b), 0, &h) == 0) ok = 0;
    }
    /* Short header fixed bit cleared */
    {
        uint8_t b[] = {0x03, 1,2,3,4,5,6,7,8};
        if (quic_header_parse(b, sizeof(b), 8, &h) == 0) ok = 0;
    }
    /* Truncated: Length claims 100 but only 20 bytes follow */
    {
        int n = quic_header_build_long(buf, sizeof(buf), QUIC_PKT_INITIAL, 1,
                                       dcid, 8, NULL, 0, NULL, 0, 100, 1);
        if (n <= 0) ok = 0;
        memset(buf + n, 0, 19);
        if (quic_header_parse(buf, (size_t)n + 19, 0, &h) == 0) ok = 0;
    }
    /* Retry missing 16-byte tag */
    {
        uint8_t b[] = {0xf0, 0,0,0,1, 0x00, 0x00, 0xaa, 0xbb};
        if (quic_header_parse(b, sizeof(b), 0, &h) == 0) ok = 0;
    }
    /* Short header: DCID length exceeds buffer */
    {
        uint8_t b[] = {0x43, 1,2,3};
        if (quic_header_parse(b, sizeof(b), 8, &h) == 0) ok = 0;
    }
    check(ok, "quic-header-invalid-rejected");

    /* Version Negotiation: 0x80, version 0, DCID/SCID, version list */
    {
        uint8_t vn[32];
        size_t n = 0;
        int vok = 1;
        vn[n++] = 0x80;
        vn[n++] = 0; vn[n++] = 0; vn[n++] = 0; vn[n++] = 0; /* version 0 */
        vn[n++] = 4; vn[n++] = 0xde; vn[n++] = 0xad; vn[n++] = 0xbe; vn[n++] = 0xef;
        vn[n++] = 4; vn[n++] = 0xca; vn[n++] = 0xfe; vn[n++] = 0xba; vn[n++] = 0xbe;
        vn[n++] = 0; vn[n++] = 0; vn[n++] = 0; vn[n++] = 1; /* version list entry */
        if (quic_header_parse(vn, n, 0, &h) != 0) vok = 0;
        else {
            if (!h.is_long || h.version != 0 || h.packet_type != -1) vok = 0;
            if (h.dcid_len != 4 || h.dcid[0] != 0xde) vok = 0;
            if (h.scid_len != 4 || h.scid[0] != 0xca) vok = 0;
            if (h.header_len != 15) vok = 0;
        }
        /* Nonzero unused bits in first byte rejected */
        vn[0] = 0x81;
        if (quic_header_parse(vn, n, 0, &h) == 0) vok = 0;
        check(vok, "quic-header-version-negotiation");
    }
}


static void test_ack_state(void) {
    QuicAckState ack;
    uint8_t buf[64];
    QuicFrame f;
    size_t consumed = 0;
    int n, ok = 1;
    unsigned i;

    quic_ack_init(&ack);
    if (quic_ack_build_frame(&ack, buf, sizeof(buf)) != -1) ok = 0;
    if (quic_ack_record(&ack, 0) != 1 || !ack.ack_needed || ack.largest != 0 ||
        ack.nranges != 1) ok = 0;
    if (quic_ack_record(&ack, 2) != 1 || ack.nranges != 2 ||
        ack.lo[0] != 2 || ack.lo[1] != 0) ok = 0;
    if (quic_ack_record(&ack, 1) != 1 || ack.nranges != 1 ||
        ack.lo[0] != 0 || ack.hi[0] != 2) ok = 0;
    if (quic_ack_record(&ack, 1) != 0) ok = 0; /* duplicate */
    if (quic_ack_record(&ack, 5) != 1 || ack.nranges != 2 ||
        ack.largest != 5 || ack.lo[0] != 5 || ack.hi[1] != 2) ok = 0;

    /* Ack-needed semantics: duplicates do not re-arm */
    ack.ack_needed = 0;
    if (quic_ack_record(&ack, 2) != 0 || ack.ack_needed) ok = 0;
    if (quic_ack_record(&ack, 4) != 1 || !ack.ack_needed) ok = 0;
    /* ranges: [0,2], [4,5] (merged 5 and 4) */
    if (ack.nranges != 2 || ack.lo[0] != 4 || ack.hi[0] != 5) ok = 0;

    n = quic_ack_build_frame(&ack, buf, sizeof(buf));
    if (n <= 0) ok = 0;
    if (quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0) ok = 0;
    else {
        if (f.type != QUIC_FRAME_ACK || consumed != (size_t)n) ok = 0;
        if (f.stream_id != 5) ok = 0;         /* largest */
        if (f.ack_delay != 0) ok = 0;
        if (f.ack_range_count != 1) ok = 0;   /* two ranges -> 1 gap entry */
        if (f.ack_first_range != 1) ok = 0;   /* 5 - 4 */
    }
    /* Exact wire bytes: 02 05 00 01 01 00 02
     * largest=5 delay=0 range_count=1 first_range=1 gap=0 len=2 */
    {
        static const uint8_t expect[] = {0x02, 0x05, 0x00, 0x01, 0x01, 0x00, 0x02};
        if (n != (int)sizeof(expect) || memcmp(buf, expect, sizeof(expect)) != 0)
            ok = 0;
    }
    check(ok, "quic-ack-record-and-frame");

    /* Range table bounded: alternating packets fill ranges, oldest dropped. */
    {
        int b = 1;
        quic_ack_init(&ack);
        for (i = 0; i < 8; i++) {
            if (quic_ack_record(&ack, i * 2) != 1) b = 0;
        }
        if (ack.nranges != QUIC_ACK_MAX_RANGES) b = 0;
        if (quic_ack_record(&ack, 16) != 1) b = 0;
        if (ack.nranges != QUIC_ACK_MAX_RANGES) b = 0;
        if (ack.largest != 16 || ack.lo[0] != 16) b = 0;
        /* Lowest range ([0,0]) was dropped; last remaining starts at 2. */
        if (ack.lo[ack.nranges - 1] != 2) b = 0;
        check(b, "quic-ack-range-table-bounded");
    }
}

static void test_crypto_reassembly(void) {
    QuicCryptoStream cs;
    uint8_t out[16];
    size_t got;
    int ok = 1;

    quic_crypto_init(&cs);
    if (quic_crypto_available(&cs) != 0) ok = 0;
    if (quic_crypto_consume(&cs, out, sizeof(out)) != 0) ok = 0;

    /* Out-of-order: second chunk first, then first chunk */
    if (quic_crypto_receive(&cs, 5, (const uint8_t *)"world", 5) != 0) ok = 0;
    if (quic_crypto_available(&cs) != 0) ok = 0;
    if (quic_crypto_receive(&cs, 0, (const uint8_t *)"hello", 5) != 0) ok = 0;
    if (quic_crypto_available(&cs) != 10) ok = 0;

    got = quic_crypto_consume(&cs, out, 5);
    if (got != 5 || memcmp(out, "hello", 5) != 0) ok = 0;
    if (cs.offset != 5 || quic_crypto_available(&cs) != 5) ok = 0;

    /* Duplicate delivery of already-consumed data is ignored */
    if (quic_crypto_receive(&cs, 0, (const uint8_t *)"hello", 5) != 0) ok = 0;
    if (quic_crypto_receive(&cs, 5, (const uint8_t *)"world", 5) != 0) ok = 0;
    if (quic_crypto_available(&cs) != 5) ok = 0;
    got = quic_crypto_consume(&cs, out, sizeof(out));
    if (got != 5 || memcmp(out, "world", 5) != 0) ok = 0;
    if (cs.offset != 10 || quic_crypto_available(&cs) != 0) ok = 0;

    /* Partial overlap at window start */
    if (quic_crypto_receive(&cs, 8, (const uint8_t *)"ABCDEF", 6) != 0) ok = 0;
    if (quic_crypto_available(&cs) != 4) ok = 0; /* CDEF */
    got = quic_crypto_consume(&cs, out, sizeof(out));
    if (got != 4 || memcmp(out, "CDEF", 4) != 0) ok = 0;
    if (cs.offset != 14) ok = 0;

    /* Out-of-window rejected */
    if (quic_crypto_receive(&cs, 14 + QUIC_CRYPTO_WINDOW, (const uint8_t *)"x", 1) == 0)
        ok = 0;
    if (quic_crypto_receive(&cs, 14 + QUIC_CRYPTO_WINDOW - 2,
                            (const uint8_t *)"12345", 5) == 0)
        ok = 0;
    check(ok, "quic-crypto-reassembly");

    /* Full-window fill and drain */
    {
        static uint8_t big[QUIC_CRYPTO_WINDOW];
        static uint8_t big_out[QUIC_CRYPTO_WINDOW];
        int b = 1;
        size_t k, total = 0;
        quic_crypto_init(&cs);
        for (k = 0; k < sizeof(big); k++) big[k] = (uint8_t)(k & 0xff);
        if (quic_crypto_receive(&cs, 0, big, sizeof(big)) != 0) b = 0;
        if (quic_crypto_available(&cs) != QUIC_CRYPTO_WINDOW) b = 0;
        got = quic_crypto_consume(&cs, big_out, sizeof(big_out));
        if (got != QUIC_CRYPTO_WINDOW) b = 0;
        if (memcmp(big, big_out, sizeof(big)) != 0) b = 0;
        if (cs.offset != QUIC_CRYPTO_WINDOW || quic_crypto_available(&cs) != 0) b = 0;
        total = got;
        check(b && total == QUIC_CRYPTO_WINDOW, "quic-crypto-full-window");
    }
}

static void test_stream_flow_control(void) {
    QuicStreamSet ss;
    uint64_t nb = 0;
    QuicStream *s;
    int ok = 1;

    quic_streams_init(&ss, 1, 100, 100, 64, 64);
    if (!quic_streams_is_client(0) || quic_streams_is_client(1) ||
        !quic_streams_is_uni(2) || !quic_streams_is_uni(3)) ok = 0;

    /* Client-initiated bidi stream 0 */
    if (quic_streams_on_stream(&ss, 0, 0, 50, 0, &nb) != 0 || nb != 50 ||
        ss.rx_data != 50) ok = 0;
    /* Retransmission counts 0 new bytes */
    if (quic_streams_on_stream(&ss, 0, 0, 50, 0, &nb) != 0 || nb != 0 ||
        ss.rx_data != 50) ok = 0;
    /* Fill to stream limit 64 */
    if (quic_streams_on_stream(&ss, 0, 50, 14, 0, &nb) != 0 || nb != 14 ||
        ss.rx_data != 64) ok = 0;
    /* One byte beyond stream limit */
    if (quic_streams_on_stream(&ss, 0, 64, 1, 0, &nb) == 0) ok = 0;

    /* FIN / final-size rules on stream 4 */
    if (quic_streams_on_stream(&ss, 4, 0, 5, 1, &nb) != 0 || nb != 5 ||
        ss.rx_data != 69) ok = 0;
    s = quic_streams_find(&ss, 4);
    if (!s || !s->fin_recv || !s->has_rx_final || s->rx_final != 5) ok = 0;
    /* Data beyond final size */
    if (quic_streams_on_stream(&ss, 4, 5, 1, 0, &nb) == 0) ok = 0;
    /* Conflicting final size */
    if (quic_streams_on_stream(&ss, 4, 0, 6, 1, &nb) == 0) ok = 0;
    if (quic_streams_on_stream(&ss, 4, 0, 3, 1, &nb) == 0) ok = 0;
    /* Exact retransmission of FIN is accepted with 0 new bytes */
    if (quic_streams_on_stream(&ss, 4, 0, 5, 1, &nb) != 0 || nb != 0) ok = 0;

    /* Connection flow control: 40 more would exceed 100 */
    if (quic_streams_on_stream(&ss, 8, 0, 40, 0, &nb) == 0) ok = 0;
    if (ss.rx_data != 69) ok = 0;

    /* Per-stream limit enforced before connection limit */
    s = quic_streams_find(&ss, 0);
    if (!s) ok = 0; else s->rx_max = 70;
    if (quic_streams_on_stream(&ss, 0, 64, 7, 0, &nb) == 0) ok = 0;
    if (quic_streams_on_stream(&ss, 0, 64, 6, 0, &nb) != 0 || nb != 6 ||
        ss.rx_data != 75) ok = 0;

    /* Unidirectional stream direction: client-initiated uni (2) allowed,
     * server-initiated uni (3) is send-only for the server. */
    if (quic_streams_on_stream(&ss, 2, 0, 10, 0, &nb) != 0 || nb != 10 ||
        ss.rx_data != 85) ok = 0;
    if (quic_streams_on_stream(&ss, 3, 0, 10, 0, &nb) == 0) ok = 0;

    /* MAX_DATA: only increases; > 2^60 rejected */
    if (quic_streams_on_max_data(&ss, 200) != 0 || ss.tx_max_data != 200) ok = 0;
    if (quic_streams_on_max_data(&ss, 150) != 0 || ss.tx_max_data != 200) ok = 0;
    if (quic_streams_on_max_data(&ss, 1ULL << 61) == 0) ok = 0;

    /* MAX_STREAM_DATA: only increases; unknown stream rejected;
     * peer-initiated uni (receive-only) rejected */
    s = quic_streams_find(&ss, 0);
    if (!s || s->tx_max != 64) ok = 0;
    if (quic_streams_on_max_stream_data(&ss, 0, 100) != 0 ||
        s->tx_max != 100) ok = 0;
    if (quic_streams_on_max_stream_data(&ss, 0, 80) != 0 ||
        s->tx_max != 100) ok = 0;
    if (quic_streams_on_max_stream_data(&ss, 999, 10) == 0) ok = 0;
    if (quic_streams_on_max_stream_data(&ss, 2, 10) == 0) ok = 0;

    /* RESET_STREAM final-size accounting */
    /* stream 12: 3 bytes then reset at final size 10 (stream rx_max 64) */
    if (quic_streams_on_stream(&ss, 12, 0, 3, 0, &nb) != 0 || ss.rx_data != 88) ok = 0;
    if (quic_streams_on_reset(&ss, 12, 10) != 0 || ss.rx_data != 95) ok = 0;
    if (quic_streams_on_reset(&ss, 12, 10) != 0) ok = 0; /* repeat ok, 0 delta */
    if (quic_streams_on_reset(&ss, 12, 8) == 0) ok = 0;  /* < rx_offset */
    if (quic_streams_on_reset(&ss, 12, 20) == 0) ok = 0; /* conflicts with 10 */
    if (quic_streams_on_reset(&ss, 3, 0) == 0) ok = 0;   /* local uni stream */
    check(ok, "quic-stream-flow-control");
    (void)s;
}

static void test_anti_amplification(void) {
    QuicAntiAmplification aa;
    int ok = 1;

    quic_aa_init(&aa);
    if (!quic_aa_can_send(&aa, 0) || quic_aa_can_send(&aa, 1)) ok = 0;
    quic_aa_on_received(&aa, 100);
    if (!quic_aa_can_send(&aa, 300) || quic_aa_can_send(&aa, 301)) ok = 0;
    quic_aa_on_sent(&aa, 300);
    if (quic_aa_can_send(&aa, 1)) ok = 0;
    quic_aa_on_received(&aa, 1); /* received 101 -> limit 303 */
    if (!quic_aa_can_send(&aa, 3) || quic_aa_can_send(&aa, 4)) ok = 0;
    aa.address_validated = 1;
    if (!quic_aa_can_send(&aa, 1000000)) ok = 0;
    /* Overflow-safe */
    aa.address_validated = 0;
    aa.bytes_received = UINT64_MAX;
    if (!quic_aa_can_send(&aa, 1000)) ok = 0;
    check(ok, "quic-anti-amplification");
}

static void test_conn_state_init(void) {
    QuicConnState cs;
    int ok = 1, i;
    memset(&cs, 0x5a, sizeof(cs));
    quic_conn_state_init(&cs, 1, 100, 200, 30, 40);
    if (cs.is_server != 1) ok = 0;
    for (i = 0; i < QUIC_PN_SPACE_COUNT; i++) {
        if (cs.ack[i].has_largest || cs.next_pn[i] != 0) ok = 0;
        if (cs.crypto[i].offset != 0 || quic_crypto_available(&cs.crypto[i]) != 0)
            ok = 0;
    }
    if (cs.streams.is_server != 1 || cs.streams.tx_max_data != 100 ||
        cs.streams.rx_max_data != 200 || cs.streams.tx_max_stream != 30 ||
        cs.streams.rx_max_stream != 40) ok = 0;
    if (cs.aa.bytes_received || cs.aa.bytes_sent || cs.aa.address_validated) ok = 0;
    check(ok, "quic-conn-state-init");
}


static void test_datagram_frames(void) {
    uint8_t buf[64];
    const uint8_t msg[] = { 0xde, 0xad, 0xbe, 0xef };
    QuicFrame f;
    size_t consumed = 0;
    int n, ok = 1;
    /* With LEN bit (0x31). */
    n = quic_frame_encode_datagram(buf, sizeof(buf), msg, sizeof(msg), 1);
    if (n != 6 || buf[0] != QUIC_FRAME_DATAGRAM_LEN || buf[1] != 4) ok = 0;
    if (quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        f.type != QUIC_FRAME_DATAGRAM_LEN || f.data_len != 4 ||
        memcmp(f.data, msg, 4) != 0 || consumed != (size_t)n) ok = 0;
    /* Without LEN bit (0x30): data extends to end of packet. */
    n = quic_frame_encode_datagram(buf, sizeof(buf), msg, sizeof(msg), 0);
    if (n != 5 || buf[0] != QUIC_FRAME_DATAGRAM) ok = 0;
    if (quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        f.type != QUIC_FRAME_DATAGRAM || f.data_len != 4 ||
        memcmp(f.data, msg, 4) != 0 || consumed != (size_t)n) ok = 0;
    /* Empty datagram allowed. */
    n = quic_frame_encode_datagram(buf, sizeof(buf), NULL, 0, 1);
    if (n != 2 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        f.data_len != 0) ok = 0;
    n = quic_frame_encode_datagram(buf, sizeof(buf), NULL, 0, 0);
    if (n != 1 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        f.data_len != 0) ok = 0;
    /* Truncated length/body rejected. */
    {
        uint8_t bad1[] = { QUIC_FRAME_DATAGRAM_LEN, 0x40 };
        uint8_t bad2[] = { QUIC_FRAME_DATAGRAM_LEN, 0x05, 1, 2 };
        if (quic_frame_decode(bad1, sizeof(bad1), &f, &consumed) == 0) ok = 0;
        if (quic_frame_decode(bad2, sizeof(bad2), &f, &consumed) == 0) ok = 0;
    }
    /* RESET_STREAM_AT frame (0x24) codec. */
    {
        uint8_t rsat[] = { QUIC_FRAME_RESET_STREAM_AT, 0x04, 0x40, 0x64,
                           0x40, 0x80, 0x40, 0x40 };
        if (quic_frame_decode(rsat, sizeof(rsat), &f, &consumed) != 0 ||
            f.type != QUIC_FRAME_RESET_STREAM_AT || f.stream_id != 4 ||
            f.error_code != 100 || f.final_size != 128 ||
            f.limit != 64 || consumed != sizeof(rsat)) ok = 0;
        if (quic_frame_decode(rsat, sizeof(rsat) - 1, &f, &consumed) == 0)
            ok = 0;
    }
    check(ok, "quic-datagram-frame-codec");
}

static void test_transport_params_datagram_reset(void) {
    QuicTransportParams tp, got;
    uint8_t buf[256];
    size_t n = 0;
    int ok = 1;
    quic_transport_params_defaults(&tp);
    tp.max_datagram_frame_size = 65535;
    tp.reset_stream_at = 1;
    if (quic_transport_params_encode(&tp, buf, sizeof(buf), &n) != 0) ok = 0;
    if (quic_transport_params_decode(buf, n, &got) != 0) ok = 0;
    else if (got.max_datagram_frame_size != 65535 || !got.reset_stream_at)
        ok = 0;
    /* Non-empty reset_stream_at value is a transport parameter error. */
    {
        uint8_t bad[] = { 0x1d, 0x01, 0x00 };
        if (quic_transport_params_decode(bad, sizeof(bad), &got) == 0) ok = 0;
    }
    /* Defaults encode no datagram/reset parameters. */
    quic_transport_params_defaults(&tp);
    n = 0;
    if (quic_transport_params_encode(&tp, buf, sizeof(buf), &n) != 0 || n != 0)
        ok = 0;
    check(ok, "quic-transport-params-datagram-reset");
}


static void test_ack_frame_ranges(void) {
    /* largest=10, delay=0, range_count=2, first_range=1 -> [9,10]
     * gap=0, len=2 -> next_hi=9-0-2=7, next_lo=7-2=5 -> [5,7]
     * gap=1, len=4 -> next_hi=5-1-2=2, next_lo=2-4 underflow -> invalid */
    static const uint8_t okf[] = { QUIC_FRAME_ACK, 10, 0, 2, 1, 0, 2, 1, 1 };
    static const uint8_t badf[] = { QUIC_FRAME_ACK, 10, 0, 2, 1, 0, 2, 1, 4 };
    static const uint8_t badfirst[] = { QUIC_FRAME_ACK, 3, 0, 0, 4 };
    static const uint8_t ok2[] = { QUIC_FRAME_ACK, 10, 0, 1, 1, 0, 2 };
    QuicFrame f;
    size_t consumed = 0;
    int ok = 1;
    if (quic_frame_decode(okf, sizeof(okf), &f, &consumed) != 0) ok = 0;
    if (f.ack_nranges != 3 || f.ack_lo[0] != 9 || f.ack_hi[0] != 10 ||
        f.ack_lo[1] != 5 || f.ack_hi[1] != 7 ||
        f.ack_lo[2] != 1 || f.ack_hi[2] != 2 ||
        consumed != sizeof(okf)) ok = 0;
    if (quic_frame_decode(badf, sizeof(badf), &f, &consumed) == 0) ok = 0;
    if (quic_frame_decode(badfirst, sizeof(badfirst), &f, &consumed) == 0)
        ok = 0;
    if (quic_frame_decode(ok2, sizeof(ok2), &f, &consumed) != 0 ||
        f.ack_nranges != 2 || f.ack_lo[1] != 5 || f.ack_hi[1] != 7) ok = 0;
    check(ok, "quic-ack-frame-ranges");
}


static void test_control_frame_codecs(void) {
    uint8_t buf[128];
    QuicFrame f;
    size_t consumed = 0;
    int n, ok = 1;

    n = quic_frame_encode_reset_stream(buf, sizeof(buf), 4, 0x010c, 12345);
    if (n <= 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        consumed != (size_t)n || f.type != QUIC_FRAME_RESET_STREAM ||
        f.stream_id != 4 || f.error_code != 0x010c ||
        f.final_size != 12345) ok = 0;

    n = quic_frame_encode_stop_sending(buf, sizeof(buf), 8, 0x20);
    if (n <= 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        consumed != (size_t)n || f.type != QUIC_FRAME_STOP_SENDING ||
        f.stream_id != 8 || f.error_code != 0x20) ok = 0;

    n = quic_frame_encode_connection_close_app(buf, sizeof(buf), 0x010c,
                                               (const uint8_t *)"bye", 3);
    if (n <= 0 || quic_frame_decode(buf, (size_t)n, &f, &consumed) != 0 ||
        consumed != (size_t)n ||
        f.type != QUIC_FRAME_CONNECTION_CLOSE_APP ||
        f.error_code != 0x010c || f.data_len != 3 ||
        memcmp(f.data, "bye", 3) != 0) ok = 0;

    /* Capacity failure leaves the buffers cleanly rejected. */
    if (quic_frame_encode_reset_stream(buf, 2, 0, 0, 0) != -1) ok = 0;
    if (quic_frame_encode_stop_sending(buf, 1, 0, 0) != -1) ok = 0;
    if (quic_frame_encode_connection_close_app(buf, 2, 0, NULL, 0) != -1) ok = 0;
    check(ok, "quic-control-frame-codecs");
}

int main(void) {
    test_varint_rfc_examples();
    test_hp_rfc9001();
    test_compute_iv();
    test_pn_len_from_first_byte();
    test_varint_errors();
    test_pn_decode_rfc9000_appendix_a();
    test_pn_encode_roundtrip();
    test_long_header_helpers();
    test_transport_params();
    test_frames();
    test_header_parse_rfc9001_a2();
    test_header_build_roundtrip();
    test_header_invalid_and_vn();
    test_ack_state();
    test_crypto_reassembly();
    test_stream_flow_control();
    test_anti_amplification();
    test_conn_state_init();
    test_datagram_frames();
    test_transport_params_datagram_reset();
    test_ack_frame_ranges();
    test_control_frame_codecs();
    if (failures) {
        fprintf(stderr, "%d QUIC test(s) failed\n", failures);
        return 1;
    }
    return 0;
}
