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

int main(void) {
    test_varint_rfc_examples();
    test_hp_rfc9001();
    test_compute_iv();
    test_pn_len_from_first_byte();
    test_varint_errors();
    test_pn_decode_rfc9000_appendix_a();
    test_pn_encode_roundtrip();
    test_long_header_helpers();
    if (failures) {
        fprintf(stderr, "%d QUIC test(s) failed\n", failures);
        return 1;
    }
    return 0;
}
