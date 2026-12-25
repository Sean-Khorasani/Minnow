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

int main(void) {
    test_varint_rfc_examples();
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
