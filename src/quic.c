#include "quic.h"

#include "tls/quic_tls.h"

#include <string.h>

const uint8_t QUIC_INITIAL_SALT[QUIC_INITIAL_SALT_LEN] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
    0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a
};

int quic_derive_initial_keys(const uint8_t *dcid, size_t dcid_len, QuicInitialKeys *keys) {
    uint8_t initial_secret[32];
    size_t secret_len = 32;
    uint8_t client_secret[32], server_secret[32];

    if (!dcid || !keys) return -1;

    /* initial_secret = HKDF-Extract(initial_salt, dcid) */
    if (quic_tls_hkdf_extract(QUIC_HASH_SHA256, dcid, dcid_len,
                              QUIC_INITIAL_SALT, QUIC_INITIAL_SALT_LEN,
                              initial_secret, &secret_len) != 0)
        return -1;

    /* client_initial_secret = HKDF-Expand-Label(initial_secret, "client in", "", 32) */
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, initial_secret, secret_len,
                                   "client in", NULL, 0, client_secret, 32) != 0)
        return -1;

    /* server_initial_secret = HKDF-Expand-Label(initial_secret, "server in", "", 32) */
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, initial_secret, secret_len,
                                   "server in", NULL, 0, server_secret, 32) != 0)
        return -1;

    /* Client keys */
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, client_secret, 32, "quic key", NULL, 0,
                                   keys->client.key, 16) != 0)
        return -1;
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, client_secret, 32, "quic iv", NULL, 0,
                                   keys->client.iv, 12) != 0)
        return -1;
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, client_secret, 32, "quic hp", NULL, 0,
                                   keys->client.hp, 16) != 0)
        return -1;

    /* Server keys */
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, server_secret, 32, "quic key", NULL, 0,
                                   keys->server.key, 16) != 0)
        return -1;
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, server_secret, 32, "quic iv", NULL, 0,
                                   keys->server.iv, 12) != 0)
        return -1;
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, server_secret, 32, "quic hp", NULL, 0,
                                   keys->server.hp, 16) != 0)
        return -1;

    return 0;
}

/* --- varint (RFC 9000 §16) --- */

size_t quic_varint_len(uint64_t v) {
    if (v <= 63) return 1;
    if (v <= 16383) return 2;
    if (v <= 1073741823ULL) return 4;
    if (v <= 4611686018427387903ULL) return 8;
    return 0;
}

int quic_varint_encode(uint8_t *out, size_t out_len, uint64_t v) {
    size_t n = quic_varint_len(v);
    if (n == 0 || out_len < n) return -1;
    if (n == 1) {
        out[0] = (uint8_t)v;
    } else if (n == 2) {
        out[0] = (uint8_t)(0x40 | ((v >> 8) & 0x3f));
        out[1] = (uint8_t)(v & 0xff);
    } else if (n == 4) {
        out[0] = (uint8_t)(0x80 | ((v >> 24) & 0x3f));
        out[1] = (uint8_t)((v >> 16) & 0xff);
        out[2] = (uint8_t)((v >> 8) & 0xff);
        out[3] = (uint8_t)(v & 0xff);
    } else {
        out[0] = (uint8_t)(0xc0 | ((v >> 56) & 0x3f));
        out[1] = (uint8_t)((v >> 48) & 0xff);
        out[2] = (uint8_t)((v >> 40) & 0xff);
        out[3] = (uint8_t)((v >> 32) & 0xff);
        out[4] = (uint8_t)((v >> 24) & 0xff);
        out[5] = (uint8_t)((v >> 16) & 0xff);
        out[6] = (uint8_t)((v >> 8) & 0xff);
        out[7] = (uint8_t)(v & 0xff);
    }
    return (int)n;
}

int quic_varint_decode(const uint8_t *buf, size_t len, uint64_t *v, size_t *consumed) {
    uint8_t prefix;
    size_t n;
    uint64_t val;
    if (!buf || !v || len == 0) return -1;
    prefix = buf[0] >> 6;
    n = (size_t)1u << prefix;
    if (len < n) return -1;
    val = (uint64_t)(buf[0] & 0x3f);
    if (n == 2) {
        val = (val << 8) | buf[1];
    } else if (n == 4) {
        val = (val << 8) | buf[1];
        val = (val << 8) | buf[2];
        val = (val << 8) | buf[3];
    } else if (n == 8) {
        val = (val << 8) | buf[1];
        val = (val << 8) | buf[2];
        val = (val << 8) | buf[3];
        val = (val << 8) | buf[4];
        val = (val << 8) | buf[5];
        val = (val << 8) | buf[6];
        val = (val << 8) | buf[7];
    }
    *v = val;
    if (consumed) *consumed = n;
    return 0;
}

/* --- packet number encode/truncation (RFC 9000 Appendix A) --- */

int quic_pn_encode_len(uint64_t full_pn, uint64_t largest_acked) {
    uint64_t num_unacked;
    unsigned min_bits = 1;
    unsigned num_bytes;

    if (largest_acked == UINT64_MAX) {
        num_unacked = full_pn + 1;
    } else {
        if (full_pn <= largest_acked) return -1;
        num_unacked = full_pn - largest_acked;
    }
    if (num_unacked == 0) num_unacked = 1;
    {
        uint64_t t = num_unacked;
        min_bits = 0;
        while (t) { min_bits++; t >>= 1; }
    }
    min_bits += 1;
    num_bytes = (min_bits + 7) / 8;
    if (num_bytes < 1) num_bytes = 1;
    if (num_bytes > 4) num_bytes = 4;
    return (int)num_bytes;
}

int quic_pn_encode(uint8_t *out, size_t out_len, uint64_t full_pn, int pn_len) {
    int i;
    if (pn_len < 1 || pn_len > 4 || out_len < (size_t)pn_len) return -1;
    for (i = pn_len - 1; i >= 0; i--) {
        out[i] = (uint8_t)(full_pn & 0xff);
        full_pn >>= 8;
    }
    return pn_len;
}

uint64_t quic_pn_decode(uint64_t largest_pn, uint64_t truncated_pn, unsigned pn_nbits) {
    uint64_t expected_pn;
    uint64_t pn_win;
    uint64_t pn_hwin;
    uint64_t pn_mask;
    uint64_t candidate;

    if (pn_nbits == 0 || pn_nbits > 32) return truncated_pn;
    expected_pn = largest_pn + 1;
    pn_win = (pn_nbits >= 64) ? 0 : (1ULL << pn_nbits);
    if (pn_win == 0) return truncated_pn;
    pn_hwin = pn_win / 2;
    pn_mask = pn_win - 1;
    candidate = (expected_pn & ~pn_mask) | truncated_pn;
    if (candidate + pn_hwin <= expected_pn && candidate < ((uint64_t)1 << 62) - pn_win) {
        candidate += pn_win;
    }
    if (candidate > expected_pn + pn_hwin && candidate >= pn_win) {
        candidate -= pn_win;
    }
    return candidate;
}

/* --- header helpers --- */

int quic_is_long_header(uint8_t first_byte) {
    return (first_byte & 0x80) != 0;
}

int quic_long_packet_type(uint8_t first_byte) {
    if (!quic_is_long_header(first_byte)) return -1;
    return (int)((first_byte >> 4) & 0x03);
}
