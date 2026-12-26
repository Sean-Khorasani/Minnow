#include "quic.h"

#include "tls/quic_tls.h"

#include <stdlib.h>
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
    if (MF_UNLIKELY(!buf || !v || len == 0)) return -1;
    prefix = buf[0] >> 6;
    n = (size_t)1u << prefix;
    if (MF_UNLIKELY(len < n)) return -1;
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

/* --- Header protection (RFC 9001 §5.4) --- */

int quic_hp_apply(uint8_t *header, size_t header_len, int pn_offset, int pn_len,
                  const uint8_t *mask, int is_long) {
    int i;
    (void)header_len;
    if (is_long) {
        header[0] ^= (uint8_t)(mask[0] & 0x0f);
    } else {
        header[0] ^= (uint8_t)(mask[0] & 0x1f);
    }
    for (i = 0; i < pn_len; i++) {
        header[pn_offset + i] ^= mask[1 + i];
    }
    return 0;
}

void quic_compute_iv(const uint8_t *base_iv, size_t iv_len, uint64_t pn,
                     uint8_t *iv_out) {
    size_t i;
    memcpy(iv_out, base_iv, iv_len);
    /* XOR with packet number left-padded with zeros to iv_len */
    for (i = 0; i < 8 && i < iv_len; i++) {
        iv_out[iv_len - 1 - i] ^= (uint8_t)(pn >> (i * 8));
    }
}

int quic_pn_len_from_first_byte(uint8_t first_byte) {
    return (first_byte & 0x03) + 1;
}

/* --- Packet protection (RFC 9001 §5.1-5.4) --- */

int quic_derive_packet_keys(int hash, int aead, const uint8_t *secret,
                            size_t secret_len, QuicPacketKeys *out) {
    size_t key_len, hp_len;
    int hp;

    if (!secret || !out) return -1;
    switch (aead) {
    case QUIC_AEAD_AES128GCM:
        key_len = 16; hp = QUIC_HP_AES; hp_len = 16;
        break;
    case QUIC_AEAD_AES256GCM:
        key_len = 32; hp = QUIC_HP_AES; hp_len = 32;
        break;
    case QUIC_AEAD_CHACHA20POLY1305:
        key_len = 32; hp = QUIC_HP_CHACHA20; hp_len = 32;
        break;
    default:
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->aead = aead;
    out->hp = hp;
    out->key_len = key_len;
    out->hp_key_len = hp_len;
    if (quic_tls_hkdf_expand_label(hash, secret, secret_len, "quic key",
                                   NULL, 0, out->key, key_len) != 0)
        return -1;
    if (quic_tls_hkdf_expand_label(hash, secret, secret_len, "quic iv",
                                   NULL, 0, out->iv, 12) != 0)
        return -1;
    if (quic_tls_hkdf_expand_label(hash, secret, secret_len, "quic hp",
                                   NULL, 0, out->hp_key, hp_len) != 0)
        return -1;
    return 0;
}

int quic_update_packet_keys(int hash, int aead, const uint8_t *secret,
                            size_t secret_len, uint8_t *next_secret,
                            QuicPacketKeys *keys) {
    uint8_t next[48];
    size_t hlen, key_len;
    if (!secret || !next_secret || !keys) return -1;
    if (hash == QUIC_HASH_SHA256) hlen = 32;
    else if (hash == QUIC_HASH_SHA384) hlen = 48;
    else return -1;
    if (secret_len == 0) return -1;
    switch (aead) {
    case QUIC_AEAD_AES128GCM: key_len = 16; break;
    case QUIC_AEAD_AES256GCM:
    case QUIC_AEAD_CHACHA20POLY1305: key_len = 32; break;
    default: return -1;
    }
    if (quic_tls_hkdf_expand_label(hash, secret, secret_len, "quic ku",
                                   NULL, 0, next, hlen) != 0)
        return -1;
    if (quic_tls_hkdf_expand_label(hash, next, hlen, "quic key",
                                   NULL, 0, keys->key, key_len) != 0)
        return -1;
    if (quic_tls_hkdf_expand_label(hash, next, hlen, "quic iv",
                                   NULL, 0, keys->iv, 12) != 0)
        return -1;
    keys->key_len = key_len;
    memcpy(next_secret, next, hlen);
    return 0;
}

/* Apply/remove header protection XOR (symmetric). */
static void quic_hp_xor(uint8_t *pkt, int pn_offset, int pn_len,
                        const uint8_t mask[5], int is_long) {
    int i;
    pkt[0] ^= (uint8_t)(mask[0] & (is_long ? 0x0fu : 0x1fu));
    for (i = 0; i < pn_len; i++)
        pkt[pn_offset + i] ^= mask[1 + i];
}

int quic_packet_protect(const QuicPacketKeys *keys, int is_long,
                        uint64_t pn, int pn_len,
                        const uint8_t *header, size_t header_len,
                        int pn_offset,
                        const uint8_t *payload, size_t payload_len,
                        uint8_t *out, size_t cap, size_t *out_len) {
    uint8_t iv[12], sample[16], mask[5];
    size_t ct_len = 0, total;

    if (!keys || !header || !out || !out_len || pn_len < 1 || pn_len > 4)
        return -1;
    if (pn_offset < 0 || (size_t)pn_offset + (size_t)pn_len > header_len)
        return -1;
    if (header_len + payload_len + 16 > cap) return -1;

    memcpy(out, header, header_len);
    quic_compute_iv(keys->iv, 12, pn, iv);
    if (quic_tls_aead_seal(keys->aead, keys->key, keys->key_len, iv, 12,
                           header, header_len, payload, payload_len,
                           out + header_len, &ct_len) != 0)
        return -1;
    total = header_len + ct_len;
    /* RFC 9001 §5.4.2: the sample always starts 4 bytes after the start of
     * the packet number field (packet number is assumed to be 4 bytes). */
    if ((size_t)pn_offset + 4 + 16 > total) return -1;
    memcpy(sample, out + pn_offset + 4, 16);
    if (quic_tls_hp_mask(keys->hp, keys->hp_key, keys->hp_key_len,
                         sample, 16, mask, 5) != 0)
        return -1;
    quic_hp_xor(out, pn_offset, pn_len, mask, is_long);
    *out_len = total;
    return 0;
}

int quic_packet_unprotect(const QuicPacketKeys *keys, int is_long,
                          uint64_t largest_pn,
                          uint8_t *packet, size_t packet_len,
                          int pn_offset,
                          uint8_t *plaintext, size_t plaintext_cap,
                          size_t *plaintext_len,
                          uint64_t *pn_out, size_t *header_len_out) {
    uint8_t sample[16], mask[5], iv[12];
    uint8_t first;
    int pn_len, i;
    uint64_t truncated = 0, pn;
    size_t header_len, ct_len, pt_len;

    if (!keys || !packet || !plaintext_len || !pn_out || !header_len_out)
        return -1;
    if (pn_offset < 1 || (size_t)pn_offset + 4 + 16 > packet_len) return -1;
    memcpy(sample, packet + pn_offset + 4, 16);
    if (quic_tls_hp_mask(keys->hp, keys->hp_key, keys->hp_key_len,
                         sample, 16, mask, 5) != 0)
        return -1;
    first = (uint8_t)(packet[0] ^
                      (mask[0] & (is_long ? 0x0fu : 0x1fu)));
    pn_len = (first & 0x03) + 1;
    if ((size_t)pn_offset + (size_t)pn_len > packet_len) return -1;
    header_len = (size_t)pn_offset + (size_t)pn_len;
    ct_len = packet_len - header_len;
    if (ct_len < 16 || plaintext_cap < ct_len - 16) return -1;

    /* Header protection is symmetric: xor to remove, in place. */
    packet[0] = first;
    for (i = 0; i < pn_len; i++) {
        packet[pn_offset + i] ^= mask[1 + i];
        truncated = (truncated << 8) | packet[pn_offset + i];
    }
    pn = quic_pn_decode(largest_pn, truncated, (unsigned)pn_len * 8);
    quic_compute_iv(keys->iv, 12, pn, iv);
    if (quic_tls_aead_open(keys->aead, keys->key, keys->key_len, iv, 12,
                           packet, header_len,
                           packet + header_len, ct_len,
                           plaintext, &pt_len) != 0)
        return -1;
    *plaintext_len = pt_len;
    *pn_out = pn;
    *header_len_out = header_len;
    return 0;
}

/* Initial packets always use AES-128-GCM / SHA-256 keys derived from the
 * client-chosen Destination Connection ID (RFC 9001 §5.2). */
static void quic_initial_to_packet_keys(const QuicInitialCrypto *ic,
                                        QuicPacketKeys *out) {
    memset(out, 0, sizeof(*out));
    out->aead = QUIC_AEAD_AES128GCM;
    out->hp = QUIC_HP_AES;
    out->key_len = 16;
    out->hp_key_len = 16;
    memcpy(out->key, ic->key, 16);
    memcpy(out->iv, ic->iv, 12);
    memcpy(out->hp_key, ic->hp, 16);
}

int quic_protect_initial_packet(const uint8_t *dcid, size_t dcid_len,
                               uint64_t pn, int pn_len,
                               const uint8_t *payload, size_t payload_len,
                               const uint8_t *aad, size_t aad_len,
                               uint8_t *packet, size_t *out_len) {
    QuicInitialKeys ik;
    QuicPacketKeys k;
    int pn_offset;
    size_t cap;

    if (!dcid || !payload || !packet || !out_len || pn_len < 1 || pn_len > 4)
        return -1;
    if ((size_t)pn_len > aad_len) return -1;
    pn_offset = (int)aad_len - pn_len;
    cap = *out_len; /* capacity of packet on input */
    if (cap < aad_len + payload_len + 16) return -1;
    if (quic_derive_initial_keys(dcid, dcid_len, &ik) != 0) return -1;
    quic_initial_to_packet_keys(&ik.client, &k);
    return quic_packet_protect(&k, 1, pn, pn_len, aad, aad_len, pn_offset,
                               payload, payload_len, packet, cap, out_len);
}

int quic_unprotect_initial_packet(const uint8_t *dcid, size_t dcid_len,
                                 const uint8_t *packet, size_t packet_len,
                                 uint64_t *pn_out, uint8_t *payload_out,
                                 size_t *payload_len_out) {
    QuicInitialKeys ik;
    QuicPacketKeys k;
    QuicHeader h;
    uint8_t *copy;
    size_t hdr_len = 0, pt_len = 0;
    int rc = -1;

    if (!dcid || !packet || !pn_out || !payload_out || !payload_len_out)
        return -1;
    if (quic_header_parse(packet, packet_len, 0, &h) != 0) return -1;
    if (!h.is_long || h.version != QUIC_VERSION_V1 ||
        h.packet_type != QUIC_PKT_INITIAL)
        return -1;
    if (quic_derive_initial_keys(dcid, dcid_len, &ik) != 0) return -1;
    quic_initial_to_packet_keys(&ik.client, &k);
    if (*payload_len_out < packet_len) return -1; /* capacity check */
    copy = (uint8_t *)malloc(packet_len);
    if (!copy) return -1;
    memcpy(copy, packet, packet_len);
    rc = quic_packet_unprotect(&k, 1, 0, copy, packet_len, (int)h.pn_offset,
                               payload_out, *payload_len_out, &pt_len,
                               pn_out, &hdr_len);
    free(copy);
    if (rc == 0) *payload_len_out = pt_len;
    return rc;
}

/* --- Transport parameters (RFC 9000 §18) --- */

void quic_transport_params_defaults(QuicTransportParams *tp) {
    memset(tp, 0, sizeof(*tp));
    tp->max_udp_payload_size = 65527;
    tp->ack_delay_exponent = 3;
    tp->max_ack_delay = 25;
    tp->active_connection_id_limit = 2;
}

static int tp_put_varint(uint8_t *out, size_t cap, size_t *off, uint64_t v) {
    int n = quic_varint_encode(out + *off, cap - *off, v);
    if (n < 0) return -1;
    *off += (size_t)n;
    return 0;
}

static int tp_put_int(uint8_t *out, size_t cap, size_t *off,
                      uint64_t id, uint64_t v) {
    uint8_t val[8];
    int vl = quic_varint_encode(val, sizeof(val), v);
    if (vl < 0) return -1;
    if (tp_put_varint(out, cap, off, id) != 0) return -1;
    if (tp_put_varint(out, cap, off, (uint64_t)vl) != 0) return -1;
    if (cap - *off < (size_t)vl) return -1;
    memcpy(out + *off, val, (size_t)vl);
    *off += (size_t)vl;
    return 0;
}

static int tp_put_bytes(uint8_t *out, size_t cap, size_t *off,
                        uint64_t id, const uint8_t *data, size_t len) {
    if (tp_put_varint(out, cap, off, id) != 0) return -1;
    if (tp_put_varint(out, cap, off, (uint64_t)len) != 0) return -1;
    if (len == 0) return 0;
    if (cap - *off < len) return -1;
    memcpy(out + *off, data, len);
    *off += len;
    return 0;
}

int quic_transport_params_encode(const QuicTransportParams *tp,
                                 uint8_t *out, size_t cap, size_t *out_len) {
    size_t off = 0;

    if (!tp || !out || !out_len) return -1;
    if (tp->has_original_dcid) {
        if (tp->original_dcid_len > sizeof(tp->original_dcid) ||
            tp->original_dcid_len > 20) return -1;
        if (tp_put_bytes(out, cap, &off, QUIC_TP_ORIGINAL_DCID,
                         tp->original_dcid, tp->original_dcid_len) != 0)
            return -1;
    }
    if (tp->max_idle_timeout) {
        if (tp_put_int(out, cap, &off, QUIC_TP_MAX_IDLE_TIMEOUT,
                       tp->max_idle_timeout) != 0) return -1;
    }
    if (tp->has_stateless_reset_token) {
        if (tp_put_bytes(out, cap, &off, QUIC_TP_STATELESS_RESET_TOKEN,
                         tp->stateless_reset_token, 16) != 0) return -1;
    }
    if (tp->max_udp_payload_size != 65527) {
        if (tp->max_udp_payload_size < 1200) return -1;
        if (tp_put_int(out, cap, &off, QUIC_TP_MAX_UDP_PAYLOAD_SIZE,
                       tp->max_udp_payload_size) != 0) return -1;
    }
    if (tp->initial_max_data) {
        if (tp_put_int(out, cap, &off, QUIC_TP_INITIAL_MAX_DATA,
                       tp->initial_max_data) != 0) return -1;
    }
    if (tp->initial_max_stream_data_bidi_local) {
        if (tp_put_int(out, cap, &off, QUIC_TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                       tp->initial_max_stream_data_bidi_local) != 0) return -1;
    }
    if (tp->initial_max_stream_data_bidi_remote) {
        if (tp_put_int(out, cap, &off, QUIC_TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                       tp->initial_max_stream_data_bidi_remote) != 0) return -1;
    }
    if (tp->initial_max_stream_data_uni) {
        if (tp_put_int(out, cap, &off, QUIC_TP_INITIAL_MAX_STREAM_DATA_UNI,
                       tp->initial_max_stream_data_uni) != 0) return -1;
    }
    if (tp->initial_max_streams_bidi) {
        if (tp_put_int(out, cap, &off, QUIC_TP_INITIAL_MAX_STREAMS_BIDI,
                       tp->initial_max_streams_bidi) != 0) return -1;
    }
    if (tp->initial_max_streams_uni) {
        if (tp_put_int(out, cap, &off, QUIC_TP_INITIAL_MAX_STREAMS_UNI,
                       tp->initial_max_streams_uni) != 0) return -1;
    }
    if (tp->ack_delay_exponent != 3) {
        if (tp->ack_delay_exponent > 20) return -1;
        if (tp_put_int(out, cap, &off, QUIC_TP_ACK_DELAY_EXPONENT,
                       tp->ack_delay_exponent) != 0) return -1;
    }
    if (tp->max_ack_delay != 25) {
        if (tp->max_ack_delay >= (1u << 14)) return -1;
        if (tp_put_int(out, cap, &off, QUIC_TP_MAX_ACK_DELAY,
                       tp->max_ack_delay) != 0) return -1;
    }
    if (tp->disable_active_migration) {
        if (tp_put_varint(out, cap, &off, QUIC_TP_DISABLE_ACTIVE_MIGRATION) != 0 ||
            tp_put_varint(out, cap, &off, 0) != 0)
            return -1;
    }
    if (tp->active_connection_id_limit != 2) {
        if (tp->active_connection_id_limit < 2) return -1;
        if (tp_put_int(out, cap, &off, QUIC_TP_ACTIVE_CONNECTION_ID_LIMIT,
                       tp->active_connection_id_limit) != 0) return -1;
    }
    if (tp->has_initial_scid) {
        if (tp->initial_scid_len > sizeof(tp->initial_scid) ||
            tp->initial_scid_len > 20) return -1;
        if (tp_put_bytes(out, cap, &off, QUIC_TP_INITIAL_SOURCE_CONNECTION_ID,
                         tp->initial_scid, tp->initial_scid_len) != 0) return -1;
    }
    if (tp->has_retry_scid) {
        if (tp->retry_scid_len > sizeof(tp->retry_scid) ||
            tp->retry_scid_len > 20) return -1;
        if (tp_put_bytes(out, cap, &off, QUIC_TP_RETRY_SOURCE_CONNECTION_ID,
                         tp->retry_scid, tp->retry_scid_len) != 0) return -1;
    }
    if (tp->max_datagram_frame_size) {
        if (tp_put_int(out, cap, &off, QUIC_TP_MAX_DATAGRAM_FRAME_SIZE,
                       tp->max_datagram_frame_size) != 0) return -1;
    }
    if (tp->reset_stream_at) {
        if (tp_put_varint(out, cap, &off, QUIC_TP_RESET_STREAM_AT) != 0 ||
            tp_put_varint(out, cap, &off, 0) != 0) return -1;
    }
    *out_len = off;
    return 0;
}

static int tp_read_int(const uint8_t *val, size_t vlen, uint64_t *out) {
    uint64_t v;
    size_t consumed = 0;
    if (quic_varint_decode(val, vlen, &v, &consumed) != 0 || consumed != vlen)
        return -1;
    *out = v;
    return 0;
}

int quic_transport_params_decode(const uint8_t *buf, size_t len,
                                 QuicTransportParams *tp) {
    size_t off = 0;
    uint64_t seen_mask = 0; /* known params <= 0x20 */

    if (!buf || !tp) return -1;
    quic_transport_params_defaults(tp);

    while (off < len) {
        uint64_t id, vlen;
        size_t n = 0;
        const uint8_t *val;
        if (quic_varint_decode(buf + off, len - off, &id, &n) != 0) return -1;
        off += n;
        if (quic_varint_decode(buf + off, len - off, &vlen, &n) != 0) return -1;
        off += n;
        if (vlen > len - off) return -1;
        val = buf + off;
        off += (size_t)vlen;

        /* Duplicate detection (RFC 9000 §18: each parameter at most once). */
        if (id <= 0x20) {
            if (seen_mask & (1ULL << id)) return -1;
            seen_mask |= (1ULL << id);
        }

        switch (id) {
        case QUIC_TP_ORIGINAL_DCID:
            if (vlen == 0 || vlen > 20) return -1;
            memcpy(tp->original_dcid, val, (size_t)vlen);
            tp->original_dcid_len = (size_t)vlen;
            tp->has_original_dcid = 1;
            break;
        case QUIC_TP_MAX_IDLE_TIMEOUT:
            if (tp_read_int(val, (size_t)vlen, &tp->max_idle_timeout) != 0) return -1;
            break;
        case QUIC_TP_STATELESS_RESET_TOKEN:
            if (vlen != 16) return -1;
            memcpy(tp->stateless_reset_token, val, 16);
            tp->has_stateless_reset_token = 1;
            break;
        case QUIC_TP_MAX_UDP_PAYLOAD_SIZE:
            if (tp_read_int(val, (size_t)vlen, &tp->max_udp_payload_size) != 0) return -1;
            if (tp->max_udp_payload_size < 1200) return -1;
            break;
        case QUIC_TP_INITIAL_MAX_DATA:
            if (tp_read_int(val, (size_t)vlen, &tp->initial_max_data) != 0) return -1;
            break;
        case QUIC_TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL:
            if (tp_read_int(val, (size_t)vlen, &tp->initial_max_stream_data_bidi_local) != 0) return -1;
            break;
        case QUIC_TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE:
            if (tp_read_int(val, (size_t)vlen, &tp->initial_max_stream_data_bidi_remote) != 0) return -1;
            break;
        case QUIC_TP_INITIAL_MAX_STREAM_DATA_UNI:
            if (tp_read_int(val, (size_t)vlen, &tp->initial_max_stream_data_uni) != 0) return -1;
            break;
        case QUIC_TP_INITIAL_MAX_STREAMS_BIDI:
            if (tp_read_int(val, (size_t)vlen, &tp->initial_max_streams_bidi) != 0) return -1;
            if (tp->initial_max_streams_bidi > (1ULL << 60)) return -1;
            break;
        case QUIC_TP_INITIAL_MAX_STREAMS_UNI:
            if (tp_read_int(val, (size_t)vlen, &tp->initial_max_streams_uni) != 0) return -1;
            if (tp->initial_max_streams_uni > (1ULL << 60)) return -1;
            break;
        case QUIC_TP_ACK_DELAY_EXPONENT:
            if (tp_read_int(val, (size_t)vlen, &tp->ack_delay_exponent) != 0) return -1;
            if (tp->ack_delay_exponent > 20) return -1;
            break;
        case QUIC_TP_MAX_ACK_DELAY:
            if (tp_read_int(val, (size_t)vlen, &tp->max_ack_delay) != 0) return -1;
            if (tp->max_ack_delay >= (1u << 14)) return -1;
            break;
        case QUIC_TP_DISABLE_ACTIVE_MIGRATION:
            if (vlen != 0) return -1;
            tp->disable_active_migration = 1;
            break;
        case QUIC_TP_ACTIVE_CONNECTION_ID_LIMIT:
            if (tp_read_int(val, (size_t)vlen, &tp->active_connection_id_limit) != 0) return -1;
            if (tp->active_connection_id_limit < 2) return -1;
            break;
        case QUIC_TP_INITIAL_SOURCE_CONNECTION_ID:
            /* Zero-length connection IDs are valid (e.g. OpenSSL's QUIC client). */
            if (vlen > 20) return -1;
            memcpy(tp->initial_scid, val, (size_t)vlen);
            tp->initial_scid_len = (size_t)vlen;
            tp->has_initial_scid = 1;
            break;
        case QUIC_TP_RETRY_SOURCE_CONNECTION_ID:
            if (vlen > 20) return -1;
            memcpy(tp->retry_scid, val, (size_t)vlen);
            tp->retry_scid_len = (size_t)vlen;
            tp->has_retry_scid = 1;
            break;
        case QUIC_TP_MAX_DATAGRAM_FRAME_SIZE:
            if (tp_read_int(val, (size_t)vlen, &tp->max_datagram_frame_size) != 0) return -1;
            break;
        case QUIC_TP_RESET_STREAM_AT:
            if (vlen != 0) return -1;
            tp->reset_stream_at = 1;
            break;
        default:
            /* Unknown parameter: ignore per RFC 9000 §18 */
            break;
        }
    }
    return 0;
}

/* --- Frames (RFC 9000 §19) --- */

static int qf_varint(const uint8_t *buf, size_t len, size_t *off, uint64_t *out) {
    size_t n = 0;
    if (*off >= len) return -1;
    if (MF_UNLIKELY(quic_varint_decode(buf + *off, len - *off, out, &n) != 0))
        return -1;
    *off += n;
    return 0;
}

int quic_frame_decode(const uint8_t *buf, size_t len, QuicFrame *out,
                      size_t *consumed) {
    size_t off = 0;
    uint64_t type;
    int i;

    if (!buf || !out || !consumed || len == 0) return -1;
    memset(out, 0, sizeof(*out));
    if (qf_varint(buf, len, &off, &type) != 0) return -1;
    out->type = type;

    if (type == QUIC_FRAME_PADDING) {
        out->data_len = 0;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_PING || type == QUIC_FRAME_HANDSHAKE_DONE) {
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_ACK || type == QUIC_FRAME_ACK_ECN) {
        uint64_t range_count;
        uint64_t largest, cur_hi, cur_lo;
        if (qf_varint(buf, len, &off, &out->stream_id) != 0 || /* largest_acked */
            qf_varint(buf, len, &off, &out->ack_delay) != 0 ||
            qf_varint(buf, len, &off, &range_count) != 0 ||
            qf_varint(buf, len, &off, &out->ack_first_range) != 0)
            return -1;
        if (range_count > 4096) return -1;
        out->ack_range_count = range_count;
        largest = out->stream_id;
        if (out->ack_first_range > largest) return -1;
        cur_hi = largest;
        cur_lo = largest - out->ack_first_range;
        out->ack_lo[0] = cur_lo;
        out->ack_hi[0] = cur_hi;
        out->ack_nranges = 1;
        for (i = 0; i < (int)range_count; i++) {
            uint64_t gap, rlen, next_hi, next_lo;
            if (qf_varint(buf, len, &off, &gap) != 0 ||
                qf_varint(buf, len, &off, &rlen) != 0)
                return -1;
            if (cur_lo < gap + 2) return -1;
            next_hi = cur_lo - gap - 2;
            if (rlen > next_hi) return -1;
            next_lo = next_hi - rlen;
            cur_hi = next_hi;
            cur_lo = next_lo;
            if (out->ack_nranges < sizeof(out->ack_lo) / sizeof(out->ack_lo[0])) {
                out->ack_lo[out->ack_nranges] = cur_lo;
                out->ack_hi[out->ack_nranges] = cur_hi;
                out->ack_nranges++;
            }
        }
        if (type == QUIC_FRAME_ACK_ECN) {
            uint64_t ect0, ect1, ce;
            if (qf_varint(buf, len, &off, &ect0) != 0 ||
                qf_varint(buf, len, &off, &ect1) != 0 ||
                qf_varint(buf, len, &off, &ce) != 0)
                return -1;
        }
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_RESET_STREAM) {
        if (qf_varint(buf, len, &off, &out->stream_id) != 0 ||
            qf_varint(buf, len, &off, &out->error_code) != 0 ||
            qf_varint(buf, len, &off, &out->final_size) != 0)
            return -1;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_STOP_SENDING) {
        if (qf_varint(buf, len, &off, &out->stream_id) != 0 ||
            qf_varint(buf, len, &off, &out->error_code) != 0)
            return -1;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_CRYPTO) {
        uint64_t dlen;
        if (qf_varint(buf, len, &off, &out->offset) != 0 ||
            qf_varint(buf, len, &off, &dlen) != 0)
            return -1;
        if (dlen > len - off) return -1;
        out->data = buf + off;
        out->data_len = (size_t)dlen;
        off += (size_t)dlen;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_NEW_TOKEN) {
        uint64_t tlen;
        if (qf_varint(buf, len, &off, &tlen) != 0) return -1;
        if (tlen == 0 || tlen > len - off) return -1;
        out->data = buf + off;
        out->data_len = (size_t)tlen;
        off += (size_t)tlen;
        *consumed = off;
        return 0;
    }
    if ((type & 0xf8u) == QUIC_FRAME_STREAM) {
        uint64_t dlen = 0;
        int has_off = (type & QUIC_FRAME_STREAM_OFF) != 0;
        int has_len = (type & QUIC_FRAME_STREAM_LEN) != 0;
        if (qf_varint(buf, len, &off, &out->stream_id) != 0) return -1;
        if (has_off && qf_varint(buf, len, &off, &out->offset) != 0) return -1;
        if (has_len) {
            if (qf_varint(buf, len, &off, &dlen) != 0) return -1;
            if (dlen > len - off) return -1;
        } else {
            dlen = len - off;
        }
        out->data = buf + off;
        out->data_len = (size_t)dlen;
        out->fin = (type & QUIC_FRAME_STREAM_FIN) ? 1 : 0;
        off += (size_t)dlen;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_MAX_DATA || type == QUIC_FRAME_DATA_BLOCKED) {
        if (qf_varint(buf, len, &off, &out->limit) != 0) return -1;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_MAX_STREAM_DATA || type == QUIC_FRAME_STREAM_DATA_BLOCKED) {
        if (qf_varint(buf, len, &off, &out->stream_id) != 0 ||
            qf_varint(buf, len, &off, &out->limit) != 0)
            return -1;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_MAX_STREAMS_BIDI || type == QUIC_FRAME_MAX_STREAMS_UNI ||
        type == QUIC_FRAME_STREAMS_BLOCKED_BIDI || type == QUIC_FRAME_STREAMS_BLOCKED_UNI) {
        if (qf_varint(buf, len, &off, &out->limit) != 0) return -1;
        if (out->limit > (1ULL << 60)) return -1;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_NEW_CONNECTION_ID) {
        uint64_t cid_len;
        if (qf_varint(buf, len, &off, &out->seq) != 0 ||
            qf_varint(buf, len, &off, &out->retire_prior_to) != 0)
            return -1;
        if (out->retire_prior_to > out->seq) return -1;
        if (off >= len) return -1;
        cid_len = buf[off++];
        if (cid_len == 0 || cid_len > 20 || cid_len + 16 > len - off) return -1;
        out->data = buf + off;
        out->data_len = (size_t)cid_len;
        off += (size_t)cid_len;
        memcpy(out->reset_token, buf + off, 16);
        out->has_reset_token = 1;
        off += 16;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_RETIRE_CONNECTION_ID) {
        if (qf_varint(buf, len, &off, &out->seq) != 0) return -1;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_PATH_CHALLENGE || type == QUIC_FRAME_PATH_RESPONSE) {
        if (len - off < 8) return -1;
        out->data = buf + off;
        out->data_len = 8;
        off += 8;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_CONNECTION_CLOSE || type == QUIC_FRAME_CONNECTION_CLOSE_APP) {
        uint64_t rlen;
        if (qf_varint(buf, len, &off, &out->error_code) != 0) return -1;
        if (type == QUIC_FRAME_CONNECTION_CLOSE) {
            if (qf_varint(buf, len, &off, &out->final_size) != 0) return -1;
        }
        if (qf_varint(buf, len, &off, &rlen) != 0) return -1;
        if (rlen > len - off) return -1;
        out->data = buf + off;
        out->data_len = (size_t)rlen;
        off += (size_t)rlen;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_DATAGRAM || type == QUIC_FRAME_DATAGRAM_LEN) {
        uint64_t dlen;
        if (type == QUIC_FRAME_DATAGRAM_LEN) {
            if (qf_varint(buf, len, &off, &dlen) != 0) return -1;
            if (dlen > len - off) return -1;
        } else {
            dlen = len - off;
        }
        out->data = buf + off;
        out->data_len = (size_t)dlen;
        off += (size_t)dlen;
        *consumed = off;
        return 0;
    }
    if (type == QUIC_FRAME_RESET_STREAM_AT) {
        if (qf_varint(buf, len, &off, &out->stream_id) != 0 ||
            qf_varint(buf, len, &off, &out->error_code) != 0 ||
            qf_varint(buf, len, &off, &out->final_size) != 0 ||
            qf_varint(buf, len, &off, &out->limit) != 0)
            return -1;
        *consumed = off;
        return 0;
    }
    return -1; /* unknown frame type: FRAME_ENCODING_ERROR */
}

static int qf_put(uint8_t *out, size_t cap, size_t *off, uint64_t v) {
    int n = quic_varint_encode(out + *off, cap - *off, v);
    if (n < 0) return -1;
    *off += (size_t)n;
    return 0;
}

int quic_frame_encode_ping(uint8_t *out, size_t cap) {
    if (cap < 1) return -1;
    out[0] = QUIC_FRAME_PING;
    return 1;
}

int quic_frame_encode_padding(uint8_t *out, size_t cap, size_t count) {
    if (count > cap) return -1;
    memset(out, 0, count);
    return (int)count;
}

int quic_frame_encode_ack(uint8_t *out, size_t cap, uint64_t largest,
                          uint64_t delay, uint64_t range_count,
                          uint64_t first_range) {
    size_t off = 0;
    if (qf_put(out, cap, &off, QUIC_FRAME_ACK) != 0 ||
        qf_put(out, cap, &off, largest) != 0 ||
        qf_put(out, cap, &off, delay) != 0 ||
        qf_put(out, cap, &off, range_count) != 0 ||
        qf_put(out, cap, &off, first_range) != 0)
        return -1;
    return (int)off;
}

int quic_frame_encode_crypto(uint8_t *out, size_t cap, uint64_t offset,
                             const uint8_t *data, size_t len) {
    size_t off = 0;
    if (qf_put(out, cap, &off, QUIC_FRAME_CRYPTO) != 0 ||
        qf_put(out, cap, &off, offset) != 0 ||
        qf_put(out, cap, &off, (uint64_t)len) != 0)
        return -1;
    if (len > cap - off) return -1;
    if (len) memcpy(out + off, data, len);
    off += len;
    return (int)off;
}

int quic_frame_encode_stream(uint8_t *out, size_t cap, uint64_t stream_id,
                             uint64_t offset, const uint8_t *data, size_t len,
                             int fin, int with_offset, int with_len) {
    size_t off = 0;
    uint64_t type = QUIC_FRAME_STREAM;
    if (fin) type |= QUIC_FRAME_STREAM_FIN;
    if (with_len) type |= QUIC_FRAME_STREAM_LEN;
    if (with_offset) type |= QUIC_FRAME_STREAM_OFF;
    if (qf_put(out, cap, &off, type) != 0 ||
        qf_put(out, cap, &off, stream_id) != 0)
        return -1;
    if (with_offset && qf_put(out, cap, &off, offset) != 0) return -1;
    if (with_len && qf_put(out, cap, &off, (uint64_t)len) != 0) return -1;
    if (len > cap - off) return -1;
    if (len) memcpy(out + off, data, len);
    off += len;
    return (int)off;
}

int quic_frame_encode_max_data(uint8_t *out, size_t cap, uint64_t max_data) {
    size_t off = 0;
    if (qf_put(out, cap, &off, QUIC_FRAME_MAX_DATA) != 0 ||
        qf_put(out, cap, &off, max_data) != 0)
        return -1;
    return (int)off;
}

int quic_frame_encode_max_stream_data(uint8_t *out, size_t cap,
                                      uint64_t stream_id, uint64_t max_data) {
    size_t off = 0;
    if (qf_put(out, cap, &off, QUIC_FRAME_MAX_STREAM_DATA) != 0 ||
        qf_put(out, cap, &off, stream_id) != 0 ||
        qf_put(out, cap, &off, max_data) != 0)
        return -1;
    return (int)off;
}

int quic_frame_encode_connection_close(uint8_t *out, size_t cap,
                                       uint64_t error_code, uint64_t frame_type,
                                       const uint8_t *reason, size_t reason_len) {
    size_t off = 0;
    if (qf_put(out, cap, &off, QUIC_FRAME_CONNECTION_CLOSE) != 0 ||
        qf_put(out, cap, &off, error_code) != 0 ||
        qf_put(out, cap, &off, frame_type) != 0 ||
        qf_put(out, cap, &off, (uint64_t)reason_len) != 0)
        return -1;
    if (reason_len > cap - off) return -1;
    if (reason_len) memcpy(out + off, reason, reason_len);
    off += reason_len;
    return (int)off;
}

int quic_frame_encode_connection_close_app(uint8_t *out, size_t cap,
                                           uint64_t error_code,
                                           const uint8_t *reason,
                                           size_t reason_len) {
    size_t off = 0;
    if (!out) return -1;
    if (qf_put(out, cap, &off, QUIC_FRAME_CONNECTION_CLOSE_APP) != 0 ||
        qf_put(out, cap, &off, error_code) != 0 ||
        qf_put(out, cap, &off, (uint64_t)reason_len) != 0)
        return -1;
    if (reason_len > cap - off) return -1;
    if (reason_len) memcpy(out + off, reason, reason_len);
    off += reason_len;
    return (int)off;
}

int quic_frame_encode_reset_stream(uint8_t *out, size_t cap, uint64_t stream_id,
                                   uint64_t error_code, uint64_t final_size) {
    size_t off = 0;
    if (!out) return -1;
    if (qf_put(out, cap, &off, QUIC_FRAME_RESET_STREAM) != 0 ||
        qf_put(out, cap, &off, stream_id) != 0 ||
        qf_put(out, cap, &off, error_code) != 0 ||
        qf_put(out, cap, &off, final_size) != 0)
        return -1;
    return (int)off;
}

int quic_frame_encode_stop_sending(uint8_t *out, size_t cap, uint64_t stream_id,
                                   uint64_t error_code) {
    size_t off = 0;
    if (!out) return -1;
    if (qf_put(out, cap, &off, QUIC_FRAME_STOP_SENDING) != 0 ||
        qf_put(out, cap, &off, stream_id) != 0 ||
        qf_put(out, cap, &off, error_code) != 0)
        return -1;
    return (int)off;
}

int quic_frame_encode_new_connection_id(uint8_t *out, size_t cap,
                                        uint64_t seq, uint64_t retire_prior_to,
                                        const uint8_t *cid, size_t cid_len,
                                        const uint8_t reset_token[16]) {
    size_t off = 0;
    if (!out || !cid || !reset_token || cid_len == 0 || cid_len > 20 ||
        retire_prior_to > seq)
        return -1;
    if (qf_put(out, cap, &off, QUIC_FRAME_NEW_CONNECTION_ID) != 0 ||
        qf_put(out, cap, &off, seq) != 0 ||
        qf_put(out, cap, &off, retire_prior_to) != 0)
        return -1;
    if (cap - off < 1 + cid_len + 16) return -1;
    out[off++] = (uint8_t)cid_len;
    memcpy(out + off, cid, cid_len);
    off += cid_len;
    memcpy(out + off, reset_token, 16);
    off += 16;
    return (int)off;
}

int quic_frame_encode_retire_connection_id(uint8_t *out, size_t cap,
                                           uint64_t seq) {
    size_t off = 0;
    if (!out) return -1;
    if (qf_put(out, cap, &off, QUIC_FRAME_RETIRE_CONNECTION_ID) != 0 ||
        qf_put(out, cap, &off, seq) != 0)
        return -1;
    return (int)off;
}

int quic_frame_encode_path_challenge(uint8_t *out, size_t cap,
                                     const uint8_t data[8]) {
    if (!out || !data || cap < 9) return -1;
    out[0] = QUIC_FRAME_PATH_CHALLENGE;
    memcpy(out + 1, data, 8);
    return 9;
}

int quic_frame_encode_path_response(uint8_t *out, size_t cap,
                                    const uint8_t data[8]) {
    if (!out || !data || cap < 9) return -1;
    out[0] = QUIC_FRAME_PATH_RESPONSE;
    memcpy(out + 1, data, 8);
    return 9;
}

int quic_frame_encode_datagram(uint8_t *out, size_t cap,
                               const uint8_t *data, size_t len, int with_len) {
    size_t off = 0;
    if (!out || (!data && len)) return -1;
    if (with_len) {
        if (qf_put(out, cap, &off, QUIC_FRAME_DATAGRAM_LEN) != 0 ||
            qf_put(out, cap, &off, (uint64_t)len) != 0)
            return -1;
    } else {
        if (qf_put(out, cap, &off, QUIC_FRAME_DATAGRAM) != 0) return -1;
    }
    if (len > cap - off) return -1;
    if (len) memcpy(out + off, data, len);
    off += len;
    return (int)off;
}

/* --- Packet headers (RFC 9000 §17) --- */

int quic_header_parse(const uint8_t *buf, size_t len, size_t short_dcid_len,
                      QuicHeader *out) {
    size_t off = 0;
    uint32_t version;

    if (!buf || !out || len < 1) return -1;
    memset(out, 0, sizeof(*out));
    out->first_byte = buf[0];
    out->is_long = quic_is_long_header(buf[0]);

    if (!out->is_long) {
        /* Short header: fixed bit must be 1 (RFC 9000 §17.3). */
        if ((buf[0] & 0x40) == 0) return -1;
        if (short_dcid_len > sizeof(out->dcid)) return -1;
        if (1 + short_dcid_len > len) return -1;
        if (short_dcid_len) memcpy(out->dcid, buf + 1, short_dcid_len);
        out->dcid_len = short_dcid_len;
        out->packet_type = -1;
        out->version = 0;
        out->header_len = 1 + short_dcid_len;
        out->pn_offset = out->header_len;
        return 0;
    }

    /* Long header: first byte + 4-byte version + CID length octets. */
    if (len < 6) return -1;
    version = ((uint32_t)buf[1] << 24) | ((uint32_t)buf[2] << 16) |
              ((uint32_t)buf[3] << 8) | (uint32_t)buf[4];
    out->version = version;
    off = 5;

    if (version == 0) {
        /* Version Negotiation (RFC 9000 §17.2.1): unused 7 bits must be 0. */
        if ((buf[0] & 0x7f) != 0) return -1;
        out->packet_type = -1;
    } else {
        /* Fixed bit must be 1 for QUIC v1 (RFC 9000 §17.2). */
        if ((buf[0] & 0x40) == 0) return -1;
        out->packet_type = (buf[0] >> 4) & 0x03;
    }

    /* Destination Connection ID */
    {
        uint8_t dlen = buf[off++];
        if (dlen > 20 || off + dlen > len) return -1;
        if (dlen) memcpy(out->dcid, buf + off, dlen);
        out->dcid_len = dlen;
        off += dlen;
    }
    /* Source Connection ID */
    {
        uint8_t slen;
        if (off >= len) return -1;
        slen = buf[off++];
        if (slen > 20 || off + slen > len) return -1;
        if (slen) memcpy(out->scid, buf + off, slen);
        out->scid_len = slen;
        off += slen;
    }

    if (version == 0) {
        /* Version Negotiation header ends after SCID; remaining is versions. */
        out->header_len = off;
        out->pn_offset = off;
        return 0;
    }

    if (out->packet_type == QUIC_PKT_RETRY) {
        /* Retry: token then 16-byte integrity tag (rest of the packet). */
        if (len - off < 16) return -1;
        out->token = buf + off;
        out->token_len = len - off - 16;
        out->header_len = len;
        out->pn_offset = len;
        return 0;
    }

    if (out->packet_type == QUIC_PKT_INITIAL) {
        uint64_t tlen = 0;
        size_t n = 0;
        if (quic_varint_decode(buf + off, len - off, &tlen, &n) != 0) return -1;
        off += n;
        if (tlen > len - off) return -1;
        out->token = tlen ? (buf + off) : NULL;
        out->token_len = (size_t)tlen;
        off += (size_t)tlen;
    }

    /* Length (payload + packet number + tag) */
    {
        uint64_t plen = 0;
        size_t n = 0;
        if (quic_varint_decode(buf + off, len - off, &plen, &n) != 0) return -1;
        off += n;
        out->length = plen;
        out->header_len = off;
        out->pn_offset = off;
        /* A packet shorter than its own Length field is truncated. */
        if (plen > len - off) return -1;
    }
    return 0;
}

int quic_header_build_long(uint8_t *out, size_t cap, int type, uint32_t version,
                           const uint8_t *dcid, size_t dcid_len,
                           const uint8_t *scid, size_t scid_len,
                           const uint8_t *token, size_t token_len,
                           uint64_t length, int pn_len) {
    size_t off = 0;
    uint8_t first;

    if (!out || type < 0 || type > 3) return -1;
    if (dcid_len > 20 || scid_len > 20) return -1;
    if (pn_len < 1 || pn_len > 4) return -1;
    if (cap < 6 + dcid_len + 1 + scid_len) return -1;

    if (type == QUIC_PKT_RETRY) {
        first = (uint8_t)(0xc0 | (QUIC_PKT_RETRY << 4)); /* 0xf0 */
    } else {
        first = (uint8_t)(0xc0 | (type << 4) | (pn_len - 1));
    }
    out[off++] = first;
    out[off++] = (uint8_t)(version >> 24);
    out[off++] = (uint8_t)(version >> 16);
    out[off++] = (uint8_t)(version >> 8);
    out[off++] = (uint8_t)version;
    out[off++] = (uint8_t)dcid_len;
    if (dcid_len) { memcpy(out + off, dcid, dcid_len); off += dcid_len; }
    out[off++] = (uint8_t)scid_len;
    if (scid_len) { memcpy(out + off, scid, scid_len); off += scid_len; }

    if (type == QUIC_PKT_RETRY) {
        /* Raw token; caller appends the 16-byte Retry Integrity Tag. */
        if (token_len > cap - off) return -1;
        if (token_len) memcpy(out + off, token, token_len);
        off += token_len;
        return (int)off;
    }
    if (type == QUIC_PKT_INITIAL) {
        int n = quic_varint_encode(out + off, cap - off, (uint64_t)token_len);
        if (n < 0) return -1;
        off += (size_t)n;
        if (token_len) {
            if (token_len > cap - off) return -1;
            memcpy(out + off, token, token_len);
            off += token_len;
        }
    }
    {
        int n = quic_varint_encode(out + off, cap - off, length);
        if (n < 0) return -1;
        off += (size_t)n;
    }
    return (int)off;
}

int quic_header_build_short(uint8_t *out, size_t cap, const uint8_t *dcid,
                            size_t dcid_len, int pn_len) {
    if (!out || dcid_len > 20 || pn_len < 1 || pn_len > 4) return -1;
    if (cap < 1 + dcid_len) return -1;
    out[0] = (uint8_t)(0x40 | (pn_len - 1));
    if (dcid_len) memcpy(out + 1, dcid, dcid_len);
    return (int)(1 + dcid_len);
}

/* --- CRYPTO stream reassembly (RFC 9000 §19.6) --- */

void quic_crypto_init(QuicCryptoStream *cs) {
    memset(cs, 0, sizeof(*cs));
}

int quic_crypto_receive(QuicCryptoStream *cs, uint64_t offset,
                        const uint8_t *data, size_t len) {
    uint64_t rel;
    size_t i;

    if (!cs || (!data && len)) return -1;
    if (len == 0) return 0;
    if (offset < cs->offset) {
        uint64_t skip = cs->offset - offset;
        if (skip >= len) return 0; /* already delivered */
        data += (size_t)skip;
        len -= (size_t)skip;
        offset = cs->offset;
    }
    rel = offset - cs->offset;
    if (rel >= QUIC_CRYPTO_WINDOW ||
        len > QUIC_CRYPTO_WINDOW - (size_t)rel)
        return -1;
    for (i = 0; i < len; i++) {
        cs->data[rel + i] = data[i];
        cs->present[rel + i] = 1;
    }
    return 0;
}

size_t quic_crypto_available(const QuicCryptoStream *cs) {
    size_t n = 0;
    if (!cs) return 0;
    while (n < QUIC_CRYPTO_WINDOW && cs->present[n]) n++;
    return n;
}

size_t quic_crypto_consume(QuicCryptoStream *cs, uint8_t *out, size_t cap) {
    size_t avail, n;

    if (!cs) return 0;
    avail = quic_crypto_available(cs);
    n = avail < cap ? avail : cap;
    if (n == 0) return 0;
    if (out) memcpy(out, cs->data, n);
    cs->offset += n;
    if (n < QUIC_CRYPTO_WINDOW) {
        memmove(cs->data, cs->data + n, QUIC_CRYPTO_WINDOW - n);
        memmove(cs->present, cs->present + n, QUIC_CRYPTO_WINDOW - n);
        memset(cs->data + QUIC_CRYPTO_WINDOW - n, 0, n);
        memset(cs->present + QUIC_CRYPTO_WINDOW - n, 0, n);
    } else {
        memset(cs->data, 0, QUIC_CRYPTO_WINDOW);
        memset(cs->present, 0, QUIC_CRYPTO_WINDOW);
    }
    return n;
}

/* --- ACK tracking (RFC 9000 §13.2, §19.3) --- */

void quic_ack_init(QuicAckState *ack) {
    memset(ack, 0, sizeof(*ack));
}

int quic_ack_record(QuicAckState *ack, uint64_t pn) {
    unsigned i;

    if (!ack) return -1;
    if (!ack->has_largest) {
        ack->has_largest = 1;
        ack->largest = pn;
        ack->nranges = 1;
        ack->lo[0] = ack->hi[0] = pn;
        ack->ack_needed = 1;
        return 1;
    }
    for (i = 0; i < ack->nranges; i++) {
        if (pn >= ack->lo[i] && pn <= ack->hi[i]) return 0; /* duplicate */
    }
    if (pn > ack->largest) {
        if (pn == ack->largest + 1) {
            ack->hi[0] = pn; /* contiguous extension of top range */
        } else {
            unsigned n = ack->nranges;
            if (n < QUIC_ACK_MAX_RANGES) ack->nranges = n + 1;
            else n = QUIC_ACK_MAX_RANGES - 1; /* drop lowest range */
            for (i = n; i > 0; i--) {
                ack->lo[i] = ack->lo[i - 1];
                ack->hi[i] = ack->hi[i - 1];
            }
            ack->lo[0] = ack->hi[0] = pn;
        }
        ack->largest = pn;
        ack->ack_needed = 1;
        return 1;
    }
    /* pn < largest: extend/merge an existing range or insert a new one. */
    for (i = 0; i < ack->nranges; i++) {
        if (pn + 1 == ack->lo[i]) {
            ack->lo[i] = pn;
            if (i + 1 < ack->nranges && ack->hi[i + 1] + 1 == pn) {
                unsigned k;
                ack->lo[i] = ack->lo[i + 1];
                for (k = i + 1; k + 1 < ack->nranges; k++) {
                    ack->lo[k] = ack->lo[k + 1];
                    ack->hi[k] = ack->hi[k + 1];
                }
                ack->nranges--;
            }
            ack->ack_needed = 1;
            return 1;
        }
        if (ack->hi[i] + 1 == pn) {
            ack->hi[i] = pn;
            if (i > 0 && ack->lo[i - 1] == pn + 1) {
                unsigned k;
                ack->lo[i - 1] = ack->lo[i];
                for (k = i; k + 1 < ack->nranges; k++) {
                    ack->lo[k] = ack->lo[k + 1];
                    ack->hi[k] = ack->hi[k + 1];
                }
                ack->nranges--;
            }
            ack->ack_needed = 1;
            return 1;
        }
    }
    {
        unsigned pos = ack->nranges;
        for (i = 0; i < ack->nranges; i++) {
            if (pn > ack->lo[i]) { pos = i; break; }
        }
        if (pos >= QUIC_ACK_MAX_RANGES) return 0; /* tracking table full */
        if (ack->nranges < QUIC_ACK_MAX_RANGES) ack->nranges++;
        for (i = ack->nranges - 1; i > pos; i--) {
            ack->lo[i] = ack->lo[i - 1];
            ack->hi[i] = ack->hi[i - 1];
        }
        ack->lo[pos] = ack->hi[pos] = pn;
        ack->ack_needed = 1;
        return 1;
    }
}

static int qa_put(uint8_t *out, size_t cap, size_t *off, uint64_t v) {
    int n = quic_varint_encode(out + *off, cap - *off, v);
    if (n < 0) return -1;
    *off += (size_t)n;
    return 0;
}

int quic_ack_build_frame(const QuicAckState *ack, uint8_t *out, size_t cap) {
    size_t off = 0;
    unsigned i;

    if (!ack || !out || !ack->has_largest || ack->nranges == 0) return -1;
    if (qa_put(out, cap, &off, QUIC_FRAME_ACK) != 0 ||
        qa_put(out, cap, &off, ack->largest) != 0 ||
        qa_put(out, cap, &off, 0) != 0 ||                 /* ack_delay */
        qa_put(out, cap, &off, ack->nranges - 1) != 0 ||  /* range count */
        qa_put(out, cap, &off, ack->hi[0] - ack->lo[0]) != 0)
        return -1;
    for (i = 1; i < ack->nranges; i++) {
        uint64_t gap = ack->lo[i - 1] - ack->hi[i] - 2;
        uint64_t rlen = ack->hi[i] - ack->lo[i];
        if (qa_put(out, cap, &off, gap) != 0 ||
            qa_put(out, cap, &off, rlen) != 0)
            return -1;
    }
    return (int)off;
}

/* --- Streams and flow control (RFC 9000 §2.1, §4) --- */

void quic_streams_init(QuicStreamSet *ss, int is_server,
                       uint64_t tx_max_data, uint64_t rx_max_data,
                       uint64_t tx_max_stream, uint64_t rx_max_stream) {
    memset(ss, 0, sizeof(*ss));
    ss->is_server = is_server ? 1 : 0;
    ss->tx_max_data = tx_max_data;
    ss->rx_max_data = rx_max_data;
    ss->tx_max_stream = tx_max_stream;
    ss->rx_max_stream = rx_max_stream;
}

int quic_streams_is_client(uint64_t id) { return (id & 1) == 0; }
int quic_streams_is_uni(uint64_t id) { return (id & 2) != 0; }

QuicStream *quic_streams_find(QuicStreamSet *ss, uint64_t id) {
    unsigned i;
    if (!ss) return NULL;
    for (i = 0; i < QUIC_MAX_STREAMS; i++) {
        if (ss->streams[i].in_use && ss->streams[i].id == id)
            return &ss->streams[i];
    }
    return NULL;
}

static QuicStream *stream_get(QuicStreamSet *ss, uint64_t id) {
    QuicStream *s = quic_streams_find(ss, id);
    unsigned i, victim = UINT32_MAX;
    if (s) return s;
    for (i = 0; i < QUIC_MAX_STREAMS; i++) {
        if (!ss->streams[i].in_use) {
            victim = i;
            break;
        }
        if (victim == UINT32_MAX && ss->streams[i].has_rx_final &&
            ss->streams[i].fin_recv)
            victim = i;
    }
    if (victim == UINT32_MAX) {
        /* Reclaim the oldest finalized stream so long-lived HTTP/3
         * connections are not capped at 64 total request streams. */
        for (i = 0; i < QUIC_MAX_STREAMS; i++) {
            if (ss->streams[i].has_rx_final && ss->streams[i].fin_recv) {
                victim = i;
                break;
            }
        }
    }
    if (victim == UINT32_MAX) return NULL; /* stream table full */
    s = &ss->streams[victim];
    memset(s, 0, sizeof(*s));
    s->id = id;
    s->in_use = 1;
    s->is_uni = quic_streams_is_uni(id);
    s->is_client = quic_streams_is_client(id);
    s->tx_max = ss->tx_max_stream;
    s->rx_max = ss->rx_max_stream;
    return s;
}

int quic_streams_on_stream(QuicStreamSet *ss, uint64_t id, uint64_t offset,
                           size_t len, int fin, uint64_t *new_bytes) {
    QuicStream *s;
    uint64_t end, delta = 0;
    int local_bit;

    if (new_bytes) *new_bytes = 0;
    if (!ss) return -1;
    if (offset > QUIC_MAX_STREAM_OFFSET ||
        (uint64_t)len > QUIC_MAX_STREAM_OFFSET - offset)
        return -1;
    end = offset + (uint64_t)len;
    local_bit = ss->is_server ? 1 : 0;
    /* Locally-initiated unidirectional streams are send-only. */
    if (quic_streams_is_uni(id) && (int)(id & 1) == local_bit) return -1;

    s = stream_get(ss, id);
    if (!s) return -1;

    /* RFC 9000 §4.5 final-size consistency. */
    if (fin) {
        if (s->has_rx_final && s->rx_final != end) return -1;
        if (!s->has_rx_final && end < s->rx_offset) return -1;
    }
    if (s->has_rx_final && end > s->rx_final) return -1;
    if (end > s->rx_max) return -1;
    if (end > s->rx_offset) delta = end - s->rx_offset;
    if (ss->rx_data + delta > ss->rx_max_data) return -1;

    if (end > s->rx_offset) s->rx_offset = end;
    if (fin) {
        s->has_rx_final = 1;
        s->rx_final = end;
        s->fin_recv = 1;
    }
    ss->rx_data += delta;
    if (new_bytes) *new_bytes = delta;
    return 0;
}

int quic_streams_on_max_data(QuicStreamSet *ss, uint64_t max_data) {
    if (!ss || max_data > (1ULL << 60)) return -1;
    if (max_data > ss->tx_max_data) ss->tx_max_data = max_data;
    return 0;
}

int quic_streams_on_max_stream_data(QuicStreamSet *ss, uint64_t id,
                                    uint64_t max_data) {
    QuicStream *s;
    int local_bit;

    if (!ss || max_data > (1ULL << 60)) return -1;
    s = quic_streams_find(ss, id);
    if (!s) return -1;
    local_bit = ss->is_server ? 1 : 0;
    /* Peer-initiated unidirectional streams are receive-only for us. */
    if (s->is_uni && (int)(id & 1) != local_bit) return -1;
    if (max_data > s->tx_max) s->tx_max = max_data;
    return 0;
}

int quic_streams_on_reset(QuicStreamSet *ss, uint64_t id, uint64_t final_size) {
    QuicStream *s;
    uint64_t delta = 0;
    int local_bit;

    if (!ss || final_size > QUIC_MAX_STREAM_OFFSET) return -1;
    local_bit = ss->is_server ? 1 : 0;
    if (quic_streams_is_uni(id) && (int)(id & 1) == local_bit) return -1;
    s = stream_get(ss, id);
    if (!s) return -1;
    if (s->has_rx_final && s->rx_final != final_size) return -1;
    if (final_size < s->rx_offset) return -1;
    if (final_size > s->rx_max) return -1;
    if (final_size > s->rx_offset) delta = final_size - s->rx_offset;
    if (ss->rx_data + delta > ss->rx_max_data) return -1;

    if (final_size > s->rx_offset) s->rx_offset = final_size;
    s->has_rx_final = 1;
    s->rx_final = final_size;
    s->fin_recv = 1;
    ss->rx_data += delta;
    return 0;
}

/* --- Anti-amplification limit (RFC 9000 §8.1) --- */

void quic_aa_init(QuicAntiAmplification *aa) {
    memset(aa, 0, sizeof(*aa));
}

int quic_aa_can_send(const QuicAntiAmplification *aa, uint64_t len) {
    uint64_t limit;
    if (!aa) return 0;
    if (aa->address_validated) return 1;
    if (aa->bytes_received > UINT64_MAX / 3) return 1;
    limit = aa->bytes_received * 3;
    if (aa->bytes_sent > limit) return 0;
    return len <= limit - aa->bytes_sent;
}

void quic_aa_on_received(QuicAntiAmplification *aa, uint64_t len) {
    if (aa) aa->bytes_received += len;
}

void quic_aa_on_sent(QuicAntiAmplification *aa, uint64_t len) {
    if (aa) aa->bytes_sent += len;
}

/* --- Aggregate connection state --- */

void quic_conn_state_init(QuicConnState *cs, int is_server,
                          uint64_t tx_max_data, uint64_t rx_max_data,
                          uint64_t tx_max_stream, uint64_t rx_max_stream) {
    int i;
    memset(cs, 0, sizeof(*cs));
    cs->is_server = is_server ? 1 : 0;
    for (i = 0; i < QUIC_PN_SPACE_COUNT; i++) {
        quic_ack_init(&cs->ack[i]);
        quic_crypto_init(&cs->crypto[i]);
        cs->next_pn[i] = 0;
    }
    quic_streams_init(&cs->streams, is_server, tx_max_data, rx_max_data,
                      tx_max_stream, rx_max_stream);
    quic_aa_init(&cs->aa);
}
