#ifndef MF_QUIC_H
#define MF_QUIC_H

/* QUIC v1 primitives (RFC 9000/9001/9002/9114 scaffolding).
 *
 * This module starts with pure, backend-agnostic packet/codec helpers and
 * RFC 9001 packet protection that depend only on src/tls/quic_tls.h.
 */

#include "tls/quic_tls.h"

#include <stddef.h>
#include <stdint.h>

#define QUIC_VERSION_V1 0x00000001u

/* RFC 9000 §17.2 long packet types (2-bit type field). */
#define QUIC_PKT_INITIAL   0x0
#define QUIC_PKT_0RTT      0x1
#define QUIC_PKT_HANDSHAKE 0x2
#define QUIC_PKT_RETRY     0x3

/* RFC 9000 §12.4 / §18.2 transport parameter IDs (subset used by v1). */
#define QUIC_TP_ORIGINAL_DCID                         0x00
#define QUIC_TP_MAX_IDLE_TIMEOUT                      0x01
#define QUIC_TP_STATELESS_RESET_TOKEN                 0x02
#define QUIC_TP_MAX_UDP_PAYLOAD_SIZE                  0x03
#define QUIC_TP_INITIAL_MAX_DATA                      0x04
#define QUIC_TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL    0x05
#define QUIC_TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE   0x06
#define QUIC_TP_INITIAL_MAX_STREAM_DATA_UNI           0x07
#define QUIC_TP_INITIAL_MAX_STREAMS_BIDI              0x08
#define QUIC_TP_INITIAL_MAX_STREAMS_UNI               0x09
#define QUIC_TP_ACK_DELAY_EXPONENT                    0x0a
#define QUIC_TP_MAX_ACK_DELAY                         0x0b
#define QUIC_TP_DISABLE_ACTIVE_MIGRATION              0x0c
#define QUIC_TP_ACTIVE_CONNECTION_ID_LIMIT            0x0e
#define QUIC_TP_INITIAL_SOURCE_CONNECTION_ID          0x0f
#define QUIC_TP_RETRY_SOURCE_CONNECTION_ID            0x10
#define QUIC_TP_MAX_DATAGRAM_FRAME_SIZE               0x20

/* RFC 9001 Initial salt (QUIC v1). */
#define QUIC_INITIAL_SALT_LEN 20
extern const uint8_t QUIC_INITIAL_SALT[QUIC_INITIAL_SALT_LEN];

/* Derived Initial keys for one direction. */
typedef struct {
    uint8_t key[16];   /* AES-128-GCM key (TLS_AES_128_GCM_SHA256) */
    uint8_t iv[12];    /* 12-byte IV */
    uint8_t hp[16];    /* header protection key */
} QuicInitialCrypto;

typedef struct {
    QuicInitialCrypto client;
    QuicInitialCrypto server;
} QuicInitialKeys;

/* Derive Initial keys from DCID (RFC 9001 §5.2). Returns 0 on success. */
int quic_derive_initial_keys(const uint8_t *dcid, size_t dcid_len, QuicInitialKeys *keys);

/* QUIC varint (RFC 9000 §16). */
size_t quic_varint_len(uint64_t v);
int quic_varint_encode(uint8_t *out, size_t out_len, uint64_t v);
int quic_varint_decode(const uint8_t *buf, size_t len, uint64_t *v, size_t *consumed);

/* Packet number encoding/truncation (RFC 9000 Appendix A). */
int quic_pn_encode_len(uint64_t full_pn, uint64_t largest_acked);
int quic_pn_encode(uint8_t *out, size_t out_len, uint64_t full_pn, int pn_len);
uint64_t quic_pn_decode(uint64_t largest_pn, uint64_t truncated_pn, unsigned pn_nbits);

/* Long/short header helpers (RFC 9000 §17.2 / §17.3). */
int quic_is_long_header(uint8_t first_byte);
int quic_long_packet_type(uint8_t first_byte);

/* Header protection (RFC 9001 §5.4).
 * Apply mask to first byte (low 4 bits for long, low 5 for short) and
 * pn_len packet-number bytes. XOR is symmetric (apply == remove). */
int quic_hp_apply(uint8_t *header, size_t header_len, int pn_offset, int pn_len,
                  const uint8_t *mask, int is_long);

/* Compute IV = base_iv XOR (0...0 || pn) padded to iv_len bytes. */
void quic_compute_iv(const uint8_t *base_iv, size_t iv_len, uint64_t pn,
                     uint8_t *iv_out);

/* Packet number length from first byte low 2 bits (0..3 -> 1..4). */
int quic_pn_len_from_first_byte(uint8_t first_byte);

/* RFC 9001 §5.3 Initial packet protection.
 * Protects an unprotected Initial packet: applies header protection and
 * AEAD seal. Returns 0 on success, sets *out_len. */
int quic_protect_initial_packet(const uint8_t *dcid, size_t dcid_len,
                               uint64_t pn, int pn_len,
                               const uint8_t *payload, size_t payload_len,
                               const uint8_t *aad, size_t aad_len,
                               uint8_t *packet, size_t *out_len);

/* RFC 9001 §5.3 Initial packet unprotection.
 * Removes header protection and AEAD-opens. Returns 0 on success. */
int quic_unprotect_initial_packet(const uint8_t *dcid, size_t dcid_len,
                                 const uint8_t *packet, size_t packet_len,
                                 uint64_t *pn_out, uint8_t *payload_out,
                                 size_t *payload_len_out);

/* Header protection: apply mask to first byte and packet number bytes.
 * For long headers, first byte XORs with mask[0] & 0x0f.
 * For short headers, first byte XORs with mask[0] & 0x1f.
 * pn_bytes are XORed with mask[1..pn_len]. Returns 0 on success. */
int quic_hp_apply(uint8_t *header, size_t header_len, int pn_offset, int pn_len,
                  const uint8_t *mask, int is_long);

/* Remove header protection: recover pn_len and pn from protected header.
 * mask must be pre-computed from the sample. Returns 0 on success. */
int quic_hp_remove(uint8_t *header, size_t header_len, int pn_offset,
                   const uint8_t *mask, int is_long, int *pn_len_out, uint64_t *pn_out);

/* QUIC Initial packet protection (RFC 9001 §5.3).
 * Seal: encrypts payload with AEAD, applies header protection.
 * aead: QUIC_AEAD_AES128GCM (0) for Initial.
 * hp: QUIC_HP_AES (0) for AES-based suites.
 * Returns 0 on success, sets *packet_len. */
int quic_protect_initial(const uint8_t *dcid, size_t dcid_len,
                         uint64_t pn, int pn_len,
                         const uint8_t *payload, size_t payload_len,
                         const uint8_t *aad, size_t aad_len,
                         uint8_t *packet, size_t *packet_len);

/* Unprotect a QUIC Initial packet.
 * Derives keys from dcid, unprotects header and payload.
 * Returns 0 on success, sets *pn_out, *payload_out, *payload_len_out. */
int quic_unprotect_initial(const uint8_t *dcid, size_t dcid_len,
                           const uint8_t *packet, size_t packet_len,
                           uint64_t *pn_out, uint8_t *payload_out, size_t *payload_len_out);

#endif /* MF_QUIC_H */
