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

#endif /* MF_QUIC_H */
