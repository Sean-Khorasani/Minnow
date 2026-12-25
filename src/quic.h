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
 * XOR is symmetric: apply and remove are the same operation.
 * Long headers mask the low 4 bits of first byte; short headers low 5. */
int quic_hp_apply(uint8_t *header, size_t header_len, int pn_offset, int pn_len,
                  const uint8_t *mask, int is_long);

/* IV = base_iv XOR (zero-padded packet number) per RFC 9001 §5.3. */
void quic_compute_iv(const uint8_t *base_iv, size_t iv_len, uint64_t pn,
                     uint8_t *iv_out);

/* Packet number length (1..4) from the low 2 bits of a first byte. */
int quic_pn_len_from_first_byte(uint8_t first_byte);

/* RFC 9001 §5.3 Initial packet protection / unprotection.
 * aad is the unprotected header (including PN) for protect; for unprotect a
 * work copy of the header is rebuilt internally. */
int quic_protect_initial_packet(const uint8_t *dcid, size_t dcid_len,
                                uint64_t pn, int pn_len,
                                const uint8_t *payload, size_t payload_len,
                                const uint8_t *aad, size_t aad_len,
                                uint8_t *packet, size_t *out_len);
int quic_unprotect_initial_packet(const uint8_t *dcid, size_t dcid_len,
                                  const uint8_t *packet, size_t packet_len,
                                  uint64_t *pn_out, uint8_t *payload_out,
                                  size_t *payload_len_out);

/* --- Transport parameters (RFC 9000 §18) --- */

typedef struct {
    int has_original_dcid;
    uint8_t original_dcid[20];
    size_t original_dcid_len;
    uint64_t max_idle_timeout;
    int has_stateless_reset_token;
    uint8_t stateless_reset_token[16];
    uint64_t max_udp_payload_size;
    uint64_t initial_max_data;
    uint64_t initial_max_stream_data_bidi_local;
    uint64_t initial_max_stream_data_bidi_remote;
    uint64_t initial_max_stream_data_uni;
    uint64_t initial_max_streams_bidi;
    uint64_t initial_max_streams_uni;
    uint64_t ack_delay_exponent;
    uint64_t max_ack_delay;
    int disable_active_migration;
    uint64_t active_connection_id_limit;
    int has_initial_scid;
    uint8_t initial_scid[20];
    size_t initial_scid_len;
    int has_retry_scid;
    uint8_t retry_scid[20];
    size_t retry_scid_len;
    uint64_t max_datagram_frame_size;
} QuicTransportParams;

void quic_transport_params_defaults(QuicTransportParams *tp);
int quic_transport_params_encode(const QuicTransportParams *tp,
                                 uint8_t *out, size_t cap, size_t *out_len);
/* Returns 0 on success, -1 on malformed input (duplicate param, bad length,
 * integer out of its permitted range). Unknown parameters are skipped. */
int quic_transport_params_decode(const uint8_t *buf, size_t len,
                                 QuicTransportParams *tp);

/* --- Frames (RFC 9000 §19) --- */

#define QUIC_FRAME_PADDING             0x00
#define QUIC_FRAME_PING                0x01
#define QUIC_FRAME_ACK                 0x02
#define QUIC_FRAME_ACK_ECN             0x03
#define QUIC_FRAME_RESET_STREAM        0x04
#define QUIC_FRAME_STOP_SENDING        0x05
#define QUIC_FRAME_CRYPTO              0x06
#define QUIC_FRAME_NEW_TOKEN           0x07
#define QUIC_FRAME_STREAM              0x08 /* low 3 bits are flags */
#define QUIC_FRAME_STREAM_FIN          0x01
#define QUIC_FRAME_STREAM_LEN          0x02
#define QUIC_FRAME_STREAM_OFF          0x04
#define QUIC_FRAME_STREAM_MASK         (QUIC_FRAME_STREAM | 0x07)
#define QUIC_FRAME_MAX_DATA            0x10
#define QUIC_FRAME_MAX_STREAM_DATA     0x11
#define QUIC_FRAME_MAX_STREAMS_BIDI    0x12
#define QUIC_FRAME_MAX_STREAMS_UNI     0x13
#define QUIC_FRAME_DATA_BLOCKED        0x14
#define QUIC_FRAME_STREAM_DATA_BLOCKED 0x15
#define QUIC_FRAME_STREAMS_BLOCKED_BIDI 0x16
#define QUIC_FRAME_STREAMS_BLOCKED_UNI 0x17
#define QUIC_FRAME_NEW_CONNECTION_ID   0x18
#define QUIC_FRAME_RETIRE_CONNECTION_ID 0x19
#define QUIC_FRAME_PATH_CHALLENGE      0x1a
#define QUIC_FRAME_PATH_RESPONSE       0x1b
#define QUIC_FRAME_CONNECTION_CLOSE    0x1c
#define QUIC_FRAME_CONNECTION_CLOSE_APP 0x1d
#define QUIC_FRAME_HANDSHAKE_DONE      0x1e

typedef struct {
    uint64_t type;
    uint64_t stream_id;
    uint64_t offset;
    uint64_t error_code;
    uint64_t final_size;
    uint64_t limit;
    uint64_t ack_delay;
    uint64_t ack_range_count;
    uint64_t ack_first_range;
    uint64_t seq;
    uint64_t retire_prior_to;
    const uint8_t *data;   /* STREAM/CRYPTO/NEW_TOKEN/CONNECTION_CLOSE reason/CID */
    size_t data_len;
    uint8_t reset_token[16];
    int has_reset_token;
    int fin;
} QuicFrame;

/* Decode one frame. Returns 0 and sets *consumed, or -1 on malformed input. */
int quic_frame_decode(const uint8_t *buf, size_t len, QuicFrame *out,
                      size_t *consumed);

/* Frame builders; return bytes written or -1 on insufficient capacity. */
int quic_frame_encode_ping(uint8_t *out, size_t cap);
int quic_frame_encode_padding(uint8_t *out, size_t cap, size_t count);
int quic_frame_encode_ack(uint8_t *out, size_t cap, uint64_t largest,
                          uint64_t delay, uint64_t range_count,
                          uint64_t first_range);
int quic_frame_encode_crypto(uint8_t *out, size_t cap, uint64_t offset,
                             const uint8_t *data, size_t len);
int quic_frame_encode_stream(uint8_t *out, size_t cap, uint64_t stream_id,
                             uint64_t offset, const uint8_t *data, size_t len,
                             int fin, int with_offset, int with_len);
int quic_frame_encode_max_data(uint8_t *out, size_t cap, uint64_t max_data);
int quic_frame_encode_max_stream_data(uint8_t *out, size_t cap,
                                      uint64_t stream_id, uint64_t max_data);
int quic_frame_encode_connection_close(uint8_t *out, size_t cap,
                                       uint64_t error_code, uint64_t frame_type,
                                       const uint8_t *reason, size_t reason_len);

/* --- Packet headers (RFC 9000 §17) --- */

/* Parsed header view. For short headers, dcid_len must be supplied by the
 * caller (it is not encoded on the wire). header_len is the byte offset of
 * the packet number; pn_offset == header_len. */
typedef struct {
    int is_long;
    int packet_type;      /* long: 0..3 (Initial/0-RTT/Handshake/Retry);
                             -1 for Version Negotiation or short header */
    uint32_t version;     /* long only (0 for short) */
    uint8_t first_byte;
    uint8_t dcid[20];
    size_t dcid_len;
    uint8_t scid[20];     /* long only */
    size_t scid_len;
    const uint8_t *token; /* Initial/Retry token points into input; else NULL */
    size_t token_len;
    uint64_t length;      /* Length field (long headers except Retry) */
    size_t header_len;    /* bytes before packet number */
    size_t pn_offset;     /* == header_len (short: 1 + dcid_len) */
} QuicHeader;

/* Parse a QUIC packet header.
 * - Rejects non-v1-wire truncation: for Initial/Handshake/0-RTT the Length
 *   field must not exceed the remaining bytes.
 * - Version 0 is parsed as Version Negotiation (fixed-bit/unused checks).
 * - Retry: token is everything before the 16-byte integrity tag.
 * Returns 0 on success, -1 on malformed input. */
int quic_header_parse(const uint8_t *buf, size_t len, size_t short_dcid_len,
                      QuicHeader *out);

/* Build a long header. For Initial the token length field and token bytes are
 * written; for Retry the token is written raw (caller appends the 16-byte
 * integrity tag) and length is ignored; for Handshake/0-RTT only Length is
 * written. Returns total header bytes or -1 on error/capacity. */
int quic_header_build_long(uint8_t *out, size_t cap, int type, uint32_t version,
                           const uint8_t *dcid, size_t dcid_len,
                           const uint8_t *scid, size_t scid_len,
                           const uint8_t *token, size_t token_len,
                           uint64_t length, int pn_len);

/* Build a short header (fixed bit set, spin 0, reserved 0, key phase 0). */
int quic_header_build_short(uint8_t *out, size_t cap, const uint8_t *dcid,
                            size_t dcid_len, int pn_len);

#endif /* MF_QUIC_H */
