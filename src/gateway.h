#ifndef MF_GATEWAY_H
#define MF_GATEWAY_H

#include "common.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>

/* API gateway module: API key auth, per-IP/API-key/client rate limiting,
 * HMAC-SHA256 request signing validation and request/response transforms.
 *
 * Signing scheme (v1):
 *   Headers: X-MF-Key-Id, X-MF-Timestamp (Unix seconds, decimal),
 *            X-MF-Signature: v1=<64 lowercase hex>
 *   Canonical string (no trailing newline):
 *     METHOD "\n" TARGET "\n" TIMESTAMP "\n" <sha256_hex(body)> "\n" KEY_ID
 *   Signature = HMAC-SHA256(signing_key.secret, canonical_string).
 *
 * Rate limiting uses an integer milli-token bucket per worker process
 * (capacity = limit, refill = limit tokens per window seconds). */

#define MF_GW_RATE_ENTRIES 1024
#define MF_GW_REPLAY_ENTRIES 1024

typedef struct {
    int used;
    unsigned site;
    unsigned scope;
    char key[192];
    uint64_t tokens_milli;
    uint64_t last_ms;
} MfGwRateEntry;

typedef struct {
    uint32_t used;
    uint8_t hash[32];
    uint64_t expires_ms;
} MfGwReplayEntry;

typedef struct {
    MfGwRateEntry entries[MF_GW_RATE_ENTRIES];
    MfGwReplayEntry replay[MF_GW_REPLAY_ENTRIES];
    uint32_t replay_cursor;   /* FIFO eviction position when replay full */
} MfGateway;

typedef struct {
    int status;               /* 0 = allowed, otherwise HTTP error status */
    const char *error;        /* stable JSON error code */
    const char *reason;       /* optional detail for logs/tests */
    unsigned retry_after;     /* seconds (429) */
    unsigned limit;           /* rate limit (429/allowed) */
    unsigned remaining;       /* remaining tokens (429/allowed) */
    char api_key_id[MF_GW_NAME_LEN]; /* matched identity */
    char signer_id[MF_GW_NAME_LEN];  /* matched signing key id */
} MfGatewayResult;

typedef struct {
    const char *api_key_id;
    const char *client_ip;
    const char *request_id;
    const char *method;
    size_t method_len;
    const char *path;
    size_t path_len;
} MfGatewayVars;

void mf_gateway_init(MfGateway *gw);

/* 1 if raw header block contains exactly one header `name` with value copied
 * into out (trimmed); duplicates/oversize are rejected. 0 missing, -1 bad. */
int mf_gateway_header_get(const char *raw, size_t raw_len, const char *name,
                          char *out, size_t cap);

/* API key authentication. 0 = ok (allowed / disabled), 1 = denied (res set). */
int mf_gateway_authenticate(const Site *site, const char *raw, size_t raw_len,
                            MfGatewayResult *res);

/* Rate limiting for all configured site rules. 0 = allowed, 1 = denied. */
int mf_gateway_rate_limit(MfGateway *gw, const Site *site,
                          unsigned site_index, const char *client_ip,
                          const char *api_key_id, uint64_t now_ms,
                          MfGatewayResult *res);

/* Request signature validation including a bounded replay cache in `gw`
 * (HMAC-verified signatures cannot be reused within the skew window).
 * 0 = ok (allowed / disabled), 1 = denied (res describes replay/error). */
int mf_gateway_check_signature(MfGateway *gw, const Site *site,
                               const char *raw, size_t raw_len,
                               const char *method, size_t method_len,
                               const char *target, size_t target_len,
                               const char *body, size_t body_len,
                               uint64_t now_sec, MfGatewayResult *res);

/* Construct the v1 canonical string. Returns length or -1 if out_cap too
 * small. */
int mf_gateway_canonical(const char *method, size_t method_len,
                         const char *target, size_t target_len,
                         const char *timestamp, size_t timestamp_len,
                         const char *body, size_t body_len,
                         const char *key_id, size_t key_id_len,
                         char *out, size_t out_cap);

/* 1 if the site has request header transform rules. Build the transformed
 * HTTP/1 header block (request line + modified headers + blank line) into
 * out. Returns 0 or -1 (OOM/invalid header injection/too large). */
int mf_gateway_has_request_transform(const Site *site);
int mf_gateway_build_request_headers(const Site *site, const char *raw,
                                     size_t raw_len,
                                     const MfGatewayVars *vars, Buffer *out);

/* Apply response header/body transforms in-place to a complete HTTP/1
 * response (headers at minimum; body when fully buffered). Returns 1 if
 * modified, 0 if unchanged/disabled, -1 on allocation or encoding failure
 * (response left unchanged on failure). */
int mf_gateway_has_response_transform(const Site *site);
int mf_gateway_filter_response(const Site *site, Buffer *resp,
                               const MfGatewayVars *vars);

const char *mf_gateway_scope_name(unsigned scope);
int mf_gateway_ct_equal(const void *a, size_t alen, const void *b, size_t blen);

#endif /* MF_GATEWAY_H */
