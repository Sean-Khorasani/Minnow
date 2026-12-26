#ifndef MF_TLS_API_H
#define MF_TLS_API_H

/* TLS backend abstraction.
 *
 * Server and Conn code includes ONLY this header — no mbedTLS or OpenSSL
 * types or headers leak outside src/tls/. The build selects the backend with
 * `make TLS_BACKEND=mbedtls` (default, vendored static link) or
 * `make TLS_BACKEND=openssl` (shared system libraries). Both backends
 * implement identical configuration semantics: min/max TLS version, explicit
 * suite preference order, per-site cert/key, SNI cert selection, session
 * tickets, and nonblocking handshake/read/write over the same Conn buffers
 * the plaintext path uses.
 *
 * The nonblocking contract mirrors the WebSocket tunnel module: the caller
 * drives each Conn through handshake -> read -> write pumps and asks the TLS
 * layer which epoll interest it wants (want_read/want_write). The handshake
 * pump returns MF_TLS_OK/MF_TLS_WANT_READ/MF_TLS_WANT_WRITE/MF_TLS_ERROR; the
 * read pump returns bytes appended / 0 (needs more input or a write flush
 * per the want flags) / MF_TLS_IO_EOF / MF_TLS_ERROR; the write pump returns
 * bytes accepted / 0 (would block per the want flags) / MF_TLS_ERROR. */

#include "common.h"
#include "util.h"

#include <stddef.h>

#define MF_TLS_BACKEND_NONE    0 /* built without TLS (stub) */
#define MF_TLS_BACKEND_MBEDTLS 1
#define MF_TLS_BACKEND_OPENSSL 2

/* Shared pump status codes. Positive values are pump status, never byte
 * counts: read/write return byte counts (>0) or 0 for "would block". */
#define MF_TLS_OK          0
#define MF_TLS_WANT_READ   1
#define MF_TLS_WANT_WRITE  2
#define MF_TLS_ERROR      (-1)
#define MF_TLS_IO_EOF     (-2) /* clean close_notify or transport EOF */

/* Backend-independent TLS capability struct. */
typedef struct {
    int backend;                  /* MF_TLS_BACKEND_* */
    const char *name;             /* "mbedTLS" / "OpenSSL" */
    const char *version;          /* library version string */
    int max_major;                /* highest TLS major version offered (1) */
    int max_minor;                /* highest TLS minor version offered (3) */
    int tickets;                  /* stateless session tickets supported */
    int ocsp_stapling;            /* OCSP stapling supported */
    int crl;                      /* CRL parsing supported */
    int mlkem;                    /* PQ key exchange groups (hybrid + raw ML-KEM) */
    int mldsa;                    /* ML-DSA dual-cert authentication supported */
    int alpn;                     /* ALPN negotiation */
    int resumption;               /* resumption supported (tickets or cache) */
    int cert_compression;         /* RFC 8879 TLS 1.3 zlib cert compression */
    int mtls;                     /* client-certificate verification / CRL */
    int quic_tls;                 /* RFC 9001 QUIC TLS callbacks supported */
    int early_data;               /* QUIC 0-RTT / TLS early data supported */
    int ech;                      /* RFC 9849 Encrypted ClientHello */
} MfTlsCapability;

/* One parsed certificate chain + private key, per server block. Filled by
 * config/server; site_index links the SNI match back to cfg.sites[]. */
typedef struct {
    unsigned site_index;
    char cert_path[MF_PATH_LEN];
    char key_path[MF_PATH_LEN];
    char pq_cert_path[MF_PATH_LEN]; /* optional ML-DSA dual-cert ("" = none) */
    char pq_key_path[MF_PATH_LEN];
    SiteName names[MF_MAX_NAMES];
    unsigned name_count;
    int is_default;               /* default_server on this site */
    unsigned min_major;           /* 1 */
    unsigned min_minor;           /* 2 or 3 */
    unsigned cert_compression;    /* RFC 8879 zlib certificate compression */
    unsigned cert_comp_line;      /* config line for fail-closed errors */
    char client_ca_path[MF_PATH_LEN]; /* optional client CA bundle (mTLS) */
    char crl_path[MF_PATH_LEN];       /* optional CRL for client certs */
    unsigned verify_client;       /* 0 off, 1 optional, 2 required */
    const char *alpn;            /* per-site ALPN list (comma-separated) */
} MfTlsCertSource;

/* Server context: one per config (holds suite order, groups, ticket keys and
 * per-site cert/key material). Created once in main() before fork; workers
 * inherit it and call mf_tls_context_reseed() after fork. */
typedef struct MfTlsContext MfTlsContext;

/* Per-connection TLS state. */
typedef struct MfTlsConn MfTlsConn;

/* ---- global context lifecycle (main, before fork) ---- */

/* Creates the TLS context for the compiled-in backend and reports the
 * library capability through *capability_out. Returns NULL when the backend
 * cannot be initialized. */
const MfTlsCapability *mf_tls_context_create(MfTlsContext **ctx,
                                             const MfTlsCapability **capability_out);

/* Registers one site's certificate + key (paths resolved to absolute before
 * this call). Returns 0 on success. Fail-closed: parse/key-pair errors return
 * -1 with *error set to a backend error string. */
int mf_tls_context_add_cert(MfTlsContext *ctx, const MfTlsCertSource *source,
                            char *error, size_t error_len);

/* Loads a CRL file (DER or PEM) for client-certificate checking. Returns 0
 * on success, -1 with *error set. */
int mf_tls_context_add_crl(MfTlsContext *ctx, const char *path,
                           char *error, size_t error_len);

/* Loads a DER OCSP response for stapling for one site. Returns 0 on success,
 * -1 with *error set. Backends without server-side stapling report -1. */
int mf_tls_context_add_ocsp(MfTlsContext *ctx, unsigned site_index,
                            const char *path,
                            char *error, size_t error_len);
/* Re-checks loaded OCSP staple files (mtime/size) and refreshes cached DER
 * without requiring a config reload; returns the number of refreshed sites,
 * or -1 when the backend has no OCSP stapling. */
int mf_tls_context_refresh_ocsp(MfTlsContext *ctx);

/* Replaces one site's SNI name list/default flag after a config reload. */
int mf_tls_context_update_site_names(MfTlsContext *ctx, unsigned site_index,
                                     const SiteName *names,
                                     unsigned name_count, int is_default);

/* Sets the context-wide minimum TLS version (1.2 or 1.3; never below 1.2).
 * Returns 0 on success, -1 on an unsupported value. Per-site minimums are
 * enforced per handshake from MfTlsCertSource.min_minor. */
int mf_tls_context_set_min_version(MfTlsContext *ctx, unsigned major,
                                   unsigned minor);

/* Sets the ALPN protocol preference order (comma-separated, e.g.
 * "http/1.1"). The list must stay valid for the context lifetime; the
 * backend copies it. Returns 0 on success, -1 with *error set on invalid
 * or too-long protocol lists. */
int mf_tls_context_set_alpn(MfTlsContext *ctx, const char *protocols,
                            char *error, size_t error_len);

/* Enables or disables stateless session tickets for the context. Must be
 * called before fork. Returns 0 on success, -1 when tickets are requested
 * but unavailable in this build. */
int mf_tls_context_set_tickets(MfTlsContext *ctx, int enabled);
/* Maximum ticket age accepted for QUIC 0-RTT early data (seconds). Ticket
 * age is additionally checked against the client's obfuscated age by the TLS
 * stack; this caps how long a ticket may be used for 0-RTT after issuance. */
#define MF_TLS_EARLY_DATA_MAX_AGE_SEC 60u

/* Enable/disable TLS 1.3 early data (QUIC 0-RTT); returns -1 if unsupported. */
int mf_tls_context_set_early_data(MfTlsContext *ctx, int enabled);
/* Load an ECH PEM keypair/config or ECHConfigList file (RFC 9849). Returns 0
 * on success, -1 if unsupported or the file has no usable ECH private key. */
int mf_tls_context_add_ech(MfTlsContext *ctx, const char *path,
                           char *error, size_t error_len);

/* Picks the default (no-SNI) certificate and prepares the context for
 * handshakes. Must be called after all certs are added and before fork.
 * Returns 0 on success, -1 with *error set when no usable cert exists. */
int mf_tls_context_finalize(MfTlsContext *ctx, char *error, size_t error_len);

/* Reseeds the CSPRNG in each forked worker so no two workers reuse the
 * parent's post-seed DRBG stream. Returns 0 on success. */
int mf_tls_context_reseed(MfTlsContext *ctx);

/* Frees the context. */
void mf_tls_context_destroy(MfTlsContext *ctx);

/* Marks a context as retired (after a config reload swapped in a new one).
 * It is freed immediately when no live connection references it, otherwise
 * when the last such connection is destroyed. */
void mf_tls_context_retire(MfTlsContext *ctx);

/* ---- per-connection lifecycle (worker processes) ---- */

/* Creates a TLS connection state bound to fd (nonblocking). site_mask is a
 * bitmask of cfg.sites[] indices allowed on the accepting tls_listen socket
 * (bit i = sites[i]); default_site is the fallback when SNI is absent or
 * unmatched. Returns NULL on allocation failure. */
MfTlsConn *mf_tls_conn_create(MfTlsContext *ctx, int fd, uint64_t site_mask,
                              int default_site);

/* Feeds raw ciphertext bytes read from the socket into the TLS layer.
 * Returns 0 on success, -1 on a fatal protocol/allocation error. */
int mf_tls_feed(MfTlsConn *conn, const void *data, size_t len);

/* Signals transport EOF (the peer closed the TCP stream). After pending
 * ciphertext is consumed, handshake/read pumps report end-of-stream instead
 * of waiting for more input. Returns 0 on success. */
int mf_tls_feed_eof(MfTlsConn *conn);

/* Nonblocking handshake pump. Call on readability/writability until it
 * returns MF_TLS_OK; then set EP0LL interest from the want flags. */
int mf_tls_handshake(MfTlsConn *conn);

/* Nonblocking decrypt pump: appends plaintext to out and returns the number
 * of bytes appended (>0), 0 when no complete plaintext is available (retry
 * when readable/writable per want flags), MF_TLS_IO_EOF on close_notify/EOF,
 * or MF_TLS_ERROR on a fatal TLS error. */
int mf_tls_read(MfTlsConn *conn, Buffer *out);

/* Nonblocking encrypt pump: returns plaintext bytes accepted (>0), 0 when
 * the socket would block (retry with the SAME data/len on the next want
 * event), or MF_TLS_ERROR. */
int mf_tls_write(MfTlsConn *conn, const void *data, size_t len);

/* After a successful handshake: negotiated TLS version ("TLSv1.2"), cipher
 * suite name. Valid only after mf_tls_handshake() returned MF_TLS_OK. */
const char *mf_tls_version(MfTlsConn *conn);
const char *mf_tls_ciphersuite(MfTlsConn *conn);
/* Negotiated ALPN protocol, or NULL when the client offered none / no
 * match was required. Valid after mf_tls_handshake() returned MF_TLS_OK. */
const char *mf_tls_alpn(MfTlsConn *conn);

/* Site index selected by the ClientHello SNI (or default site when SNI is
 * absent/unmatched), or -1 before the context is finalized. */
int mf_tls_conn_site(const MfTlsConn *conn);

/* Epoll interest currently wanted by the last pump call. */
int mf_tls_want_read(MfTlsConn *conn);
int mf_tls_want_write(MfTlsConn *conn);

/* Best-effort TLS close_notify (ignores EAGAIN) before destroying a Conn. */
void mf_tls_close_notify(MfTlsConn *conn);

/* Frees the per-connection state. */
void mf_tls_conn_destroy(MfTlsConn *conn);

/* ---- RFC 9001 QUIC TLS: handshake messages over QUIC CRYPTO frames ---- */

/* Encryption levels; values match the backend callback wire order used by
 * OpenSSL's OSSL_RECORD_PROTECTION_LEVEL_* constants. */
#define MF_QUIC_ENC_INITIAL     0
#define MF_QUIC_ENC_EARLY       1
#define MF_QUIC_ENC_HANDSHAKE   2
#define MF_QUIC_ENC_APPDATA     3

typedef struct MfQuicTls MfQuicTls;

typedef struct {
    void *arg;
    /* Handshake bytes produced for transmission at `level`. */
    void (*send_crypto)(void *arg, int level, const unsigned char *data, size_t len);
    /* Traffic secret established at `level`; direction 0=read, 1=write.
     * aead/hash are QUIC_AEAD_* / QUIC_HASH_* values. */
    void (*yield_secret)(void *arg, int level, int direction,
                         int aead, int hash,
                         const unsigned char *secret, size_t len);
    /* Peer transport parameters received in the TLS extension. */
    void (*got_transport_params)(void *arg, const unsigned char *params, size_t len);
    /* TLS alert emitted by the handshake. */
    void (*alert)(void *arg, int alert_code);
} MfQuicTlsCb;

/* Create/destroy a server-side QUIC TLS handshake engine. The default site
 * certificate (with SNI selection) of `ctx` is used. `local_params` is the
 * encoded local transport parameters blob. Returns NULL if the backend does
 * not support QUIC TLS (capability quic_tls == 0). */
MfQuicTls *mf_quic_tls_new(MfTlsContext *ctx, const MfQuicTlsCb *cb,
                           const unsigned char *local_params, size_t local_params_len,
                           char *error, size_t error_len);
void mf_quic_tls_destroy(MfQuicTls *qt);

/* Queue received CRYPTO frame payload at `level` (contiguous helper; the
 * caller supplies already-reassembled bytes). Returns 0 on success. */
int mf_quic_tls_feed(MfQuicTls *qt, int level,
                     const unsigned char *data, size_t len);

/* Drive the TLS handshake until it needs more input or completes.
 * Returns 1 when the handshake is complete, 0 if more CRYPTO data is needed,
 * -1 on a fatal error. */
int mf_quic_tls_handshake(MfQuicTls *qt);

int mf_quic_tls_done(const MfQuicTls *qt);
/* Negotiated ALPN protocol, or NULL before/without selection. */
const char *mf_quic_tls_alpn(const MfQuicTls *qt);

#endif /* MF_TLS_API_H */
