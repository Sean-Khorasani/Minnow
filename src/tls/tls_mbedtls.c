/* mbedTLS TLS backend.
 *
 * Implements src/tls_api.h over the vendored Mbed TLS 3.6.5 static library.
 * Design:
 *   - One MfTlsContext per config (created in main, inherited by workers):
 *     holds per-site cert/key material, explicit suite order + groups,
 *     session-ticket keys and the DRBG.
 *   - One MfTlsConn per connection: an mbedtls_ssl_context with custom BIO
 *     callbacks over the connection's raw input queue and nonblocking fd.
 *   - SNI: the ClientHello server_name selects the server block and its cert
 *     before the first HTTP byte arrives. Exact names win over single-label
 *     wildcards, then default_server, then the first loaded site.
 *   - Nonblocking: BIO WANT_READ/WANT_WRITE map to want flags that drive the
 *     server's epoll interest, mirroring the WebSocket tunnel pumps.
 *   - Suite order is explicit (RFC 9325 section 4.2 / RFC 7905), never the
 *     library defaults; TLS 1.2 minimum is enforced globally and per-site.
 */
#include "tls_api.h"
#include "common.h"
#include "util.h"
#include "crypto/kem_ml.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mbedtls/build_info.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/ssl_ticket.h"
#include "mbedtls/x509_crl.h"
#include "mbedtls/x509_crt.h"

/* Bound raw ciphertext queued for one handshake/read pump. The server feeds
 * one socket read chunk at a time and immediately pumps mbedTLS; this cap is
 * a defensive ceiling against a caller feeding without draining. */
#define MF_TLS_INPUT_MAX (256u * 1024u)

typedef struct {
    mbedtls_x509_crt crt;
    mbedtls_pk_context pk;
    mbedtls_x509_crt client_ca;
    mbedtls_x509_crl client_crl;
    int has_client_ca;
    int has_client_crl;
    unsigned verify_client;
    SiteName names[MF_MAX_NAMES];
    unsigned name_count;
    unsigned min_minor;
    int is_default;
    int loaded;
    char alpn[256];               /* per-site ALPN list (validated post-handshake) */
} SiteTlsMaterial;

struct MfTlsContext {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_config conf;
    mbedtls_x509_crl crl;
    int crl_loaded;
    SiteTlsMaterial *site_mat;   /* MF_MAX_SITES entries */
    int default_site;            /* -1 until finalize picks one */
    int any_cert;
    int ticket_inited;
    int ticket_ready;
    mbedtls_ssl_ticket_context ticket_ctx;
    int *suite_ids;              /* owned; mbedTLS stores the pointer */
    char *alpn_storage;          /* owned backing store for alpn_list[] */
    const char **alpn_list;      /* NULL-terminated, mbedTLS stores pointer */
    int tickets_enabled;
    unsigned min_major;
    unsigned min_minor;
    int refs;                   /* live TLS connections using this ctx */
    int retired;               /* swapped out by config reload */
};

/* Suite preference order (RFC 9325 section 4.2, RFC 7905). Names are
 * resolved through mbedtls_ssl_get_ciphersuite_id() so an unknown name fails
 * loudly at startup instead of silently degrading. */
static const char *const suite_order[] = {
    /* TLS 1.3 (RFC 8446 section 6.1): AES-256-GCM first, then AES-128, then
     * ChaCha20. mbedTLS spells these with the "TLS1-3-" prefix. */
    "TLS1-3-AES-256-GCM-SHA384",
    "TLS1-3-AES-128-GCM-SHA256",
    "TLS1-3-CHACHA20-POLY1305-SHA256",
    /* TLS 1.2 (RFC 7905 order: ECDHE-ECDSA before ECDHE-RSA, AES-256 before
     * AES-128, ChaCha last). No CBC/CCM/static-RSA/DHE suites. */
    "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384",
    "TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384",
    "TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256",
    "TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256",
    "TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256",
    "TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256",
    NULL
};

struct MfTlsConn {
    MfTlsContext *ctx;
    mbedtls_ssl_context ssl;
    Buffer in;          /* raw ciphertext not yet consumed by mbedTLS */
    size_t in_off;      /* consumed prefix of in */
    int fd;
    int want_read;
    int want_write;
    int input_eof;
    int handshake_done;
    int dead;
    int site;           /* SNI-selected (or listener default) site index */
    uint64_t site_mask; /* cfg.sites[] indices served by this listener */
    int default_site;   /* fallback site when SNI is absent/unmatched */
};

/* ---------- hostname matching (SNI) ---------- */

static void ascii_lower(char *out, const unsigned char *in, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned char c = in[i];
        out[i] = (char)((c >= 'A' && c <= 'Z') ? c + 32 : c);
    }
    out[len] = 0;
}

static int sni_name_match(const SiteName *name, const char *host) {
    size_t hn = strlen(host), nn;
    if (!name->name[0]) return 0;
    nn = strlen(name->name);
    if (!name->is_wildcard)
        return hn == nn && !memcmp(host, name->name, nn);
    {
        /* "*.suffix" matches exactly one leading DNS label: one dot in the
         * whole host, and the suffix after it matches byte-for-byte. */
        size_t suffix_len;
        const char *dot;
        if (nn < 3 || name->name[0] != '*' || name->name[1] != '.') return 0;
        suffix_len = nn - 2;
        if (hn < 2) return 0;
        dot = memchr(host, '.', hn);
        if (!dot || dot == host) return 0;
        if (memchr(dot + 1, '.', (size_t)(host + hn - dot - 1))) return 0;
        if ((size_t)(host + hn - dot - 1) != suffix_len) return 0;
        return !memcmp(dot + 1, name->name + 2, suffix_len);
    }
}

/* Apache/nginx-like precedence: exact, single-label wildcard, listener
 * default, first allowed site. Only sites in site_mask (sites bound to the
 * accepting tls_listen socket) may be selected. Returns -1 when no allowed
 * site has a loaded certificate. */
static int select_site(MfTlsContext *ctx, const char *host, uint64_t mask,
                       int preferred_default) {
    int exact = -1, wild = -1, def = -1, first = -1, site_default = -1;
    unsigned i;
    if (!mask) mask = ~(uint64_t)0;
    for (i = 0; i < MF_MAX_SITES; i++) {
        SiteTlsMaterial *mat = &ctx->site_mat[i];
        unsigned k;
        if (!(mask & ((uint64_t)1 << i))) continue;
        if (!mat->loaded) continue;
        if (first < 0) first = (int)i;
        if (mat->is_default && site_default < 0) site_default = (int)i;
        if (host) {
            for (k = 0; k < mat->name_count; k++) {
                if (sni_name_match(&mat->names[k], host)) {
                    if (mat->names[k].is_wildcard) {
                        if (wild < 0) wild = (int)i;
                    } else if (exact < 0) {
                        exact = (int)i;
                    }
                    break;
                }
            }
        }
    }
    if (preferred_default >= 0 && preferred_default < MF_MAX_SITES &&
        (mask & ((uint64_t)1 << preferred_default)) &&
        ctx->site_mat[preferred_default].loaded)
        def = preferred_default;
    else if (site_default >= 0)
        def = site_default;
    if (host) {
        if (exact >= 0) return exact;
        if (wild >= 0) return wild;
    }
    if (def >= 0) return def;
    return first;
}

/* Certificate selection callback (mbedTLS calls it once per handshake after
 * ClientHello processing, whether or not SNI was sent). Picks the site by
 * SNI within the listener's site mask, then installs that site's cert/key for
 * this handshake. */
static int cert_callback(mbedtls_ssl_context *ssl) {
    MfTlsConn *conn = (MfTlsConn *)mbedtls_ssl_get_user_data_p(ssl);
    MfTlsContext *ctx = conn ? conn->ctx : NULL;
    const unsigned char *sni;
    size_t sni_len = 0;
    char host[256];
    int idx;
    if (!ctx || !conn) return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
    sni = mbedtls_ssl_get_hs_sni(ssl, &sni_len);
    if (sni && sni_len) {
        if (sni_len >= sizeof(host)) return MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE;
        ascii_lower(host, sni, sni_len);
        idx = select_site(ctx, host, conn->site_mask, conn->default_site);
    } else {
        idx = select_site(ctx, NULL, conn->site_mask, conn->default_site);
    }
    if (idx < 0) return MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE;
    {
        SiteTlsMaterial *mat = &ctx->site_mat[idx];
        if (mbedtls_ssl_set_hs_own_cert(ssl, &mat->crt, &mat->pk) != 0)
            return MBEDTLS_ERR_SSL_ALLOC_FAILED;
        if (mat->verify_client) {
            if (!mat->has_client_ca) return MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE;
            mbedtls_ssl_set_hs_authmode(
                ssl, mat->verify_client >= 2 ? MBEDTLS_SSL_VERIFY_REQUIRED
                                             : MBEDTLS_SSL_VERIFY_OPTIONAL);
            mbedtls_ssl_set_hs_ca_chain(
                ssl, &mat->client_ca,
                mat->has_client_crl ? &mat->client_crl : NULL);
#if defined(MBEDTLS_KEY_EXCHANGE_CERT_REQ_ALLOWED_ENABLED)
            mbedtls_ssl_set_hs_dn_hints(ssl, &mat->client_ca);
#endif
        } else {
            mbedtls_ssl_set_hs_authmode(ssl, MBEDTLS_SSL_VERIFY_NONE);
        }
    }
    conn->site = idx;
    return 0;
}

/* ---------- context ---------- */

const MfTlsCapability *mf_tls_context_create(MfTlsContext **ctx_out,
                                             const MfTlsCapability **capability_out) {
    static MfTlsCapability cap;
    MfTlsContext *ctx;
    unsigned i, n;
    int rc;

    memset(&cap, 0, sizeof(cap));
    if (!ctx_out) return NULL;
    *ctx_out = NULL;
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->default_site = -1;
    ctx->min_major = 1;
    ctx->min_minor = 2;
    mbedtls_entropy_init(&ctx->entropy);
    mbedtls_ctr_drbg_init(&ctx->drbg);
    mbedtls_ssl_config_init(&ctx->conf);
    mbedtls_x509_crl_init(&ctx->crl);
    mbedtls_ssl_ticket_init(&ctx->ticket_ctx);
    ctx->ticket_inited = 1;
    ctx->site_mat = calloc(MF_MAX_SITES, sizeof(*ctx->site_mat));
    if (!ctx->site_mat) goto fail;
    for (i = 0; i < MF_MAX_SITES; i++) {
        mbedtls_x509_crt_init(&ctx->site_mat[i].crt);
        mbedtls_pk_init(&ctx->site_mat[i].pk);
        mbedtls_x509_crt_init(&ctx->site_mat[i].client_ca);
        mbedtls_x509_crl_init(&ctx->site_mat[i].client_crl);
        ctx->site_mat[i].min_minor = 2;
    }
    rc = mbedtls_ctr_drbg_seed(&ctx->drbg, mbedtls_entropy_func,
                               &ctx->entropy,
                               (const unsigned char *)"mfws-tls", 8);
    if (rc) goto fail;
    rc = mbedtls_ssl_config_defaults(&ctx->conf, MBEDTLS_SSL_IS_SERVER,
                                     MBEDTLS_SSL_TRANSPORT_STREAM,
                                     MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc) goto fail;
    mbedtls_ssl_conf_rng(&ctx->conf, mbedtls_ctr_drbg_random, &ctx->drbg);
    mbedtls_ssl_conf_cert_cb(&ctx->conf, cert_callback);
    mbedtls_ssl_conf_min_tls_version(&ctx->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&ctx->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    /* Explicit suite preference order (both backends must agree). */
    n = 0;
    while (suite_order[n]) n++;
    ctx->suite_ids = calloc(n + 1, sizeof(*ctx->suite_ids));
    if (!ctx->suite_ids) goto fail;
    for (i = 0; i < n; i++) {
        int id = mbedtls_ssl_get_ciphersuite_id(suite_order[i]);
        if (id <= 0) goto fail;
        ctx->suite_ids[i] = id;
    }
    ctx->suite_ids[n] = 0;
    mbedtls_ssl_conf_ciphersuites(&ctx->conf, ctx->suite_ids);
    /* Groups: RFC 10024 hybrids first, then the classical required groups
     * (never dropped), then the draft raw ML-KEM groups. Same order as the
     * OpenSSL backend. TLS 1.2 filters these through its ECP curve table and
     * therefore keeps using only the classical groups. */
    {
        static const uint16_t groups[] = {
            MF_TLS_GROUP_X25519MLKEM768,
            MF_TLS_GROUP_SECP256R1MLKEM768,
            MF_TLS_GROUP_SECP384R1MLKEM1024,
            MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
            MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
            MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1,
            MF_TLS_GROUP_MLKEM768,
            MF_TLS_GROUP_MLKEM512,
            MF_TLS_GROUP_MLKEM1024,
            0
        };
        mbedtls_ssl_conf_groups(&ctx->conf, groups);
    }
    /* ALPN default: HTTP/1.1. */
    if (mf_tls_context_set_alpn(ctx, "http/1.1", NULL, 0) != 0) goto fail;
    /* Session tickets: stateless, library-managed, 24h lifetime (< 7d TLS 1.3
     * limit). The key is generated once before fork so all workers share it. */
    if (mbedtls_ssl_ticket_setup(&ctx->ticket_ctx, mbedtls_ctr_drbg_random,
                                 &ctx->drbg, MBEDTLS_CIPHER_AES_256_GCM,
                                 86400) == 0) {
        ctx->ticket_ready = 1;
        ctx->tickets_enabled = 1;
        mbedtls_ssl_conf_session_tickets_cb(&ctx->conf,
                                            mbedtls_ssl_ticket_write,
                                            mbedtls_ssl_ticket_parse,
                                            &ctx->ticket_ctx);
    }
    cap.backend = MF_TLS_BACKEND_MBEDTLS;
    cap.name = "mbedTLS";
    cap.version = MBEDTLS_VERSION_STRING;
    cap.max_major = 1;
    cap.max_minor = 3;
    cap.tickets = ctx->ticket_ready;
    cap.ocsp_stapling = 0; /* mbedTLS 3.6.5 profile has no server stapling API */
    cap.crl = 1;
    cap.mtls = 1;
    cap.mlkem = 1;          /* patched TLS 1.3 groups: hybrid + raw ML-KEM */
    cap.mldsa = 0;          /* Mbed TLS 3.6.5 has no ML-DSA authentication */
    cap.alpn = 1;
    cap.resumption = ctx->ticket_ready;
    cap.quic_tls = 0;       /* QUIC TLS callbacks need staged secret export patch */
    cap.early_data = 0;
    cap.ech = 0;
    cap.cert_compression = 0;
    *ctx_out = ctx;
    if (capability_out) *capability_out = &cap;
    return &cap;

fail:
    mf_tls_context_destroy(ctx);
    return NULL;
}

int mf_tls_context_add_cert(MfTlsContext *ctx, const MfTlsCertSource *source,
                            char *error, size_t error_len) {
    SiteTlsMaterial *mat;
    int rc;
    unsigned k;

    if (!ctx || !source) {
        if (error && error_len) snprintf(error, error_len, "null context or source");
        return -1;
    }
    if (source->cert_compression) {
        if (error && error_len)
            snprintf(error, error_len,
                     "tls_cert_compression (RFC 8879) is not supported on mbedTLS; requires OpenSSL >= 4.0 with zlib");
        return -1;
    }
    if (source->site_index >= MF_MAX_SITES) {
        if (error && error_len) snprintf(error, error_len, "site index out of range");
        return -1;
    }
    if (!source->cert_path[0] || !source->key_path[0]) {
        if (error && error_len) snprintf(error, error_len, "missing cert or key path");
        return -1;
    }
    if (source->pq_cert_path[0] || source->pq_key_path[0]) {
        if (error && error_len)
            snprintf(error, error_len,
                     "tls_cert_pq/tls_key_pq (ML-DSA) require an OpenSSL backend; "
                     "Mbed TLS 3.6.5 has no ML-DSA support");
        return -1;
    }
    mat = &ctx->site_mat[source->site_index];
    if (mat->loaded) {
        if (error && error_len) snprintf(error, error_len, "duplicate certificate for site %u",
                                         source->site_index);
        return -1;
    }
    rc = mbedtls_x509_crt_parse_file(&mat->crt, source->cert_path);
    if (rc != 0) {
        if (error && error_len)
            snprintf(error, error_len, "failed to parse certificate %s: -0x%04x",
                     source->cert_path, (unsigned)-rc);
        mbedtls_x509_crt_free(&mat->crt);
        mbedtls_pk_free(&mat->pk);
        return -1;
    }
    /* Password NULL: unencrypted PKCS#8/PKCS#1/SEC1 keys only (profile has
     * PKCS5 off); encrypted keys fail closed here. f_rng serves RSA blinding. */
    rc = mbedtls_pk_parse_keyfile(&mat->pk, source->key_path, NULL,
                                  mbedtls_ctr_drbg_random, &ctx->drbg);
    if (rc != 0) {
        if (error && error_len)
            snprintf(error, error_len, "failed to parse private key %s: -0x%04x",
                     source->key_path, (unsigned)-rc);
        mbedtls_x509_crt_free(&mat->crt);
        mbedtls_pk_free(&mat->pk);
        return -1;
    }
    rc = mbedtls_pk_check_pair(&mat->crt.pk, &mat->pk,
                               mbedtls_ctr_drbg_random, &ctx->drbg);
    if (rc != 0) {
        if (error && error_len)
            snprintf(error, error_len, "certificate and private key do not match for site %u",
                     source->site_index);
        mbedtls_x509_crt_free(&mat->crt);
        mbedtls_pk_free(&mat->pk);
        return -1;
    }
    mat->name_count = 0;
    for (k = 0; k < source->name_count && k < MF_MAX_NAMES; k++) {
        mat->names[k] = source->names[k];
        /* Defensive normalization: config already sets is_wildcard. */
        if (mat->names[k].name[0] == '*' && mat->names[k].name[1] == '.')
            mat->names[k].is_wildcard = 1;
        mat->name_count++;
    }
    mat->is_default = source->is_default ? 1 : 0;
    for (k = 0; k < mat->name_count; k++)
        if (mat->names[k].is_default) mat->is_default = 1;
    mat->min_minor = (source->min_minor == 3) ? 3 : 2;
    if (source->verify_client && !source->client_ca_path[0]) {
        if (error && error_len)
            snprintf(error, error_len, "tls_verify_client requires tls_client_ca");
        mbedtls_x509_crt_free(&mat->crt);
        mbedtls_pk_free(&mat->pk);
        return -1;
    }
    mat->verify_client = source->verify_client > 2 ? 2 : source->verify_client;
    if (source->client_ca_path[0]) {
        rc = mbedtls_x509_crt_parse_file(&mat->client_ca, source->client_ca_path);
        if (rc != 0) {
            if (error && error_len)
                snprintf(error, error_len,
                         "failed to parse client CA bundle %s: -0x%04x",
                         source->client_ca_path, (unsigned)-rc);
            mbedtls_x509_crt_free(&mat->client_ca);
            mbedtls_x509_crt_free(&mat->crt);
            mbedtls_pk_free(&mat->pk);
            return -1;
        }
        mat->has_client_ca = 1;
    }
    if (source->crl_path[0]) {
        rc = mbedtls_x509_crl_parse_file(&mat->client_crl, source->crl_path);
        if (rc != 0) {
            if (error && error_len)
                snprintf(error, error_len,
                         "failed to parse CRL %s: -0x%04x",
                         source->crl_path, (unsigned)-rc);
            mbedtls_x509_crl_free(&mat->client_crl);
            mbedtls_x509_crt_free(&mat->client_ca);
            mbedtls_x509_crt_free(&mat->crt);
            mbedtls_pk_free(&mat->pk);
            return -1;
        }
        mat->has_client_crl = 1;
    }
    if (source->alpn) {
        size_t al = strlen(source->alpn);
        if (al >= sizeof(mat->alpn)) al = sizeof(mat->alpn) - 1;
        memcpy(mat->alpn, source->alpn, al);
        mat->alpn[al] = 0;
    } else {
        mat->alpn[0] = 0;
    }
    mat->loaded = 1;
    ctx->any_cert = 1;
    return 0;
}

int mf_tls_context_add_crl(MfTlsContext *ctx, const char *path,
                           char *error, size_t error_len) {
    int rc;
    if (!ctx || !path || !path[0]) {
        if (error && error_len) snprintf(error, error_len, "null context or CRL path");
        return -1;
    }
    rc = mbedtls_x509_crl_parse_file(&ctx->crl, path);
    if (rc != 0) {
        if (error && error_len)
            snprintf(error, error_len, "failed to parse CRL %s: -0x%04x",
                     path, (unsigned)-rc);
        return -1;
    }
    ctx->crl_loaded = 1;
    return 0;
}

int mf_tls_context_add_ocsp(MfTlsContext *ctx, unsigned site_index,
                            const char *path,
                            char *error, size_t error_len) {
    (void)ctx; (void)site_index;
    if (error && error_len)
        snprintf(error, error_len, "OCSP stapling is not supported by the mbedTLS backend%s",
                 path && path[0] ? "" : " (empty path)");
    return -1;
}

int mf_tls_context_refresh_ocsp(MfTlsContext *ctx) {
    (void)ctx;
    return -1;
}

int mf_tls_context_update_site_names(MfTlsContext *ctx, unsigned site_index,
                                     const SiteName *names,
                                     unsigned name_count, int is_default) {
    SiteTlsMaterial *mat;
    unsigned k;
    if (!ctx || site_index >= MF_MAX_SITES || !ctx->site_mat) return -1;
    mat = &ctx->site_mat[site_index];
    if (!mat->loaded || (!names && name_count)) return -1;
    mat->name_count = 0;
    for (k = 0; k < name_count && k < MF_MAX_NAMES; k++)
        mat->names[mat->name_count++] = names[k];
    mat->is_default = is_default ? 1 : 0;
    return 0;
}

int mf_tls_context_set_min_version(MfTlsContext *ctx, unsigned major,
                                   unsigned minor) {
    if (!ctx) return -1;
    if (major != 1 || (minor != 2 && minor != 3)) return -1;
    ctx->min_major = major;
    ctx->min_minor = minor;
    mbedtls_ssl_conf_min_tls_version(&ctx->conf,
        minor == 3 ? MBEDTLS_SSL_VERSION_TLS1_3
                   : MBEDTLS_SSL_VERSION_TLS1_2);
    return 0;
}

int mf_tls_context_set_alpn(MfTlsContext *ctx, const char *protocols,
                            char *error, size_t error_len) {
    size_t len, i, count = 1, pos = 0, tok;
    char *storage;
    const char **list;
    int rc;
    if (!ctx || !protocols || !protocols[0]) {
        if (error && error_len) snprintf(error, error_len, "empty ALPN protocol list");
        return -1;
    }
    len = strlen(protocols);
    if (len > 4096) {
        if (error && error_len) snprintf(error, error_len, "ALPN protocol list too long");
        return -1;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)protocols[i];
        if (c == ',') count++;
        if (c < 0x21 || c > 0x7e) {
            if (error && error_len)
                snprintf(error, error_len, "invalid character in ALPN protocol list");
            return -1;
        }
    }
    for (i = 0; i <= len; i++) {
        if (i == len || protocols[i] == ',') {
            size_t tlen = i - pos;
            if (tlen == 0 || tlen > 255) {
                if (error && error_len)
                    snprintf(error, error_len, "invalid ALPN protocol length");
                return -1;
            }
            pos = i + 1;
        }
    }
    storage = malloc(len + 1);
    list = calloc(count + 1, sizeof(*list));
    if (!storage || !list) {
        free(storage);
        free(list);
        if (error && error_len) snprintf(error, error_len, "out of memory");
        return -1;
    }
    memcpy(storage, protocols, len + 1);
    tok = 0;
    list[tok++] = storage;
    for (i = 0; i < len; i++) {
        if (storage[i] == ',') {
            storage[i] = 0;
            list[tok++] = storage + i + 1;
        }
    }
    list[tok] = NULL;
    {
        size_t a, b;
        for (a = 0; a < tok; a++) {
            for (b = 0; b < a; b++) {
                if (!strcmp(list[a], list[b])) {
                    if (error && error_len)
                        snprintf(error, error_len,
                                 "duplicate ALPN protocol \"%s\"", list[b]);
                    free(storage);
                    free(list);
                    return -1;
                }
            }
        }
    }
    rc = mbedtls_ssl_conf_alpn_protocols(&ctx->conf, list);
    if (rc != 0) {
        free(storage);
        free(list);
        if (error && error_len) snprintf(error, error_len, "ALPN list rejected by backend");
        return -1;
    }
    free(ctx->alpn_storage);
    free(ctx->alpn_list);
    ctx->alpn_storage = storage;
    ctx->alpn_list = list;
    return 0;
}

int mf_tls_context_set_tickets(MfTlsContext *ctx, int enabled) {
    if (!ctx) return -1;
    if (enabled) {
        if (!ctx->ticket_ready) return -1;
        mbedtls_ssl_conf_session_tickets_cb(&ctx->conf,
                                            mbedtls_ssl_ticket_write,
                                            mbedtls_ssl_ticket_parse,
                                            &ctx->ticket_ctx);
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
        /* Restore the TLS 1.3 NewSessionTicket count; disabling tickets
         * zeroes it so the server sends none. */
        mbedtls_ssl_conf_new_session_tickets(
            &ctx->conf, MBEDTLS_SSL_TLS1_3_DEFAULT_NEW_SESSION_TICKETS);
#endif
        ctx->tickets_enabled = 1;
    } else {
        mbedtls_ssl_conf_session_tickets_cb(&ctx->conf, NULL, NULL, NULL);
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
        mbedtls_ssl_conf_new_session_tickets(&ctx->conf, 0);
#endif
        ctx->tickets_enabled = 0;
    }
    return 0;
}

int mf_tls_context_finalize(MfTlsContext *ctx, char *error, size_t error_len) {
    int def = -1, first = -1;
    unsigned i;
    int rc;
    if (!ctx) {
        if (error && error_len) snprintf(error, error_len, "null TLS context");
        return -1;
    }
    if (!ctx->any_cert) {
        if (error && error_len) snprintf(error, error_len, "no TLS certificate configured");
        return -1;
    }
    for (i = 0; i < MF_MAX_SITES; i++) {
        if (!ctx->site_mat[i].loaded) continue;
        if (first < 0) first = (int)i;
        if (ctx->site_mat[i].is_default && def < 0) def = (int)i;
    }
    if (def < 0) def = first;
    if (def < 0) {
        if (error && error_len) snprintf(error, error_len, "no usable TLS certificate");
        return -1;
    }
    rc = mbedtls_ssl_conf_own_cert(&ctx->conf, &ctx->site_mat[def].crt,
                                   &ctx->site_mat[def].pk);
    if (rc != 0) {
        if (error && error_len)
            snprintf(error, error_len, "failed to install default certificate: -0x%04x",
                     (unsigned)-rc);
        return -1;
    }
    if (ctx->site_mat[def].verify_client) {
        SiteTlsMaterial *dm = &ctx->site_mat[def];
        if (!dm->has_client_ca) {
            if (error && error_len)
                snprintf(error, error_len, "tls_verify_client requires tls_client_ca");
            return -1;
        }
        mbedtls_ssl_conf_authmode(
            &ctx->conf,
            dm->verify_client >= 2 ? MBEDTLS_SSL_VERIFY_REQUIRED
                                   : MBEDTLS_SSL_VERIFY_OPTIONAL);
        mbedtls_ssl_conf_ca_chain(&ctx->conf, &dm->client_ca,
                                  dm->has_client_crl ? &dm->client_crl : NULL);
    } else {
        mbedtls_ssl_conf_authmode(&ctx->conf, MBEDTLS_SSL_VERIFY_NONE);
    }
    ctx->default_site = def;
    return 0;
}

int mf_tls_context_reseed(MfTlsContext *ctx) {
    int rc;
    if (!ctx) return -1;
    rc = mbedtls_ctr_drbg_reseed(&ctx->drbg,
                                 (const unsigned char *)"mfws-fork", 9);
    return rc == 0 ? 0 : -1;
}

void mf_tls_context_destroy(MfTlsContext *ctx) {
    unsigned i;
    if (!ctx) return;
    if (ctx->ticket_inited)
        mbedtls_ssl_ticket_free(&ctx->ticket_ctx);
    if (ctx->site_mat) {
        for (i = 0; i < MF_MAX_SITES; i++) {
            if (ctx->site_mat[i].loaded) {
                mbedtls_x509_crt_free(&ctx->site_mat[i].crt);
                mbedtls_pk_free(&ctx->site_mat[i].pk);
                mbedtls_x509_crt_free(&ctx->site_mat[i].client_ca);
                mbedtls_x509_crl_free(&ctx->site_mat[i].client_crl);
            }
        }
    }
    free(ctx->site_mat);
    free(ctx->suite_ids);
    free(ctx->alpn_storage);
    free(ctx->alpn_list);
    mbedtls_x509_crl_free(&ctx->crl);
    mbedtls_ssl_config_free(&ctx->conf);
    mbedtls_ctr_drbg_free(&ctx->drbg);
    mbedtls_entropy_free(&ctx->entropy);
    free(ctx);
}

/* ---------- per-connection ---------- */

/* ---------- BIO callbacks ---------- */

/* f_recv: hand queued ciphertext to mbedTLS. WANT_READ when empty. */
static int bio_input(void *p, unsigned char *buf, size_t len) {
    MfTlsConn *c = (MfTlsConn *)p;
    size_t avail, n;
    if (!c || c->dead) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    avail = c->in.len - c->in_off;
    if (!avail) {
        c->in.len = 0;
        c->in_off = 0;
        if (c->input_eof) {
            c->want_read = 0;
            return 0; /* transport EOF */
        }
        c->want_read = 1;
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    n = avail < len ? avail : len;
    memcpy(buf, c->in.data + c->in_off, n);
    c->in_off += n;
    if (c->in_off == c->in.len) {
        c->in.len = 0;
        c->in_off = 0;
    }
    return (int)n;
}

/* f_send: write encrypted records to the nonblocking fd. EAGAIN maps to
 * WANT_WRITE; mbedTLS retains out_left and retries the same parameters. */
static int bio_output(void *p, const unsigned char *buf, size_t len) {
    MfTlsConn *c = (MfTlsConn *)p;
    if (!c || c->dead) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    if (!len) return 0;
    for (;;) {
        ssize_t n = write(c->fd, buf, len);
        if (n > 0) return (int)n;
        if (n == 0) {
            c->want_write = 1;
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            c->want_write = 1;
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        return -1;
    }
}

MfTlsConn *mf_tls_conn_create(MfTlsContext *ctx, int fd, uint64_t site_mask,
                              int default_site) {
    MfTlsConn *c;
    int rc, initial_site;
    if (!ctx || fd < 0) return NULL;
    c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->ctx = ctx;
    c->fd = fd;
    c->site_mask = site_mask ? site_mask : ~(uint64_t)0;
    c->default_site = default_site;
    initial_site = select_site(ctx, NULL, c->site_mask, default_site);
    if (initial_site < 0) {
        free(c);
        return NULL;
    }
    c->site = initial_site;
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_set_user_data_p(&c->ssl, c);
    rc = mbedtls_ssl_setup(&c->ssl, &ctx->conf);
    if (rc != 0) {
        mbedtls_ssl_free(&c->ssl);
        free(c);
        return NULL;
    }
    mbedtls_ssl_set_bio(&c->ssl, c, bio_output, bio_input, NULL);
    ctx->refs++;
    return c;
}

int mf_tls_feed(MfTlsConn *conn, const void *data, size_t len) {
    size_t pending;
    if (!conn || conn->dead || (!data && len)) return -1;
    if (!len) return 0;
    if (conn->input_eof) return -1;
    pending = conn->in.len - conn->in_off;
    if (len > MF_TLS_INPUT_MAX - pending) return -1;
    if (conn->in_off && conn->in_off == conn->in.len) {
        conn->in.len = 0;
        conn->in_off = 0;
    }
    if (buffer_append(&conn->in, data, len) != 0) return -1;
    return 0;
}

int mf_tls_feed_eof(MfTlsConn *conn) {
    if (!conn || conn->dead) return -1;
    conn->input_eof = 1;
    return 0;
}

int mf_tls_handshake(MfTlsConn *conn) {
    int rc;
    unsigned req_minor = 2;
    if (!conn || conn->dead) return MF_TLS_ERROR;
    if (conn->handshake_done) return MF_TLS_OK;
    conn->want_read = conn->want_write = 0;
    rc = mbedtls_ssl_handshake(&conn->ssl);
    if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
        conn->want_read = 1;
        return MF_TLS_WANT_READ;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        conn->want_write = 1;
        return MF_TLS_WANT_WRITE;
    }
    if (rc != 0) {
        conn->dead = 1;
        return MF_TLS_ERROR;
    }
    /* Per-site minimum (the context-wide floor handled the common case;
     * shared-IP SNI sites may ask for 1.3 while another site allows 1.2). */
    if (conn->site >= 0 && conn->site < (int)MF_MAX_SITES &&
        conn->ctx->site_mat[conn->site].loaded)
        req_minor = conn->ctx->site_mat[conn->site].min_minor;
    if (req_minor > 2 &&
        mbedtls_ssl_get_version_number(&conn->ssl) < MBEDTLS_SSL_VERSION_TLS1_3) {
        (void)mbedtls_ssl_send_alert_message(&conn->ssl,
                                             MBEDTLS_SSL_ALERT_LEVEL_FATAL,
                                             MBEDTLS_SSL_ALERT_MSG_PROTOCOL_VERSION);
        conn->dead = 1;
        return MF_TLS_ERROR;
    }
    /* mbedTLS has a context-wide ALPN configuration; enforce each site's
     * configured list here so a negotiated protocol not allowed for the
     * SNI-selected site is rejected. */
    if (conn->site >= 0 && conn->site < MF_MAX_SITES &&
        conn->ctx->site_mat[conn->site].loaded &&
        conn->ctx->site_mat[conn->site].alpn[0]) {
        const char *negotiated = mbedtls_ssl_get_alpn_protocol(&conn->ssl);
        if (negotiated) {
            const char *list = conn->ctx->site_mat[conn->site].alpn;
            size_t nl = strlen(negotiated);
            int allowed = 0;
            const char *p = list;
            while (*p) {
                const char *comma = strchr(p, ',');
                size_t tl = comma ? (size_t)(comma - p) : strlen(p);
                if (tl == nl && memcmp(p, negotiated, nl) == 0) {
                    allowed = 1;
                    break;
                }
                if (!comma) break;
                p = comma + 1;
            }
            if (!allowed) {
                (void)mbedtls_ssl_send_alert_message(
                    &conn->ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL,
                    MBEDTLS_SSL_ALERT_MSG_NO_APPLICATION_PROTOCOL);
                conn->dead = 1;
                return MF_TLS_ERROR;
            }
        }
    }
    /* Optional client verification: mbedTLS VERIFY_OPTIONAL lets an invalid
     * presented certificate continue the handshake, so enforce the verify
     * result here (absent certs remain allowed in optional mode). */
    if (conn->site >= 0 && conn->site < (int)MF_MAX_SITES &&
        conn->ctx->site_mat[conn->site].loaded &&
        conn->ctx->site_mat[conn->site].verify_client == 1) {
        const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&conn->ssl);
        if (peer && mbedtls_ssl_get_verify_result(&conn->ssl) != 0) {
            (void)mbedtls_ssl_send_alert_message(
                &conn->ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL,
                MBEDTLS_SSL_ALERT_MSG_BAD_CERT);
            conn->dead = 1;
            return MF_TLS_ERROR;
        }
    }
    conn->want_read = conn->want_write = 0;
    conn->handshake_done = 1;
    return MF_TLS_OK;
}

int mf_tls_read(MfTlsConn *conn, Buffer *out) {
    unsigned char buf[16384];
    int rc;
    if (!conn || conn->dead || !conn->handshake_done || !out)
        return MF_TLS_ERROR;
    conn->want_read = conn->want_write = 0;
    rc = mbedtls_ssl_read(&conn->ssl, buf, sizeof(buf));
    if (rc > 0) {
        if (buffer_append(out, buf, (size_t)rc) != 0) {
            conn->dead = 1;
            return MF_TLS_ERROR;
        }
        return rc;
    }
    if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
        return MF_TLS_IO_EOF;
    if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
        conn->want_read = 1;
        return 0;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        conn->want_write = 1;
        return 0;
    }
    conn->dead = 1;
    return MF_TLS_ERROR;
}

int mf_tls_write(MfTlsConn *conn, const void *data, size_t len) {
    int rc;
    if (!conn || conn->dead || !conn->handshake_done || (!data && len))
        return MF_TLS_ERROR;
    if (!len) return 0;
    conn->want_read = conn->want_write = 0;
    rc = mbedtls_ssl_write(&conn->ssl, (const unsigned char *)data, len);
    if (rc > 0) return rc;
    if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        conn->want_write = 1;
        return 0;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
        conn->want_read = 1;
        return 0;
    }
    conn->dead = 1;
    return MF_TLS_ERROR;
}

const char *mf_tls_version(MfTlsConn *conn) {
    if (!conn || !conn->handshake_done) return NULL;
    return mbedtls_ssl_get_version(&conn->ssl);
}

const char *mf_tls_ciphersuite(MfTlsConn *conn) {
    if (!conn || !conn->handshake_done) return NULL;
    return mbedtls_ssl_get_ciphersuite(&conn->ssl);
}

const char *mf_tls_alpn(MfTlsConn *conn) {
    if (!conn || !conn->handshake_done) return NULL;
    return mbedtls_ssl_get_alpn_protocol(&conn->ssl);
}

int mf_tls_conn_site(const MfTlsConn *conn) {
    return conn ? conn->site : -1;
}

int mf_tls_want_read(MfTlsConn *conn) {
    return (conn && conn->want_read) ? 1 : 0;
}

int mf_tls_want_write(MfTlsConn *conn) {
    return (conn && conn->want_write) ? 1 : 0;
}

void mf_tls_close_notify(MfTlsConn *conn) {
    if (!conn || conn->dead || !conn->handshake_done) return;
    (void)mbedtls_ssl_close_notify(&conn->ssl);
}

void mf_tls_conn_destroy(MfTlsConn *conn) {
    MfTlsContext *ctx;
    if (!conn) return;
    ctx = conn->ctx;
    mbedtls_ssl_free(&conn->ssl);
    buffer_free(&conn->in);
    free(conn);
    if (ctx && --ctx->refs <= 0 && ctx->retired)
        mf_tls_context_destroy(ctx);
}

void mf_tls_context_retire(MfTlsContext *ctx) {
    if (!ctx) return;
    ctx->retired = 1;
    if (ctx->refs <= 0) mf_tls_context_destroy(ctx);
}


int mf_tls_context_add_ech(MfTlsContext *ctx, const char *path,
                           char *error, size_t error_len) {
    (void)ctx;
    (void)path;
    if (error && error_len)
        snprintf(error, error_len, "ECH is not supported by this mbedTLS build");
    return -1;
}

int mf_tls_context_set_early_data(MfTlsContext *ctx, int enabled) {
    (void)ctx;
    (void)enabled;
    return -1;
}

/* ---------- RFC 9001 QUIC TLS: not available on vendored mbedTLS 3.6.5 yet ---------- */

struct MfQuicTls { int unused; };

MfQuicTls *mf_quic_tls_new(MfTlsContext *ctx, const MfQuicTlsCb *cb,
                           const unsigned char *local_params, size_t local_params_len,
                           char *error, size_t error_len) {
    (void)ctx; (void)cb; (void)local_params; (void)local_params_len;
    if (error && error_len)
        snprintf(error, error_len,
                 "QUIC TLS is not supported by this mbedTLS backend build");
    return NULL;
}

void mf_quic_tls_destroy(MfQuicTls *qt) { (void)qt; }

int mf_quic_tls_feed(MfQuicTls *qt, int level,
                     const unsigned char *data, size_t len) {
    (void)qt; (void)level; (void)data; (void)len;
    return -1;
}

int mf_quic_tls_handshake(MfQuicTls *qt) { (void)qt; return -1; }
int mf_quic_tls_done(const MfQuicTls *qt) { (void)qt; return 0; }
const char *mf_quic_tls_alpn(const MfQuicTls *qt) { (void)qt; return NULL; }
