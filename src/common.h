#ifndef MF_COMMON_H
#define MF_COMMON_H

#include <stddef.h>
#include <stdint.h>

/* Branch prediction / prefetch hints for hot paths. */
#if defined(__GNUC__) || defined(__clang__)
#define MF_LIKELY(x)   __builtin_expect(!!(x), 1)
#define MF_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define MF_PREFETCH(p) __builtin_prefetch(p)
#else
#define MF_LIKELY(x)   (x)
#define MF_UNLIKELY(x) (x)
#define MF_PREFETCH(p) ((void)0)
#endif

#define MF_VERSION "0.4"
#define MF_MAX_ROUTES 64
#define MF_NAME_LEN 128
#define MF_PATH_LEN 1024
#define MF_MAX_SITES 32
#define MF_MAX_DICT_RULES 4
#define MF_MAX_NAMES 16

typedef struct {
    int ipv6;
    int is_unix;                 /* backend is a unix-domain socket path */
    int is_hostname;             /* backend configured by DNS hostname */
    unsigned char v4[4];
    unsigned char v6[16];
    uint16_t port;
    char host[MF_NAME_LEN];      /* hostname when is_hostname */
    char path[MF_PATH_LEN];      /* unix socket path (is_unix) */
} Address;

typedef enum { ROUTE_PROXY, ROUTE_FASTCGI, ROUTE_WS } RouteType;

typedef struct {
    RouteType type;
    char prefix[MF_NAME_LEN];
    Address address;
    char script[MF_PATH_LEN]; /* optional fixed FastCGI SCRIPT_FILENAME */
} Route;

typedef struct {
    char name[MF_NAME_LEN];      /* server_name; empty = catch-all */
    int is_wildcard;             /* name starts with "*." */
    int is_default;              /* default_server */
} SiteName;

/* TLS configuration flags tracked per site (own scope only, not inherited). */
#define MF_TLS_EXP_CERT     (1u << 0)
#define MF_TLS_EXP_KEY      (1u << 1)
#define MF_TLS_EXP_MIN_VER  (1u << 2)
#define MF_TLS_EXP_ALPN     (1u << 3)
#define MF_TLS_EXP_TICKETS  (1u << 4)
#define MF_TLS_EXP_CRL      (1u << 5)
#define MF_TLS_EXP_OCSP     (1u << 6)
#define MF_TLS_EXP_CERT_PQ  (1u << 7)
#define MF_TLS_EXP_KEY_PQ   (1u << 8)
#define MF_TLS_EXP_CERT_COMP (1u << 9)
#define MF_TLS_EXP_EARLY_DATA (1u << 10)
#define MF_TLS_EXP_ECH_KEY (1u << 11)
#define MF_TLS_EXP_ECH_CONFIG (1u << 12)
#define MF_TLS_EXP_CLIENT_CA (1u << 13)
#define MF_TLS_EXP_VERIFY_CLIENT (1u << 14)

/* One server block. A flat config file is exactly one
 * implicit Site built from the global defaults. Per-site overrides live
 * here; per-connection decisions go through the Conn's site pointer. */
/* API gateway configuration (per-site): API key auth, rate limits, request
 * signing and header/body transformations. */
#define MF_MAX_API_KEYS 16
#define MF_MAX_SIGNING_KEYS 16
#define MF_MAX_RATE_LIMITS 3
#define MF_MAX_GW_HEADER_RULES 16
#define MF_MAX_GW_BODY_RULES 4
#define MF_GW_NAME_LEN 64
#define MF_GW_VALUE_LEN 256
#define MF_GW_SECRET_LEN 128
#define MF_GW_BODY_LEN 192

typedef struct {
    char id[MF_GW_NAME_LEN];
    char secret[MF_GW_SECRET_LEN];
    int line;
} MfApiKey;

typedef struct {
    char id[MF_GW_NAME_LEN];
    char secret[MF_GW_SECRET_LEN];
    int line;
} MfSigningKey;

/* Rate limiting scope (per client IP, per authenticated API key or per
 * combined client+key identity). */
#define MF_RATE_IP       0
#define MF_RATE_API_KEY  1
#define MF_RATE_CLIENT   2

typedef struct {
    unsigned limit;
    unsigned window;      /* seconds */
    unsigned scope;       /* MF_RATE_* */
    int line;
} MfRateLimitRule;

typedef struct {
    char name[MF_GW_NAME_LEN];
    char value[MF_GW_VALUE_LEN];
    int line;
} MfHeaderRule;

typedef struct {
    char match[MF_GW_BODY_LEN];
    char replace[MF_GW_BODY_LEN];
    int line;
} MfBodyRule;

/* RFC 9842 dictionary advertisement / negotiation rule (per site). */
typedef struct {
    char url[MF_PATH_LEN]; /* dictionary resource pathname (starts with '/') */
    char match[256];       /* target URL glob pattern without regex metachars */
    char id[1025];         /* optional RFC 9842 "id" (up to 1024 chars, "" = none) */
} DictRule;

typedef struct {
    Address listen[8];           /* unique plaintext TCP listen addresses */
    unsigned listen_count;
    int listen_line[8];          /* config line of each listen address */
    Address tls_listen[8];       /* unique TLS (HTTPS) TCP listen addresses */
    unsigned tls_listen_count;
    int tls_listen_line[8];
    Address quic_listen[8];      /* unique QUIC (HTTP/3 over UDP) listen addresses */
    unsigned quic_listen_count;
    int quic_listen_line[8];
    unsigned quic_idle_timeout;  /* seconds before idle QUIC conns expire */
    int quic_idle_timeout_line;
    SiteName names[MF_MAX_NAMES];
    unsigned name_count;
    int strict_host;             /* unknown Host -> 421 */
    char root[MF_PATH_LEN];
    char index[MF_NAME_LEN];
    /* TLS material/policy. Values are inherited from global defaults when a
     * server block opens; explicit-* markers track directives written in the
     * block itself so inherited defaults never make a plaintext block fail. */
    char tls_cert[MF_PATH_LEN];
    char tls_key[MF_PATH_LEN];
    char tls_cert_pq[MF_PATH_LEN]; /* optional ML-DSA dual-cert material */
    char tls_key_pq[MF_PATH_LEN];
    char tls_ech_key[MF_PATH_LEN];    /* ECH PEM keypair (RFC 9849) */
    char tls_ech_config[MF_PATH_LEN]; /* ECHConfigList / ECH PEM config */
    int tls_ech_key_line, tls_ech_config_line;
    char tls_crl[MF_PATH_LEN];
    char tls_client_ca[MF_PATH_LEN]; /* optional client-cert CA bundle (mTLS) */
    unsigned tls_verify_client;      /* 0 off, 1 optional, 2 required */
    int tls_client_ca_line, tls_verify_client_line;
    char tls_ocsp_staple[MF_PATH_LEN];
    char tls_alpn[256];          /* comma-separated ALPN protocols */
    unsigned tls_min_minor;      /* 2 = TLS 1.2, 3 = TLS 1.3 */
    unsigned tls_tickets;        /* 1 = session tickets enabled */
    int tls_cert_compression;    /* RFC 8879 TLS 1.3 zlib cert compression */
    int tls_cert_compression_line;
    int tls_early_data;          /* QUIC 0-RTT (TLS 1.3 early data) allowed */
    int tls_early_data_line;
    unsigned tls_explicit;       /* MF_TLS_EXP_* directives in this scope */
    int tls_cert_line, tls_key_line, tls_crl_line, tls_ocsp_line;
    int tls_cert_pq_line, tls_key_pq_line;
    int tls_min_line, tls_alpn_line, tls_tickets_line;
    int tls_first_line;          /* first explicit TLS directive in scope */
    /* HTTP/2 (Phase 4): toggles h2/h2c serving on this site and its limits. */
    int http2;                   /* 1 = serve HTTP/2 */
    unsigned http2_max_streams;  /* concurrent stream cap, 0 = unset */
    size_t http2_max_header_list;/* header-list cap in octets, 0 = unset */
    int http2_prior_knowledge;   /* 1 = h2c prior-knowledge (no Upgrade sniffing) */
    int http2_line;              /* line of the `http2` directive */
    int http2_prior_knowledge_line;
    int http2_max_streams_line;
    unsigned early_hints;  /* 1 = enable 103 early hints, 0 = disabled */
    char early_hint[8][256]; /* per-site preload Link header field values */
    unsigned early_hint_count;
    int early_hint_line;      /* own-scope early_hint line (0 if none) */
    char redirect_url[MF_PATH_LEN];  /* HTTP->HTTPS redirect target (optional) */
    int redirect_line;
    char health_path[MF_PATH_LEN];   /* built-in /healthz-style endpoint */
    char metrics_path[MF_PATH_LEN];  /* built-in Prometheus metrics endpoint */
    int health_path_line, metrics_path_line;
    /* Logging: per-site verbosity and format (inherit from global defaults). */
    unsigned log_level;            /* MF_LOG_SILENT/ERROR/WARN/INFO/DEBUG */
    unsigned log_format;           /* MF_LOG_FORMAT_COMMON or MF_LOG_FORMAT_JSON */

    int http2_max_header_list_line;
    /* Phase 5 compression & precompressed sidecars (per-site, inheritable). */
    int gzip;                    /* dynamic gzip compression enabled */
    unsigned gzip_level;         /* compressor effort 1..9 */
    size_t gzip_min_size;        /* min uncompressed size for dynamic gzip */
    size_t gzip_max_size;        /* max uncompressed size for dynamic gzip */
    char gzip_types[512];        /* space-separated MIME types */
    int precompressed;           /* .br/.zst/.gz sidecars enabled */
    int prefer_precompressed;    /* prefer .gz sidecar over dynamic gzip */
    DictRule dict_rules[MF_MAX_DICT_RULES];
    unsigned dict_rule_count;      /* number of use_as_dictionary entries */
    size_t cache_bytes;
    size_t cache_file_max;
    unsigned cache_entries;
    unsigned cache_revalidate;
    unsigned cache_max_age;
    unsigned max_connections;
    unsigned header_timeout;
    unsigned backend_timeout;
    unsigned keepalive_timeout;   /* idle keep-alive seconds (HTTP/1 + H2) */
    unsigned send_timeout;       /* response send timeout seconds */
    unsigned body_timeout;       /* request body receive timeout seconds */
    size_t max_header;
    size_t max_body;
    Route routes[MF_MAX_ROUTES];
    unsigned route_count;
    /* API gateway (per-site; block-local like routes). */
    int api_auth;
    int api_auth_line;
    char api_key_header[MF_GW_NAME_LEN];
    MfApiKey api_keys[MF_MAX_API_KEYS];
    unsigned api_key_count;
    MfRateLimitRule rate_limits[MF_MAX_RATE_LIMITS];
    unsigned rate_limit_count;
    int request_signing;
    int request_signing_line;
    unsigned signing_max_skew;   /* seconds; default 300 */
    int signing_max_skew_line;
    MfSigningKey signing_keys[MF_MAX_SIGNING_KEYS];
    unsigned signing_key_count;
    MfHeaderRule req_header_set[MF_MAX_GW_HEADER_RULES];
    unsigned req_header_set_count;
    char req_header_remove[MF_MAX_GW_HEADER_RULES][MF_GW_NAME_LEN];
    unsigned req_header_remove_count;
    MfHeaderRule resp_header_set[MF_MAX_GW_HEADER_RULES];
    unsigned resp_header_set_count;
    char resp_header_remove[MF_MAX_GW_HEADER_RULES][MF_GW_NAME_LEN];
    unsigned resp_header_remove_count;
    MfBodyRule resp_body_replace[MF_MAX_GW_BODY_RULES];
    unsigned resp_body_replace_count;
} Site;

/* Global config: workers/max_connections are global-only; everything
 * else is a default inherited by every site block. */
typedef struct {
    unsigned workers;
    unsigned max_connections;
    int admin_listen;              /* runtime control: 1 enabled (default) */
    char admin_path[MF_PATH_LEN]; /* "" = default /tmp/mfws-admin-<uid>.sock */
    char log_file[MF_PATH_LEN];   /* "" = stderr; O_APPEND log destination */
    char run_user[MF_NAME_LEN];   /* optional worker uid/name */
    char run_group[MF_NAME_LEN];  /* optional worker gid/name */
    char chroot_dir[MF_PATH_LEN]; /* optional worker chroot jail */
    char pid_file[MF_PATH_LEN];   /* optional master pid file */
    int run_user_line, run_group_line, chroot_line, pid_file_line;
    Site sites[MF_MAX_SITES];
    unsigned site_count;
    unsigned site_implicit;      /* flat file: sites[] is one implicit site */
} Config;

void config_defaults(Config *cfg);
int config_load(const char *path, Config *cfg, char *error, size_t error_len);
/* Best-effort systemd sd_notify() datagram ("READY=1", "STOPPING=1", ...)
 * to $NOTIFY_SOCKET (no-op when unset; handles @abstract sockets). */
void mf_notify(const char *state);
Route *config_route(const Site *site, const char *path);
int address_parse(const char *text, Address *address);
int address_equal(const Address *a, const Address *b);

/* Zero-downtime config reload (server.c). Re-parses the config file and
 * swaps the global Config. Site count and the listener set must be
 * unchanged; live connections are re-pointed at the new site table
 * (same site index, so Site* identities are preserved). */
int mf_cfg_reload(const char *path, char *err, size_t err_len);
int mf_cfg_validate(const char *path, char *err, size_t err_len);
void mf_cfg_lock(void);
void mf_cfg_unlock(void);
const char *mf_config_path(void);
/* 1 if Content-Type mime (may carry "; charset=...") matches site->gzip_types. */
int config_gzip_mime(const Site *site, const char *mime);
#endif