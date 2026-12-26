#include "common.h"
#include "logging.h"
#include "resolver.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

/* ---------- defaults ---------- */

/* Per-site defaults match the historical flat-file defaults; global
 * directives (workers, max_connections) keep their own defaults. */
static void site_defaults(Site *site) {
    memset(site, 0, sizeof(*site));
    strcpy(site->root, "static");
    strcpy(site->index, "index.html");
    site->cache_bytes = 8u * 1024u * 1024u;
    site->cache_file_max = 128u * 1024u;
    site->cache_entries = 512;
    site->cache_revalidate = 1;
    site->cache_max_age = 0;
    site->gzip = 1;
    site->gzip_level = 6;
    site->gzip_min_size = 256;
    site->gzip_max_size = 4u * 1024u * 1024u;
    strcpy(site->gzip_types,
           "text/plain text/html text/css text/javascript "
           "application/javascript application/json application/xml "
           "text/xml image/svg+xml application/wasm "
           "application/manifest+json application/rss+xml "
           "application/atom+xml");
    site->precompressed = 1;
    site->prefer_precompressed = 1;
    site->max_connections = 1024;
    site->header_timeout = 15;
    site->backend_timeout = 30;
    site->keepalive_timeout = 75;
    site->send_timeout = 60;
    site->body_timeout = 60;
    site->max_header = 16u * 1024u;
    site->max_body = 1024u * 1024u;
    strcpy(site->tls_alpn, "http/1.1");
    site->tls_min_minor = 2;
    site->tls_tickets = 1;
    site->tls_cert_compression = 0;
    site->tls_verify_client = 0;
    site->tls_client_ca[0] = 0;
    site->quic_idle_timeout = 30;
    site->http2 = 0;
    site->http2_max_streams = 0;
    site->http2_max_header_list = 0;
    site->http2_prior_knowledge = 0;
    site->http2_line = 0;
    site->http2_prior_knowledge_line = 0;
    site->http2_max_streams_line = 0;
    site->http2_max_header_list_line = 0;
    site->log_level = MF_LOG_INFO;      /* default verbosity */
    site->log_format = MF_LOG_FORMAT_COMMON;
    strcpy(site->api_key_header, "X-API-Key");
    site->signing_max_skew = 300;
}

void config_defaults(Config *cfg) {
    /* Only touch the scalar header and the active default site.  Config's
     * inline sites[] array is ~6.8 MiB; zeroing/initializing unused slots
     * would fault those pages into RSS in every worker (and on every
     * reload).  Callers provide zeroed storage (global BSS or anonymous
     * mmap); config_load fills added sites by copying sites[0]. */
    memset(cfg, 0, offsetof(Config, sites));
    cfg->workers = 1;
    cfg->max_connections = 1024;
    cfg->admin_listen = 1; /* runtime control on by default */
    site_defaults(&cfg->sites[0]);
    cfg->site_count = 1;
    cfg->site_implicit = 1;
}

/* ---------- helpers ---------- */

static void set_error(char *dst, size_t cap, const char *path, int line,
                      const char *fmt, ...) {
    va_list ap;
    int n = snprintf(dst, cap, "%s:%d: ", path, line);
    if (n < 0 || (size_t)n >= cap) return;
    va_start(ap, fmt);
    vsnprintf(dst + n, cap - (size_t)n, fmt, ap);
    va_end(ap);
}

static int copy_string(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) return -1;
    memcpy(dst, src, n + 1);
    return 0;
}

static int parse_size(const char *s, size_t *value) {
    char *end;
    unsigned long long n;
    errno = 0;
    n = strtoull(s, &end, 10);
    if (errno || end == s || n > SIZE_MAX) return -1;
    if (*end) {
        size_t scale;
        if ((end[0] == 'k' || end[0] == 'K') && !end[1]) scale = 1024;
        else if ((end[0] == 'm' || end[0] == 'M') && !end[1]) scale = 1024 * 1024;
        else if ((end[0] == 'g' || end[0] == 'G') && !end[1]) scale = 1024ULL * 1024 * 1024;
        else return -1;
        if (n > SIZE_MAX / scale) return -1;
        n *= scale;
    }
    *value = (size_t)n;
    return 0;
}

static int parse_uint(const char *s, unsigned max, unsigned *value) {
    size_t n;
    if (parse_size(s, &n) || n > max) return -1;
    *value = (unsigned)n;
    return 0;
}

/* Hostname syntax accepted for backend route addresses: DNS labels of
 * letters/digits/hyphens separated by dots (max 253 bytes). */
static int valid_backend_hostname(const char *h) {
    size_t n = 0, label = 0;
    if (!h || !h[0]) return 0;
    for (; h[n]; n++) {
        unsigned char c = (unsigned char)h[n];
        if (c == '.') {
            if (label == 0 || h[n - 1] == '-') return 0;
            label = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '-') {
            if (label == 0 && c == '-') return 0;
            if (++label > 63) return 0;
        } else {
            return 0;
        }
        if (n >= 253) return 0;
    }
    return label > 0 && h[n - 1] != '-';
}

int address_parse(const char *text, Address *address) {
    char host[MF_NAME_LEN];
    const char *port_text;
    char *end;
    unsigned long port;
    memset(address, 0, sizeof(*address));
    if (strncmp(text, "unix:", 5) == 0) {
        /* Unix-domain backend socket: "unix:/path/to.sock". */
        size_t len = strlen(text + 5);
        if (!len || len >= sizeof(address->path)) return -1;
        memcpy(address->path, text + 5, len + 1);
        address->is_unix = 1;
        return 0;
    }
    if (text[0] == '[') {
        const char *close = strchr(text + 1, ']');
        size_t len;
        if (!close || close[1] != ':') return -1;
        len = (size_t)(close - text - 1);
        if (len >= sizeof(host)) return -1;
        memcpy(host, text + 1, len);
        host[len] = 0;
        address->ipv6 = 1;
        port_text = close + 2;
        if (inet_pton(AF_INET6, host, address->v6) != 1) return -1;
    } else {
        const char *colon = strrchr(text, ':');
        size_t len;
        int numeric_dots = 1;
        size_t k;
        if (!colon) return -1;
        len = (size_t)(colon - text);
        if (!len || len >= sizeof(host)) return -1;
        memcpy(host, text, len);
        host[len] = 0;
        port_text = colon + 1;
        if (inet_pton(AF_INET, host, address->v4) != 1) {
            /* Reject malformed dotted-quad literals instead of resolving
             * them; otherwise accept a valid DNS hostname. */
            for (k = 0; k < len; k++) {
                if (!((host[k] >= '0' && host[k] <= '9') || host[k] == '.')) {
                    numeric_dots = 0;
                    break;
                }
            }
            if (numeric_dots || !valid_backend_hostname(host)) return -1;
            address->is_hostname = 1;
            memcpy(address->host, host, len + 1);
        }
    }
    errno = 0;
    port = strtoul(port_text, &end, 10);
    if (errno || end == port_text || *end || !port || port > 65535) return -1;
    address->port = (uint16_t)port;
    return 0;
}

int address_equal(const Address *a, const Address *b) {
    if (a->is_unix != b->is_unix) return 0;
    if (a->is_unix) return !strcmp(a->path, b->path);
    if (a->is_hostname || b->is_hostname) {
        return a->is_hostname == b->is_hostname &&
               a->port == b->port &&
               !strcmp(a->host, b->host);
    }
    if (a->ipv6 != b->ipv6) return 0;
    if (a->port != b->port) return 0;
    if (a->ipv6) return !memcmp(a->v6, b->v6, 16);
    return !memcmp(a->v4, b->v4, 4);
}

static int split_line(char *line, char **words, int max_words) {
    int count = 0;
    char *p = line;
    while (*p) {
        char *start;
        while (isspace((unsigned char)*p)) p++;
        if (!*p || *p == '#') break;
        if (count == max_words) return -1;
        if (*p == '"' || *p == '\'') {
            char quote = *p++;
            char *out = p;
            start = p;
            while (*p && *p != quote) {
                if (*p == '\\' && p[1]) p++;
                *out++ = *p++;
            }
            if (*p != quote) return -1;
            *out = 0;
            p++;
            if (*p && !isspace((unsigned char)*p) && *p != '#') return -1;
        } else {
            start = p;
            while (*p && !isspace((unsigned char)*p) && *p != '#') p++;
        }
        words[count++] = start;
        if (*p == '#') break;
        if (*p) *p++ = 0;
    }
    return count;
}

static int is_absolute(const char *path) {
#ifdef _WIN32
    return path[0] == '/' || path[0] == '\\' ||
           (isalpha((unsigned char)path[0]) && path[1] == ':');
#else
    return path[0] == '/';
#endif
}

/* Make a relative path absolute by joining it with the config file's dir. */
static int resolve_relative(char *field, size_t cap, const char *config_path) {
    char joined[MF_PATH_LEN];
    const char *slash1, *slash2;
    size_t dir_len;
    if (is_absolute(field)) return 0;
    slash1 = strrchr(config_path, '/');
    slash2 = strrchr(config_path, '\\');
    if (!slash1) slash1 = slash2;
    else if (slash2 && slash2 > slash1) slash1 = slash2;
    dir_len = slash1 ? (size_t)(slash1 - config_path + 1) : 0;
    if (dir_len + strlen(field) >= cap) return -1;
    memcpy(joined, config_path, dir_len);
    strcpy(joined + dir_len, field);
    strcpy(field, joined);
    return 0;
}

/* Collapse "." and ".." components in a path (POSIX-style). php-fpm
 * rejects SCRIPT_FILENAME values that still contain ".." components
 * ("Primary script unknown" -> its own "File not found."), so FastCGI
 * script paths must be normalized before they reach a backend.
 * Returns 1 on success (path normalized in place), 0 if the path would
 * escape its root via a leading ".." (caller rejects). */
static int path_normalize(char *path) {
    char tmp[MF_PATH_LEN];
    char *parts[512];
    size_t plens[512];
    size_t np = 0, tmp_len = 0;
    char *p = path;
    int absolute = path[0] == '/';
    while (*p) {
        char *comp = p;
        size_t clen;
        while (*p && *p != '/') p++;
        clen = (size_t)(p - comp);
        if (*p) p++; /* step over the '/' */
        if (clen == 0) continue;                 /* empty component (//) */
        if (clen == 1 && comp[0] == '.') continue; /* "." */
        if (clen == 2 && comp[0] == '.' && comp[1] == '.') {
            if (np == 0) return 0; /* ".." escapes the root */
            np--;
            continue;
        }
        if (np >= sizeof(parts) / sizeof(parts[0])) return 0;
        parts[np] = comp;
        plens[np] = clen;
        np++;
    }
    if (absolute) tmp[tmp_len++] = '/';
    for (size_t i = 0; i < np; i++) {
        if (tmp_len + plens[i] + 1 >= sizeof(tmp)) return 0;
        if (i) tmp[tmp_len++] = '/'; /* separator between components */
        memcpy(tmp + tmp_len, parts[i], plens[i]);
        tmp_len += plens[i];
    }
    tmp[tmp_len] = 0;
    memcpy(path, tmp, tmp_len + 1);
    return 1;
}

/* ---------- parsing context ---------- */

typedef struct {
    Config *cfg;
    const char *path;      /* config file path as given (for errors) */
    char *error;
    size_t error_len;
    int line_no;
    Site *cur;             /* NULL = global scope (flat directives) */
    int in_block;           /* inside a server { } block */
    int block_line;         /* line where the open block started */
    int depth;              /* brace nesting depth */
} Parser;

#define MAX_LISTEN 8

static int parser_fail(Parser *ps, const char *fmt, ...) {
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(ps->error, ps->error_len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= ps->error_len) {
        snprintf(ps->error, ps->error_len, "config error at line %d", ps->line_no);
    }
    return -1;
}

/* Line-numbered failure for TLS directives/validation: "path:line: msg". */
static int parser_fail_at(Parser *ps, int line, const char *fmt, ...) {
    va_list ap;
    int n = snprintf(ps->error, ps->error_len, "%s:%d: ", ps->path, line);
    if (n < 0 || (size_t)n >= ps->error_len) {
        snprintf(ps->error, ps->error_len, "%s:%d: TLS configuration error",
                 ps->path, line);
        return -1;
    }
    va_start(ap, fmt);
    vsnprintf(ps->error + n, ps->error_len - (size_t)n, fmt, ap);
    va_end(ap);
    return -1;
}

/* Adds a listen address to a site; rejects duplicates within the site. */
static int site_add_listen(Site *site, const char *text, int line) {
    Address address;
    unsigned i;
    if (site->listen_count == MAX_LISTEN) return -1;
    if (address_parse(text, &address) || address.is_unix ||
        address.is_hostname) return -1;
    for (i = 0; i < site->listen_count; i++)
        if (address_equal(&site->listen[i], &address)) return -1;
    for (i = 0; i < site->tls_listen_count; i++)
        if (address_equal(&site->tls_listen[i], &address)) return -1;
    site->listen_line[site->listen_count] = line;
    site->listen[site->listen_count++] = address;
    return 0;
}

/* Adds a TLS listen address; TLS and plaintext must not share an address. */
static int site_add_tls_listen(Site *site, const char *text, int line) {
    Address address;
    unsigned i;
    if (site->tls_listen_count == MAX_LISTEN) return -1;
    if (address_parse(text, &address) || address.is_unix ||
        address.is_hostname) return -1;
    for (i = 0; i < site->tls_listen_count; i++)
        if (address_equal(&site->tls_listen[i], &address)) return -1;
    for (i = 0; i < site->listen_count; i++)
        if (address_equal(&site->listen[i], &address)) return -1;
    site->tls_listen_line[site->tls_listen_count] = line;
    site->tls_listen[site->tls_listen_count++] = address;
    return 0;
}

/* Adds a QUIC (UDP) listen address; duplicates within the site rejected.
 * QUIC and TCP address spaces are independent (same port number allowed). */
static int site_add_quic_listen(Site *site, const char *text, int line) {
    Address address;
    unsigned i;
    if (site->quic_listen_count == MAX_LISTEN) return -1;
    if (address_parse(text, &address) || address.is_unix ||
        address.is_hostname) return -1;
    for (i = 0; i < site->quic_listen_count; i++)
        if (address_equal(&site->quic_listen[i], &address)) return -1;
    site->quic_listen_line[site->quic_listen_count] = line;
    site->quic_listen[site->quic_listen_count++] = address;
    return 0;
}

/* Validates a tls_alpn list. Allowed protocols: "h2" and/or "http/1.1".
 * Commas separate multiple entries; each may appear at most once. Advertising
 * only "h2" lets HTTP/1.1-only clients fall back; advertising only
 * "http/1.1" keeps existing behaviour. Duplicate detection is protocol-
 * specific (no two "h2", no two "http/1.1"). If both are present the order
 * "h2,http/1.1" is preferred but "http/1.1,h2" is also accepted. */
static int alpn_list_has(const char *list, const char *proto) {
    size_t plen = strlen(proto);
    const char *p = list;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t n = comma ? (size_t)(comma - p) : strlen(p);
        if (n == plen && memcmp(p, proto, plen) == 0) return 1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static int tls_alpn_validate(const char *list, char *bad, size_t bad_cap) {
    const char *p = list;
    int have_h2 = 0;
    int have_http11 = 0;
    if (!list || !list[0]) {
        snprintf(bad, bad_cap, "empty ALPN protocol list");
        return -1;
    }
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p), i;
        if (!len || len > 255) {
            snprintf(bad, bad_cap, "invalid ALPN protocol length");
            return -1;
        }
        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c < 0x21 || c > 0x7e) {
                snprintf(bad, bad_cap, "invalid character in ALPN list");
                return -1;
            }
        }
        /* Accept exactly "h2" (len==2) or "http/1.1" (len==8). */
        if (len == 2 && !memcmp(p, "h2", 2)) {
            if (have_h2) {
                snprintf(bad, bad_cap, "duplicate ALPN protocol \"h2\"");
                return -1;
            }
            have_h2 = 1;
        } else if (len == 8 && !memcmp(p, "http/1.1", 8)) {
            if (have_http11) {
                snprintf(bad, bad_cap, "duplicate ALPN protocol \"http/1.1\"");
                return -1;
            }
            have_http11 = 1;
        } else {
            snprintf(bad, bad_cap, "unsupported ALPN protocol \"%.*s\" "
                     "(only h2 and http/1.1 are available)",
                     (int)len, p);
            return -1;
        }
        if (!comma) break;
        p = comma + 1;
        if (!*p) {
            snprintf(bad, bad_cap, "empty ALPN protocol");
            return -1;
        }
    }
    return 0;
}

/* Adds a server_name; rejects duplicates within the site. Names are
 * lower-cased (RFC 9110: Host is case-insensitive) and the "*.suffix"
 * wildcard flag is set from the normalised text. */
static int site_add_name(Site *site, const char *text) {
    unsigned i;
    SiteName *name;
    if (site->name_count == MF_MAX_NAMES) return -1;
    if (!text[0] || strlen(text) >= MF_NAME_LEN) return -1;
    for (i = 0; i < site->name_count; i++)
        if (!strcasecmp(site->names[i].name, text)) return -1;
    memset(&site->names[site->name_count], 0, sizeof(site->names[0]));
    name = &site->names[site->name_count];
    {
        unsigned j;
        for (j = 0; text[j] && j < MF_NAME_LEN - 1; j++)
            name->name[j] = (char)tolower((unsigned char)text[j]);
        name->name[j] = 0;
    }
    if (name->name[0] == '*' && name->name[1] == '.') name->is_wildcard = 1;
    site->name_count++;
    return 0;
}

static int gw_token_valid(const char *s) {
    size_t i, n = strlen(s);
    if (!n || n >= MF_GW_NAME_LEN) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

static int gw_visible_value(const char *s) {
    size_t i, n = strlen(s);
    if (n >= MF_GW_VALUE_LEN) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static int gw_secret_valid(const char *s) {
    size_t i, n = strlen(s);
    if (!n || n >= MF_GW_SECRET_LEN) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21 || c > 0x7e) return 0;
    }
    return 1;
}

static int gw_body_value_valid(const char *s) {
    size_t i, n = strlen(s);
    if (n >= MF_GW_BODY_LEN) return 0;
    for (i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 && s[i] != '\t') return 0;
    return 1;
}

/* ---------- directive application ---------- */

/* Directive targets:
 *   global-only:            workers, max_connections
 *   global default, per-site override: root, index, cache_*, header_timeout,
 *                           backend_timeout, max_header, max_body, routes
 *   per-site only:          listen, server_name, default_server, strict_host
 *
 * Flat files (no blocks) keep working: global-scope directives fill the
 * single implicit site; per-site-only directives at global scope are an
 * error with a clear message. */
static int apply_directive(Parser *ps, char **words, int n) {
    Config *cfg = ps->cfg;
    Site *site = ps->cur;

#define FAIL(msg) return parser_fail(ps, "%s", msg)
#define REQUIRE(count) do { if (n != (count)) FAIL("wrong argument count"); } while (0)
#define BAD_VALUE() FAIL("invalid value")
#define NEED_BLOCK() do { if (!site) FAIL("directive not valid outside a server block"); } while (0)

    if (!strcmp(words[0], "workers")) {
        REQUIRE(2);
        if (parse_uint(words[1], 256, &cfg->workers) || !cfg->workers) BAD_VALUE();
    } else if (!strcmp(words[0], "max_connections")) {
        REQUIRE(2);
        if (parse_uint(words[1], 1048576, &cfg->max_connections) || !cfg->max_connections)
            BAD_VALUE();
    } else if (!strcmp(words[0], "admin_listen")) {
        /* Global scope: runtime control socket path, or "none". */
        if (site) NEED_BLOCK();
        REQUIRE(2);
        if (!strcmp(words[1], "none")) {
            cfg->admin_listen = 0;
        } else if (copy_string(cfg->admin_path, sizeof(cfg->admin_path), words[1])) {
            BAD_VALUE();
        } else {
            cfg->admin_listen = 1;
        }
    } else if (!strcmp(words[0], "log_file")) {
        /* Global scope: append-only log destination (default stderr). */
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "log_file is global-only (outside server blocks)");
        REQUIRE(2);
        if (copy_string(cfg->log_file, sizeof(cfg->log_file), words[1]))
            BAD_VALUE();
    } else if (!strcmp(words[0], "user")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "user is global-only (outside server blocks)");
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->run_user, sizeof(cfg->run_user), words[1]))
            BAD_VALUE();
        cfg->run_user_line = ps->line_no;
    } else if (!strcmp(words[0], "group")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "group is global-only (outside server blocks)");
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->run_group, sizeof(cfg->run_group), words[1]))
            BAD_VALUE();
        cfg->run_group_line = ps->line_no;
    } else if (!strcmp(words[0], "chroot")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "chroot is global-only (outside server blocks)");
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->chroot_dir, sizeof(cfg->chroot_dir), words[1]))
            BAD_VALUE();
        cfg->chroot_line = ps->line_no;
    } else if (!strcmp(words[0], "pid_file")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "pid_file is global-only (outside server blocks)");
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->pid_file, sizeof(cfg->pid_file), words[1]))
            BAD_VALUE();
        cfg->pid_file_line = ps->line_no;
    } else if (!strcmp(words[0], "listen")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        REQUIRE(2);
        if (site_add_listen(site, words[1], ps->line_no))
            return parser_fail_at(ps, ps->line_no,
                                  "invalid, duplicate or conflicting listen address");
    } else if (!strcmp(words[0], "tls_listen")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "tls_listen expects <address:port>");
        if (site_add_tls_listen(site, words[1], ps->line_no))
            return parser_fail_at(ps, ps->line_no,
                                  "invalid, duplicate or conflicting tls_listen address");
    } else if (!strcmp(words[0], "quic_listen")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "quic_listen expects <address:port>");
        if (site_add_quic_listen(site, words[1], ps->line_no))
            return parser_fail_at(ps, ps->line_no,
                                  "invalid, duplicate or conflicting quic_listen address");
    } else if (!strcmp(words[0], "quic_idle_timeout")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 600, &site->quic_idle_timeout) ||
            !site->quic_idle_timeout)
            return parser_fail_at(ps, ps->line_no,
                                  "quic_idle_timeout expects 1..600 seconds");
        site->quic_idle_timeout_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_cert")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_cert expects a file path");
        if (copy_string(site->tls_cert, sizeof(site->tls_cert), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_cert path is too long");
        site->tls_explicit |= MF_TLS_EXP_CERT;
        site->tls_cert_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_key")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_key expects a file path");
        if (copy_string(site->tls_key, sizeof(site->tls_key), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_key path is too long");
        site->tls_explicit |= MF_TLS_EXP_KEY;
        site->tls_key_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_crl")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_crl expects a file path");
        if (copy_string(site->tls_crl, sizeof(site->tls_crl), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_crl path is too long");
        site->tls_explicit |= MF_TLS_EXP_CRL;
        site->tls_crl_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_client_ca")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_client_ca expects a CA bundle path");
        if (copy_string(site->tls_client_ca, sizeof(site->tls_client_ca),
                        words[1]))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_client_ca path is too long");
        site->tls_explicit |= MF_TLS_EXP_CLIENT_CA;
        site->tls_client_ca_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_verify_client")) {
        unsigned mode;
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "tls_verify_client expects 0, 1, optional or required");
        if (!strcmp(words[1], "0") || !strcmp(words[1], "off"))
            mode = 0;
        else if (!strcmp(words[1], "optional"))
            mode = 1;
        else if (!strcmp(words[1], "1") || !strcmp(words[1], "on") ||
                 !strcmp(words[1], "required"))
            mode = 2;
        else
            return parser_fail_at(ps, ps->line_no,
                                  "tls_verify_client expects 0, 1, optional or required");
        site->tls_verify_client = mode;
        site->tls_explicit |= MF_TLS_EXP_VERIFY_CLIENT;
        site->tls_verify_client_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_ocsp_staple")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_ocsp_staple expects a file path");
        if (copy_string(site->tls_ocsp_staple, sizeof(site->tls_ocsp_staple), words[1]))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_ocsp_staple path is too long");
        site->tls_explicit |= MF_TLS_EXP_OCSP;
        site->tls_ocsp_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_min_version")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "tls_min_version expects 1.2 or 1.3");
        if (!strcmp(words[1], "1.2")) site->tls_min_minor = 2;
        else if (!strcmp(words[1], "1.3")) site->tls_min_minor = 3;
        else
            return parser_fail_at(ps, ps->line_no,
                                  "tls_min_version must be 1.2 or 1.3 "
                                  "(TLS below 1.2 is never allowed)");
        site->tls_explicit |= MF_TLS_EXP_MIN_VER;
        site->tls_min_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_alpn")) {
        char bad[160];
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "tls_alpn expects a comma-separated protocol list");
        if (tls_alpn_validate(words[1], bad, sizeof(bad)))
            return parser_fail_at(ps, ps->line_no, "%s", bad);
        if (copy_string(site->tls_alpn, sizeof(site->tls_alpn), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_alpn list is too long");
        site->tls_explicit |= MF_TLS_EXP_ALPN;
        site->tls_alpn_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_tickets")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1")))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_tickets expects 0 or 1");
        site->tls_tickets = words[1][0] == '1' ? 1 : 0;
        site->tls_explicit |= MF_TLS_EXP_TICKETS;
        site->tls_tickets_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_cert_compression")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1")))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_cert_compression expects 0 or 1");
        site->tls_cert_compression = words[1][0] == '1' ? 1 : 0;
        site->tls_explicit |= MF_TLS_EXP_CERT_COMP;
        site->tls_cert_compression_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_cert_pq")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_cert_pq expects a file path");
        if (copy_string(site->tls_cert_pq, sizeof(site->tls_cert_pq), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_cert_pq path is too long");
        site->tls_explicit |= MF_TLS_EXP_CERT_PQ;
        site->tls_cert_pq_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_key_pq")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_key_pq expects a file path");
        if (copy_string(site->tls_key_pq, sizeof(site->tls_key_pq), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_key_pq path is too long");
        site->tls_explicit |= MF_TLS_EXP_KEY_PQ;
        site->tls_key_pq_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_sct")) {
        return parser_fail_at(ps, ps->line_no,
                              "tls_sct (certificate transparency) is not "
                              "supported by this build");
    } else if (!strcmp(words[0], "tls_early_data")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1")))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_early_data expects 0 or 1");
        site->tls_early_data = words[1][0] == '1' ? 1 : 0;
        site->tls_early_data_line = ps->line_no;
        site->tls_explicit |= MF_TLS_EXP_EARLY_DATA;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "early-hints")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1")))
            return parser_fail_at(ps, ps->line_no,
                                  "early-hints expects 0 or 1");
        site->early_hints = !strcmp(words[1], "1");
    } else if (!strcmp(words[0], "early_hint")) {
        size_t k;
        if (!site) site = &cfg->sites[0];
        REQUIRE(2);
        if (!words[1][0] || strlen(words[1]) >= sizeof(site->early_hint[0]) ||
            site->early_hint_count >= 8) BAD_VALUE();
        for (k = 0; words[1][k]; k++) {
            unsigned char c = (unsigned char)words[1][k];
            if (c < 0x20 || c == 0x7f) BAD_VALUE();
        }
        strcpy(site->early_hint[site->early_hint_count], words[1]);
        site->early_hint_count++;
        site->early_hint_line = ps->line_no;
    } else if (!strcmp(words[0], "redirect")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "redirect expects a URL");
        if (copy_string(site->redirect_url, sizeof(site->redirect_url), words[1]))
            return parser_fail_at(ps, ps->line_no, "redirect URL is too long");
        site->redirect_line = ps->line_no;
    } else if (!strcmp(words[0], "health_path") ||
               !strcmp(words[0], "metrics_path")) {
        int is_health = words[0][0] == 'h';
        size_t k;
        char *dst = is_health ? site ? site->health_path : cfg->sites[0].health_path
                              : site ? site->metrics_path : cfg->sites[0].metrics_path;
        Site *tgt = site ? site : &cfg->sites[0];
        if (n != 2 || !words[1][0] || words[1][0] != '/' ||
            strlen(words[1]) >= MF_PATH_LEN)
            return parser_fail_at(ps, ps->line_no,
                                  "%s expects an absolute path starting with /",
                                  words[0]);
        for (k = 0; words[1][k]; k++) {
            unsigned char ch = (unsigned char)words[1][k];
            if (ch < 0x21 || ch > 0x7e || ch == '?' || ch == '#')
                return parser_fail_at(ps, ps->line_no,
                                      "invalid character in %s", words[0]);
        }
        memcpy(dst, words[1], strlen(words[1]) + 1);
        if (is_health) tgt->health_path_line = ps->line_no;
        else tgt->metrics_path_line = ps->line_no;
    } else if (!strcmp(words[0], "log_level")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "log_level expects silent|error|warn|info|debug");
        MfLogLevel lvl;
        if (mf_log_level_parse(words[1], &lvl))
            return parser_fail_at(ps, ps->line_no,
                                  "unknown log level: %s", words[1]);
        site->log_level = (unsigned)lvl;
    } else if (!strcmp(words[0], "log_format")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "log_format expects common|json");
        MfLogFormat fmt;
        if (mf_log_format_parse(words[1], &fmt))
            return parser_fail_at(ps, ps->line_no,
                                  "unknown log format: %s", words[1]);
        site->log_format = (unsigned)fmt;
    } else if (!strcmp(words[0], "tls_ech_config") ||
               !strcmp(words[0], "tls_ech_key")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "%s expects a file path", words[0]);
        if (!strcmp(words[0], "tls_ech_key")) {
            if (copy_string(site->tls_ech_key, sizeof(site->tls_ech_key),
                            words[1]))
                return parser_fail_at(ps, ps->line_no,
                                      "tls_ech_key path is too long");
            site->tls_ech_key_line = ps->line_no;
            site->tls_explicit |= MF_TLS_EXP_ECH_KEY;
        } else {
            if (copy_string(site->tls_ech_config,
                            sizeof(site->tls_ech_config), words[1]))
                return parser_fail_at(ps, ps->line_no,
                                      "tls_ech_config path is too long");
            site->tls_ech_config_line = ps->line_no;
            site->tls_explicit |= MF_TLS_EXP_ECH_CONFIG;
        }
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "http2")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "http2 expects 1 or 0");
        if (!strcmp(words[1], "1")) {
            site->http2 = 1;
        } else if (!strcmp(words[1], "0")) {
            site->http2 = 0;
        } else {
            return parser_fail_at(ps, ps->line_no,
                                  "http2 expects 1 or 0");
        }
        site->http2_line = ps->line_no;
    } else if (!strcmp(words[0], "http2_max_streams")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        REQUIRE(2);
        if (parse_uint(words[1], 8192, &site->http2_max_streams) || !site->http2_max_streams)
            return parser_fail_at(ps, ps->line_no,
                                  "http2_max_streams expects 1..8192");
        site->http2_max_streams_line = ps->line_no;
    } else if (!strcmp(words[0], "http2_max_header_list")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        REQUIRE(2);
        if (parse_size(words[1], &site->http2_max_header_list) || !site->http2_max_header_list)
            return parser_fail_at(ps, ps->line_no,
                                  "http2_max_header_list expects positive size");
        site->http2_max_header_list_line = ps->line_no;
    } else if (!strcmp(words[0], "http2_prior_knowledge")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "http2_prior_knowledge expects 1 or 0");
        site->http2_prior_knowledge_line = ps->line_no;
        if (!strcmp(words[1], "1")) {
            site->http2_prior_knowledge = 1;
        } else if (!strcmp(words[1], "0")) {
            site->http2_prior_knowledge = 0;
        } else {
            return parser_fail_at(ps, ps->line_no,
                                  "http2_prior_knowledge expects 1 or 0");
        }
    } else if (!strcmp(words[0], "server_name")) {
        NEED_BLOCK();
        REQUIRE(2);
        if (site_add_name(site, words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "default_server")) {
        NEED_BLOCK();
        REQUIRE(1);
        {
            unsigned i;
            for (i = 0; i < site->name_count; i++) site->names[i].is_default = 0;
            if (site->name_count) {
                site->names[0].is_default = 1;
            } else {
                /* No server_name yet: mark the site itself as default by
                 * storing a sentinel empty name (validated later). */
                memset(&site->names[0], 0, sizeof(site->names[0]));
                site->names[0].is_default = 1;
                site->name_count = 1;
            }
        }
    } else if (!strcmp(words[0], "strict_host")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        REQUIRE(2);
        {
            unsigned v;
            if (parse_uint(words[1], 1, &v)) BAD_VALUE();
            site->strict_host = (int)v;
        }
    } else if (!strcmp(words[0], "root")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (copy_string(site->root, sizeof(site->root), words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "index")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (!words[1][0] || strchr(words[1], '/') || strchr(words[1], '\\') ||
            copy_string(site->index, sizeof(site->index), words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "use_as_dictionary")) {
        DictRule *d;
        size_t k, ul, ml, il;
        if (!site) site = &cfg->sites[0];
        if (n != 3 && n != 4)
            return parser_fail_at(ps, ps->line_no, "use_as_dictionary expects <dict_url> <match_pattern> [id]");
        if (site->dict_rule_count >= MF_MAX_DICT_RULES)
            return parser_fail_at(ps, ps->line_no, "too many use_as_dictionary rules (max 4 per site)");
        d = &site->dict_rules[site->dict_rule_count];
        ul = strlen(words[1]);
        ml = strlen(words[2]);
        if (!ul || ul >= sizeof(d->url) || words[1][0] != '/')
            return parser_fail_at(ps, ps->line_no, "use_as_dictionary URL must start with '/' and fit buffer");
        if (!ml || ml >= sizeof(d->match) || words[2][0] != '/')
            return parser_fail_at(ps, ps->line_no, "use_as_dictionary match pattern must start with '/'");
        /* Same-origin URL pathname pattern without regex groups (RFC 9842 §2.1.1). */
        for (k = 0; k < ml; k++) {
            unsigned char c = (unsigned char)words[2][k];
            if (c < 0x21 || c > 0x7e || c == '"' || c == '\\' || c == '(' ||
                c == ')' || c == '[' || c == ']' || c == '?' || c == '+' ||
                c == ':' || c == '{' || c == '}')
                return parser_fail_at(ps, ps->line_no, "use_as_dictionary match pattern must not use regex/regexp-group syntax");
        }
        for (k = 0; k < ul; k++) {
            unsigned char c = (unsigned char)words[1][k];
            if (c < 0x21 || c > 0x7e || c == '<' || c == '>' || c == '"')
                return parser_fail_at(ps, ps->line_no, "use_as_dictionary URL has invalid characters");
        }
        strcpy(d->url, words[1]);
        strcpy(d->match, words[2]);
        d->id[0] = 0;
        if (n == 4) {
            il = strlen(words[3]);
            if (!il || il >= sizeof(d->id))
                return parser_fail_at(ps, ps->line_no, "use_as_dictionary id must be 1..1024 characters");
            for (k = 0; k < il; k++) {
                unsigned char c = (unsigned char)words[3][k];
                if (c < 0x20 || c > 0x7e)
                    return parser_fail_at(ps, ps->line_no, "use_as_dictionary id must be printable ASCII");
            }
            strcpy(d->id, words[3]);
        }
        site->dict_rule_count++;
    } else if (!strcmp(words[0], "gzip")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1"))) BAD_VALUE();
        site->gzip = words[1][0] == '1';
    } else if (!strcmp(words[0], "precompressed") || !strcmp(words[0], "gzip_static")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1"))) BAD_VALUE();
        site->precompressed = words[1][0] == '1';
    } else if (!strcmp(words[0], "prefer_precompressed")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1"))) BAD_VALUE();
        site->prefer_precompressed = words[1][0] == '1';
    } else if (!strcmp(words[0], "gzip_level")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 9, &site->gzip_level) || !site->gzip_level) BAD_VALUE();
    } else if (!strcmp(words[0], "gzip_min_size")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_size(words[1], &site->gzip_min_size)) BAD_VALUE();
    } else if (!strcmp(words[0], "gzip_max_size")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_size(words[1], &site->gzip_max_size)) BAD_VALUE();
    } else if (!strcmp(words[0], "gzip_types") || !strcmp(words[0], "mime_gzip_types")) {
        size_t k, used = 0;
        if (!site) site = &cfg->sites[0];
        if (n < 2) FAIL("gzip_types expects at least one MIME type");
        site->gzip_types[0] = 0;
        for (k = 1; k < (size_t)n; k++) {
            size_t wl = strlen(words[k]), j;
            if (!wl || used + wl + 2 >= sizeof(site->gzip_types)) BAD_VALUE();
            for (j = 0; j < wl; j++) {
                unsigned char ch = (unsigned char)words[k][j];
                if (ch <= 0x20 || ch >= 0x7f || ch == ';' || ch == ',') BAD_VALUE();
            }
            if (used) site->gzip_types[used++] = ' ';
            memcpy(site->gzip_types + used, words[k], wl);
            used += wl;
            site->gzip_types[used] = 0;
        }
    } else if (!strcmp(words[0], "cache_size")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_size(words[1], &site->cache_bytes)) BAD_VALUE();
    } else if (!strcmp(words[0], "cache_file_max")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_size(words[1], &site->cache_file_max)) BAD_VALUE();
    } else if (!strcmp(words[0], "cache_entries")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_uint(words[1], 1048576, &site->cache_entries)) BAD_VALUE();
    } else if (!strcmp(words[0], "cache_revalidate")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_uint(words[1], 86400, &site->cache_revalidate)) BAD_VALUE();
    } else if (!strcmp(words[0], "cache_max_age")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_uint(words[1], 31536000, &site->cache_max_age)) BAD_VALUE();
    } else if (!strcmp(words[0], "header_timeout") || !strcmp(words[0], "backend_timeout") ||
               !strcmp(words[0], "keepalive_timeout") || !strcmp(words[0], "send_timeout") ||
               !strcmp(words[0], "body_timeout")) {
        unsigned *target;
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (!strcmp(words[0], "header_timeout")) target = &site->header_timeout;
        else if (!strcmp(words[0], "body_timeout")) target = &site->body_timeout;
        else if (!strcmp(words[0], "keepalive_timeout")) target = &site->keepalive_timeout;
        else if (!strcmp(words[0], "send_timeout")) target = &site->send_timeout;
        else target = &site->backend_timeout;
        if (parse_uint(words[1], 86400, target) || !*target) BAD_VALUE();
    } else if (!strcmp(words[0], "max_header")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_size(words[1], &site->max_header) || site->max_header < 1024) BAD_VALUE();
    } else if (!strcmp(words[0], "max_body")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_size(words[1], &site->max_body)) BAD_VALUE();
    } else if (!strcmp(words[0], "api_auth")) {
        unsigned v;
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 1, &v)) BAD_VALUE();
        site->api_auth = (int)v;
        site->api_auth_line = ps->line_no;
    } else if (!strcmp(words[0], "api_key")) {
        MfApiKey *k;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "api_key expects <id> <secret>");
        if (site->api_key_count >= MF_MAX_API_KEYS)
            return parser_fail_at(ps, ps->line_no, "too many api_key entries");
        if (!gw_token_valid(words[1]) || !gw_secret_valid(words[2]))
            return parser_fail_at(ps, ps->line_no, "invalid api_key id or secret");
        k = &site->api_keys[site->api_key_count];
        memset(k, 0, sizeof(*k));
        snprintf(k->id, sizeof(k->id), "%s", words[1]);
        snprintf(k->secret, sizeof(k->secret), "%s", words[2]);
        k->line = ps->line_no;
        site->api_key_count++;
    } else if (!strcmp(words[0], "api_key_header")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !gw_token_valid(words[1])) BAD_VALUE();
        if (copy_string(site->api_key_header, sizeof(site->api_key_header),
                        words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "rate_limit")) {
        MfRateLimitRule *rl;
        unsigned lim, win, scope;
        if (!site) site = &cfg->sites[0];
        if (n != 4) return parser_fail_at(ps, ps->line_no,
                                          "rate_limit expects <requests> <window_seconds> <ip|api_key|client>");
        if (parse_uint(words[1], 1000000000u, &lim) || !lim ||
            parse_uint(words[2], 86400u, &win) || !win)
            return parser_fail_at(ps, ps->line_no, "rate_limit numeric values must be positive (window <= 86400)");
        if (!strcmp(words[3], "ip")) scope = MF_RATE_IP;
        else if (!strcmp(words[3], "api_key")) scope = MF_RATE_API_KEY;
        else if (!strcmp(words[3], "client")) scope = MF_RATE_CLIENT;
        else return parser_fail_at(ps, ps->line_no,
                                   "rate_limit scope must be ip, api_key or client");
        if (site->rate_limit_count >= MF_MAX_RATE_LIMITS)
            return parser_fail_at(ps, ps->line_no, "too many rate_limit rules (max 3 per site)");
        {
            unsigned j;
            for (j = 0; j < site->rate_limit_count; j++)
                if (site->rate_limits[j].scope == scope)
                    return parser_fail_at(ps, ps->line_no,
                                          "duplicate rate_limit scope (one rule per scope)");
        }
        rl = &site->rate_limits[site->rate_limit_count++];
        rl->limit = lim; rl->window = win; rl->scope = scope;
        rl->line = ps->line_no;
    } else if (!strcmp(words[0], "request_signing")) {
        unsigned v;
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 1, &v)) BAD_VALUE();
        site->request_signing = (int)v;
        site->request_signing_line = ps->line_no;
    } else if (!strcmp(words[0], "signing_key")) {
        MfSigningKey *k;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "signing_key expects <id> <secret>");
        if (site->signing_key_count >= MF_MAX_SIGNING_KEYS)
            return parser_fail_at(ps, ps->line_no, "too many signing_key entries");
        if (!gw_token_valid(words[1]) || !gw_secret_valid(words[2]))
            return parser_fail_at(ps, ps->line_no, "invalid signing_key id or secret");
        k = &site->signing_keys[site->signing_key_count];
        memset(k, 0, sizeof(*k));
        snprintf(k->id, sizeof(k->id), "%s", words[1]);
        snprintf(k->secret, sizeof(k->secret), "%s", words[2]);
        k->line = ps->line_no;
        site->signing_key_count++;
    } else if (!strcmp(words[0], "signing_max_skew")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 86400u, &site->signing_max_skew) ||
            !site->signing_max_skew)
            return parser_fail_at(ps, ps->line_no,
                                  "signing_max_skew expects 1..86400 seconds");
        site->signing_max_skew_line = ps->line_no;
    } else if (!strcmp(words[0], "request_header_set") ||
               !strcmp(words[0], "response_header_set")) {
        MfHeaderRule *hr;
        int is_req = strncmp(words[0], "request_header_", 15) == 0;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "%s expects <Name> <Value>", words[0]);
        if (!gw_token_valid(words[1]) || !gw_visible_value(words[2]))
            return parser_fail_at(ps, ps->line_no,
                                  "invalid transformation header name or value");
        if (is_req) {
            if (site->req_header_set_count >= MF_MAX_GW_HEADER_RULES)
                return parser_fail_at(ps, ps->line_no, "too many request_header_set rules");
            hr = &site->req_header_set[site->req_header_set_count++];
        } else {
            if (site->resp_header_set_count >= MF_MAX_GW_HEADER_RULES)
                return parser_fail_at(ps, ps->line_no, "too many response_header_set rules");
            hr = &site->resp_header_set[site->resp_header_set_count++];
        }
        memset(hr, 0, sizeof(*hr));
        snprintf(hr->name, sizeof(hr->name), "%s", words[1]);
        snprintf(hr->value, sizeof(hr->value), "%s", words[2]);
        hr->line = ps->line_no;
    } else if (!strcmp(words[0], "request_header_remove") ||
               !strcmp(words[0], "response_header_remove")) {
        int is_req = strncmp(words[0], "request_header_", 15) == 0;
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !gw_token_valid(words[1]))
            return parser_fail_at(ps, ps->line_no,
                                  "%s expects <Name>", words[0]);
        if (is_req) {
            if (site->req_header_remove_count >= MF_MAX_GW_HEADER_RULES)
                return parser_fail_at(ps, ps->line_no, "too many request_header_remove rules");
            snprintf(site->req_header_remove[site->req_header_remove_count++],
                     MF_GW_NAME_LEN, "%s", words[1]);
        } else {
            if (site->resp_header_remove_count >= MF_MAX_GW_HEADER_RULES)
                return parser_fail_at(ps, ps->line_no, "too many response_header_remove rules");
            snprintf(site->resp_header_remove[site->resp_header_remove_count++],
                     MF_GW_NAME_LEN, "%s", words[1]);
        }
    } else if (!strcmp(words[0], "response_body_replace")) {
        MfBodyRule *br;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "response_body_replace expects <match> <replacement>");
        if (!gw_body_value_valid(words[1]) || !gw_body_value_valid(words[2]))
            return parser_fail_at(ps, ps->line_no,
                                  "response_body_replace values are too long or contain control characters");
        if (site->resp_body_replace_count >= MF_MAX_GW_BODY_RULES)
            return parser_fail_at(ps, ps->line_no, "too many response_body_replace rules");
        br = &site->resp_body_replace[site->resp_body_replace_count++];
        memset(br, 0, sizeof(*br));
        snprintf(br->match, sizeof(br->match), "%s", words[1]);
        snprintf(br->replace, sizeof(br->replace), "%s", words[2]);
        br->line = ps->line_no;
    } else if (!strcmp(words[0], "proxy") || !strcmp(words[0], "fastcgi") ||
               !strcmp(words[0], "ws")) {
        Route *route;
        int kind = words[0][0] == 'f' ? 1 : (words[0][0] == 'w' ? 2 : 0);
        REQUIRE(kind == 1 ? 4 : 3);
        if (!site) site = &cfg->sites[0];
        if (site->route_count == MF_MAX_ROUTES) FAIL("too many routes for this server block");
        route = &site->routes[site->route_count++];
        route->type = kind == 1 ? ROUTE_FASTCGI
                                : (kind == 2 ? ROUTE_WS : ROUTE_PROXY);
        if (words[1][0] != '/' || copy_string(route->prefix, sizeof(route->prefix), words[1]) ||
            address_parse(words[2], &route->address)) BAD_VALUE();
        if (route->address.is_hostname) {
            Address resolved;
            if (resolver_warm(route->address.host, route->address.port,
                              &resolved) != 0)
                BAD_VALUE();
        }
        if (kind == 1 && copy_string(route->script, sizeof(route->script), words[3])) BAD_VALUE();
    } else {
        FAIL("unknown directive");
    }

#undef FAIL
#undef REQUIRE
#undef BAD_VALUE
#undef NEED_BLOCK
    return 0;
}

/* ---------- validation ---------- */

static int site_is_named(const Site *site) {
    unsigned i;
    for (i = 0; i < site->name_count; i++)
        if (site->names[i].name[0]) return 1;
    return 0;
}

static int validate(Parser *ps) {
    Config *cfg = ps->cfg;
    unsigned i, j;
    /* Every site needs at least one listen or tls_listen address (the
     * implicit site gets flat "listen"/"tls_listen" directives; blocks need
     * their own). */
    for (i = 0; i < cfg->site_count; i++) {
        Site *site = &cfg->sites[i];
        if (!site->listen_count && !site->tls_listen_count &&
            !site->quic_listen_count) {
            set_error(ps->error, ps->error_len, ps->path, 0,
                     "server block %u has no listen, tls_listen or quic_listen address", i);
            return -1;
        }
        if (site->quic_listen_count && (!site->tls_cert[0] || !site->tls_key[0])) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->quic_listen_line[0],
                      "quic_listen requires both tls_cert and tls_key");
            return -1;
        }
        if (site->quic_listen_count && site->tls_min_minor == 2 &&
            site->tls_min_line) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->tls_min_line,
                      "quic_listen requires TLS 1.3 (tls_min_version 1.3)");
            return -1;
        }
        if (site->tls_early_data && !site->quic_listen_count) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->tls_early_data_line,
                      "tls_early_data 1 requires quic_listen (QUIC 0-RTT)");
            return -1;
        }
        if (site->tls_verify_client && !site->tls_client_ca[0]) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->tls_verify_client_line
                          ? site->tls_verify_client_line
                          : site->tls_listen_line[0],
                      "tls_verify_client requires tls_client_ca");
            return -1;
        }
        if (site->api_auth && site->api_key_count == 0) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->api_auth_line,
                      "api_auth 1 requires at least one api_key");
            return -1;
        }
        if (site->request_signing && site->signing_key_count == 0) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->request_signing_line,
                      "request_signing 1 requires at least one signing_key");
            return -1;
        }
        {
            unsigned a, b;
            for (a = 0; a < site->api_key_count; a++) {
                for (b = a + 1; b < site->api_key_count; b++) {
                    if (!strcmp(site->api_keys[a].id, site->api_keys[b].id)) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->api_keys[b].line,
                                  "duplicate api_key id '%s'",
                                  site->api_keys[b].id);
                        return -1;
                    }
                    if (!strcmp(site->api_keys[a].secret,
                                site->api_keys[b].secret)) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->api_keys[b].line,
                                  "duplicate api_key secret");
                        return -1;
                    }
                }
            }
            for (a = 0; a < site->signing_key_count; a++) {
                for (b = a + 1; b < site->signing_key_count; b++) {
                    if (!strcmp(site->signing_keys[a].id,
                                site->signing_keys[b].id)) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->signing_keys[b].line,
                                  "duplicate signing_key id '%s'",
                                  site->signing_keys[b].id);
                        return -1;
                    }
                    if (!strcmp(site->signing_keys[a].secret,
                                site->signing_keys[b].secret)) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->signing_keys[b].line,
                                  "duplicate signing_key secret");
                        return -1;
                    }
                }
            }
            for (a = 0; a < site->req_header_set_count; a++) {
                for (b = 0; b < site->req_header_remove_count; b++) {
                    if (!strcasecmp(site->req_header_set[a].name,
                                    site->req_header_remove[b])) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->req_header_set[a].line,
                                  "request header transform set/remove conflict for '%s'",
                                  site->req_header_set[a].name);
                        return -1;
                    }
                }
            }
            for (a = 0; a < site->resp_header_set_count; a++) {
                for (b = 0; b < site->resp_header_remove_count; b++) {
                    if (!strcasecmp(site->resp_header_set[a].name,
                                    site->resp_header_remove[b])) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->resp_header_set[a].line,
                                  "response header transform set/remove conflict for '%s'",
                                  site->resp_header_set[a].name);
                        return -1;
                    }
                }
            }
            if (site->resp_body_replace_count) {
                for (b = 0; b < site->resp_header_remove_count; b++) {
                    if (!strcasecmp(site->resp_header_remove[b],
                                    "content-length")) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->resp_body_replace[0].line,
                                  "response_body_replace cannot be combined with response_header_remove Content-Length");
                        return -1;
                    }
                }
            }
        }
        {
            unsigned k;
            for (k = 0; k < site->name_count; k++) {
                const char *name = site->names[k].name;
                if (!name[0]) continue; /* default_server sentinel */
                if (name[0] == '*') {
                    if (name[1] != '.' || !name[2] || strchr(name + 2, '.')) {
                        set_error(ps->error, ps->error_len, ps->path, 0,
                                 "wildcard server_name must be \"*.suffix\"");
                        return -1;
                    }
                    site->names[k].is_wildcard = 1;
                }
            }
        }
        /* TLS directives must be backed by a TLS listener in the same scope:
         * fail closed instead of silently ignoring a typo'd TLS setup. */
        if ((site->tls_explicit & (MF_TLS_EXP_CERT | MF_TLS_EXP_KEY |
                                   MF_TLS_EXP_MIN_VER | MF_TLS_EXP_ALPN |
                                   MF_TLS_EXP_TICKETS | MF_TLS_EXP_CRL |
                                   MF_TLS_EXP_CLIENT_CA |
                                   MF_TLS_EXP_VERIFY_CLIENT |
                                   MF_TLS_EXP_OCSP | MF_TLS_EXP_CERT_PQ |
                                   MF_TLS_EXP_KEY_PQ |
                                   MF_TLS_EXP_CERT_COMP |
                                   MF_TLS_EXP_EARLY_DATA |
                                   MF_TLS_EXP_ECH_KEY |
                                   MF_TLS_EXP_ECH_CONFIG)) &&
            !site->tls_listen_count && !site->quic_listen_count) {
            int line = site->tls_first_line;
            set_error(ps->error, ps->error_len, ps->path, line,
                      "TLS directives require tls_listen in the same server scope");
            return -1;
        }
        if (site->tls_listen_count) {
            if (!site->tls_cert[0] || !site->tls_key[0]) {
                int line = site->tls_listen_line[0];
                if (site->tls_explicit & MF_TLS_EXP_CERT) line = site->tls_cert_line;
                else if (site->tls_explicit & MF_TLS_EXP_KEY) line = site->tls_key_line;
                set_error(ps->error, ps->error_len, ps->path, line,
                          "tls_listen requires both tls_cert and tls_key");
                return -1;
            }
            if (!!site->tls_cert_pq[0] != !!site->tls_key_pq[0]) {
                int line = site->tls_cert_pq[0] ? site->tls_cert_pq_line
                                                : site->tls_key_pq_line;
                if (!line) line = site->tls_listen_line[0];
                set_error(ps->error, ps->error_len, ps->path, line,
                          "tls_cert_pq and tls_key_pq must be specified together");
                return -1;
            }
            if (site->tls_min_minor != 2 && site->tls_min_minor != 3) {
                set_error(ps->error, ps->error_len, ps->path,
                          site->tls_min_line, "tls_min_version must be 1.2 or 1.3");
                return -1;
            }
            if (site->tls_alpn[0] == 0) {
                set_error(ps->error, ps->error_len, ps->path,
                          site->tls_alpn_line, "empty tls_alpn list");
                return -1;
            }
        }
        /* http2_max_streams / http2_max_header_list / http2_prior_knowledge
         * require `http2 1` in the same scope; fail closed with the
         * offending line number. */
        if (site->http2_max_streams_line && !site->http2) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->http2_max_streams_line,
                      "http2_max_streams requires http2 1");
            return -1;
        }
        if (site->http2_max_header_list_line && !site->http2) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->http2_max_header_list_line,
                      "http2_max_header_list requires http2 1");
            return -1;
        }
        if (site->http2_prior_knowledge && !site->http2) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->http2_prior_knowledge_line,
                      "http2_prior_knowledge requires http2 1");
            return -1;
        }
        /* Advertising h2 over ALPN without HTTP/2 enabled would negotiate
         * h2 on the wire and then parse HTTP/1.1. Fail closed. */
        if (site->tls_listen_count && site->tls_alpn[0] &&
            alpn_list_has(site->tls_alpn, "h2") && !site->http2) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->tls_alpn_line ? site->tls_alpn_line : 1,
                      "tls_alpn with h2 requires http2 1");
            return -1;
        }
        if (site->early_hint_count && !site->early_hints) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->early_hint_line ? site->early_hint_line : 1,
                      "early_hint requires early-hints 1");
            return -1;
        }
        if (site->health_path[0] && site->metrics_path[0] &&
            !strcmp(site->health_path, site->metrics_path)) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->metrics_path_line ? site->metrics_path_line
                                              : site->health_path_line,
                      "health_path and metrics_path must differ");
            return -1;
        }
    }

    /* Plaintext and TLS must never share one address: two SO_REUSEPORT
     * sockets on the same IP:port would race and could expose plaintext or
     * drop TLS handshakes. */
    for (i = 0; i < cfg->site_count; i++) {
        for (j = 0; j < cfg->site_count; j++) {
            unsigned a, b;
            for (a = 0; a < cfg->sites[i].tls_listen_count; a++) {
                for (b = 0; b < cfg->sites[j].listen_count; b++) {
                    if (address_equal(&cfg->sites[i].tls_listen[a],
                                      &cfg->sites[j].listen[b])) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  cfg->sites[i].tls_listen_line[a],
                                  "tls_listen conflicts with plaintext listen "
                                  "on the same address (sites %u and %u)", i, j);
                        return -1;
                    }
                }
            }
        }
    }

    /* Duplicate listen+port across sites: allowed when the sites are
     * disambiguated by server_name (name vhosts). Two unnamed sites
     * sharing a port is ambiguous (the first one wins by config order,
     * which is never what an author means) and stays an error. The
     * implicit flat site (sites[0] with site_implicit set) may share a
     * port with named blocks: it acts as that port's default. The same
     * rule applies to tls_listen (SNI name vhosts). */
    for (i = 0; i < cfg->site_count; i++) {
        for (j = i + 1; j < cfg->site_count; j++) {
            unsigned a, b;
            int shares_plain = 0, shares_tls = 0, shares_quic = 0;
            int plain_line = 0, tls_line = 0, quic_line = 0;
            for (a = 0; a < cfg->sites[i].listen_count; a++) {
                for (b = 0; b < cfg->sites[j].listen_count; b++) {
                    if (address_equal(&cfg->sites[i].listen[a],
                                      &cfg->sites[j].listen[b])) {
                        shares_plain = 1;
                        plain_line = cfg->sites[i].listen_line[a];
                    }
                }
            }
            for (a = 0; a < cfg->sites[i].tls_listen_count; a++) {
                for (b = 0; b < cfg->sites[j].tls_listen_count; b++) {
                    if (address_equal(&cfg->sites[i].tls_listen[a],
                                      &cfg->sites[j].tls_listen[b])) {
                        shares_tls = 1;
                        tls_line = cfg->sites[i].tls_listen_line[a];
                    }
                }
            }
            for (a = 0; a < cfg->sites[i].quic_listen_count; a++) {
                for (b = 0; b < cfg->sites[j].quic_listen_count; b++) {
                    if (address_equal(&cfg->sites[i].quic_listen[a],
                                      &cfg->sites[j].quic_listen[b])) {
                        shares_quic = 1;
                        quic_line = cfg->sites[i].quic_listen_line[a];
                    }
                }
            }
            if (!shares_plain && !shares_tls && !shares_quic) continue;
            {
                int named_i = site_is_named(&cfg->sites[i]);
                int named_j = site_is_named(&cfg->sites[j]);
                int implicit_i = cfg->site_implicit && i == 0;
                int implicit_j = cfg->site_implicit && j == 0;
                if ((named_i && named_j) || implicit_i || implicit_j) continue;
                if (shares_plain) {
                    set_error(ps->error, ps->error_len, ps->path, plain_line,
                              "sites %u and %u share a listen address without "
                              "server_name disambiguation", i, j);
                    return -1;
                }
                if (shares_tls) {
                    set_error(ps->error, ps->error_len, ps->path, tls_line,
                              "sites %u and %u share a tls_listen address without "
                              "server_name disambiguation", i, j);
                    return -1;
                }
                set_error(ps->error, ps->error_len, ps->path, quic_line,
                          "sites %u and %u share a quic_listen address without "
                          "server_name disambiguation", i, j);
                return -1;
            }
        }
    }
    return 0;
}

/* ---------- config loading ---------- */

int config_load(const char *path, Config *cfg, char *error, size_t error_len) {
    FILE *file;
    char line[4096];
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
    char abs_path[PATH_MAX]; /* glibc FORTIFY requires >= PATH_MAX for realpath */
    const char *resolve_path = path;
    Parser ps;
    int line_no = 0;
    file = fopen(path, "rb");
    if (!file) {
        snprintf(error, error_len, "%s: %s", path, strerror(errno));
        return -1;
    }
    /* Resolve the config file's own location so that relative paths written
     * in it (root, FastCGI script, unix socket) join against an absolute
     * directory regardless of the process working directory. */
    if (realpath(path, abs_path)) resolve_path = abs_path;
    ps.cfg = cfg;
    ps.path = path;
    ps.error = error;
    ps.error_len = error_len;
    ps.cur = NULL;
    ps.in_block = 0;
    ps.block_line = 0;
    ps.depth = 0;
    ps.line_no = 0;
    while (fgets(line, sizeof(line), file)) {
        char *words[5];
        int n;
        size_t len = strlen(line);
        line_no++;
        ps.line_no = line_no;
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            set_error(error, error_len, path, line_no, "line too long");
            fclose(file);
            return -1;
        }
        /* Brace handling: "server {" opens a block, "}" closes it. Only
         * one nesting level is supported (blocks cannot nest). */
        {
            char *brace = strchr(line, '{');
            char *close = strchr(line, '}');
            if (brace && (!close || brace < close)) {
                char *p = brace;
                *p = 0;
                {
                    char *end = brace;
                    while (end > line && (end[-1] == ' ' || end[-1] == '\t' ||
                                          end[-1] == '\r'))
                        *--end = 0;
                }
                n = split_line(line, words, 4);
                if (n != 1 || strcmp(words[0], "server")) {
                    set_error(error, error_len, path, line_no,
                             "only \"server {\" blocks are supported");
                    fclose(file);
                    return -1;
                }
                if (cfg->site_count >= MF_MAX_SITES) {
                    set_error(error, error_len, path, line_no,
                             "too many server blocks (max %d)", MF_MAX_SITES);
                    fclose(file);
                    return -1;
                }
                if (ps.depth) {
                    set_error(error, error_len, path, line_no,
                             "server blocks cannot nest");
                    fclose(file);
                    return -1;
                }
                cfg->sites[cfg->site_count] = cfg->sites[0]; /* inherit defaults */
                cfg->sites[cfg->site_count].names[0].is_default = 0;
                cfg->sites[cfg->site_count].name_count = 0;
                cfg->sites[cfg->site_count].listen_count = 0;
                cfg->sites[cfg->site_count].tls_listen_count = 0;
                cfg->sites[cfg->site_count].quic_listen_count = 0;
                cfg->sites[cfg->site_count].quic_idle_timeout_line = 0;
                cfg->sites[cfg->site_count].route_count = 0;
                cfg->sites[cfg->site_count].early_hint_count = 0;
                cfg->sites[cfg->site_count].dict_rule_count = 0;
                cfg->sites[cfg->site_count].early_hint_line = 0;
                cfg->sites[cfg->site_count].health_path_line = 0;
                cfg->sites[cfg->site_count].metrics_path_line = 0;
                /* API gateway rules are block-local (flat configs use the
                 * implicit site above); reset inherited lists/toggles. */
                cfg->sites[cfg->site_count].api_auth = 0;
                cfg->sites[cfg->site_count].api_auth_line = 0;
                snprintf(cfg->sites[cfg->site_count].api_key_header,
                         sizeof(cfg->sites[cfg->site_count].api_key_header),
                         "%s", "X-API-Key");
                cfg->sites[cfg->site_count].api_key_count = 0;
                cfg->sites[cfg->site_count].rate_limit_count = 0;
                cfg->sites[cfg->site_count].request_signing = 0;
                cfg->sites[cfg->site_count].request_signing_line = 0;
                cfg->sites[cfg->site_count].signing_max_skew = 300;
                cfg->sites[cfg->site_count].signing_max_skew_line = 0;
                cfg->sites[cfg->site_count].signing_key_count = 0;
                cfg->sites[cfg->site_count].req_header_set_count = 0;
                cfg->sites[cfg->site_count].req_header_remove_count = 0;
                cfg->sites[cfg->site_count].resp_header_set_count = 0;
                cfg->sites[cfg->site_count].resp_header_remove_count = 0;
                cfg->sites[cfg->site_count].resp_body_replace_count = 0;
                /* Own-scope line markers (not inherited from global). */
                cfg->sites[cfg->site_count].http2_max_streams_line = 0;
                cfg->sites[cfg->site_count].http2_max_header_list_line = 0;
                cfg->sites[cfg->site_count].http2_prior_knowledge_line = 0;
                /* TLS material/policy values are inherited from global
                 * defaults, but listen/TLS-explicit markers belong to the
                 * block's own scope only. */
                cfg->sites[cfg->site_count].tls_explicit = 0;
                cfg->sites[cfg->site_count].tls_cert_line = 0;
                cfg->sites[cfg->site_count].tls_key_line = 0;
                cfg->sites[cfg->site_count].tls_cert_pq_line = 0;
                cfg->sites[cfg->site_count].tls_key_pq_line = 0;
                cfg->sites[cfg->site_count].tls_crl_line = 0;
                cfg->sites[cfg->site_count].tls_client_ca_line = 0;
                cfg->sites[cfg->site_count].tls_verify_client_line = 0;
                cfg->sites[cfg->site_count].tls_ocsp_line = 0;
                cfg->sites[cfg->site_count].tls_min_line = 0;
                cfg->sites[cfg->site_count].tls_alpn_line = 0;
                cfg->sites[cfg->site_count].tls_tickets_line = 0;
                cfg->sites[cfg->site_count].tls_cert_compression_line = 0;
                cfg->sites[cfg->site_count].tls_early_data_line = 0;
                cfg->sites[cfg->site_count].tls_ech_key_line = 0;
                cfg->sites[cfg->site_count].tls_ech_config_line = 0;
                cfg->sites[cfg->site_count].tls_first_line = 0;
                cfg->site_count++;
                ps.cur = &cfg->sites[cfg->site_count - 1];
                ps.in_block = 1;
                ps.block_line = line_no;
                ps.depth = 1;
                continue;
            }
            if (close) {
                int closes = 0;
                char *p = close;
                while ((p = strchr(p, '}'))) { closes++; p++; }
                if (!ps.cur || ps.depth < 1) {
                    set_error(error, error_len, path, line_no,
                             "unexpected '}' (no open server block)");
                    fclose(file);
                    return -1;
                }
                if (closes != 1) {
                    set_error(error, error_len, path, line_no,
                             "server block must close with a single '}' on its own line");
                    fclose(file);
                    return -1;
                }
                {
                    char *p2 = line;
                    while (*p2 == ' ' || *p2 == '\t') p2++;
                    if (*p2 != '}') {
                        set_error(error, error_len, path, line_no,
                                 "stray content before '}'");
                        fclose(file);
                        return -1;
                    }
                    p2++;
                    while (*p2 == ' ' || *p2 == '\t' || *p2 == '\r' || *p2 == '\n') p2++;
                    if (*p2 && *p2 != '#') {
                        set_error(error, error_len, path, line_no,
                                 "stray content after '}'");
                        fclose(file);
                        return -1;
                    }
                }
                ps.depth = 0;
                ps.cur = NULL;
                ps.in_block = 0;
                continue;
            }
        }
        n = split_line(line, words, 5);
        if (n < 0) {
            set_error(error, error_len, path, line_no, "invalid quoting or too many fields");
            fclose(file);
            return -1;
        }
        if (!n) continue;
        if (apply_directive(&ps, words, n)) {
            fclose(file);
            return -1;
        }
    }
    if (ferror(file)) {
        snprintf(error, error_len, "%s: read failed", path);
        fclose(file);
        return -1;
    }
    fclose(file);
    if (ps.cur) {
        set_error(error, error_len, path, ps.block_line, "unterminated server block");
        return -1;
    }
    /* A config made ONLY of server { } blocks leaves the pre-seeded
     * implicit flat site (sites[0], the defaults template) empty: drop
     * it so block indices start at 0 and the admin plane lists only real
     * sites. Flat and mixed confs keep sites[0] as the implicit default
     * site (it carries the flat listen/root directives). */
    if (cfg->site_implicit && cfg->site_count > 1 &&
        !cfg->sites[0].listen_count && !cfg->sites[0].tls_listen_count &&
        !cfg->sites[0].name_count && !cfg->sites[0].route_count) {
        memmove(&cfg->sites[0], &cfg->sites[1],
                (cfg->site_count - 1) * sizeof(cfg->sites[0]));
        cfg->site_count--;
    }
    if (validate(&ps)) return -1;
    /* Relative paths resolve against the config file's directory. */
    {
        unsigned i;
        if (cfg->log_file[0] &&
            resolve_relative(cfg->log_file, sizeof(cfg->log_file),
                             resolve_path)) {
            snprintf(error, error_len, "log_file path is too long");
            return -1;
        }
        if (cfg->chroot_dir[0] &&
            resolve_relative(cfg->chroot_dir, sizeof(cfg->chroot_dir),
                             resolve_path)) {
            snprintf(error, error_len, "chroot path is too long");
            return -1;
        }
        if (cfg->pid_file[0] &&
            resolve_relative(cfg->pid_file, sizeof(cfg->pid_file),
                             resolve_path)) {
            snprintf(error, error_len, "pid_file path is too long");
            return -1;
        }
        for (i = 0; i < cfg->site_count; i++) {
            Site *site = &cfg->sites[i];
            if (resolve_relative(site->root, sizeof(site->root), resolve_path)) {
                snprintf(error, error_len, "document root path is too long");
                return -1;
            }
            {
                struct { char *field; size_t cap; int line; const char *name; } tf[7];
                unsigned t;
                tf[0].field = site->tls_cert; tf[0].cap = sizeof(site->tls_cert);
                tf[0].line = site->tls_cert_line; tf[0].name = "tls_cert";
                tf[1].field = site->tls_key; tf[1].cap = sizeof(site->tls_key);
                tf[1].line = site->tls_key_line; tf[1].name = "tls_key";
                tf[2].field = site->tls_crl; tf[2].cap = sizeof(site->tls_crl);
                tf[2].line = site->tls_crl_line; tf[2].name = "tls_crl";
                tf[3].field = site->tls_ocsp_staple;
                tf[3].cap = sizeof(site->tls_ocsp_staple);
                tf[3].line = site->tls_ocsp_line; tf[3].name = "tls_ocsp_staple";
                tf[4].field = site->tls_cert_pq;
                tf[4].cap = sizeof(site->tls_cert_pq);
                tf[4].line = site->tls_cert_pq_line; tf[4].name = "tls_cert_pq";
                tf[5].field = site->tls_key_pq;
                tf[5].cap = sizeof(site->tls_key_pq);
                tf[5].line = site->tls_key_pq_line; tf[5].name = "tls_key_pq";
                tf[6].field = site->tls_client_ca;
                tf[6].cap = sizeof(site->tls_client_ca);
                tf[6].line = site->tls_client_ca_line;
                tf[6].name = "tls_client_ca";
                for (t = 0; t < 7; t++) {
                    if (!tf[t].field[0]) continue;
                    if (resolve_relative(tf[t].field, tf[t].cap, resolve_path)) {
                        set_error(error, error_len, path,
                                  tf[t].line ? tf[t].line : site->tls_listen_line[0],
                                  "%s path is too long", tf[t].name);
                        return -1;
                    }
                }
                if (site->tls_listen_count) {
                    for (t = 0; t < 7; t++) {
                        int line;
                        if (!tf[t].field[0]) continue;
                        line = tf[t].line ? tf[t].line : site->tls_listen_line[0];
                        if (access(tf[t].field, R_OK) != 0) {
                            set_error(error, error_len, path, line,
                                      "%s: %s: %s", tf[t].name, tf[t].field,
                                      strerror(errno));
                            return -1;
                        }
                    }
                }
            }
            {
                unsigned r;
                for (r = 0; r < site->route_count; r++) {
                    Route *route = &site->routes[r];
                    if (route->type == ROUTE_FASTCGI && route->script[0]) {
                        if (resolve_relative(route->script, sizeof(route->script),
                                             resolve_path)) {
                            snprintf(error, error_len,
                                     "fastcgi script path is too long");
                            return -1;
                        }
                        /* php-fpm rejects SCRIPT_FILENAME values that still
                         * contain ".." components ("Primary script unknown"),
                         * so collapse them before the path reaches a backend. */
                        if (!path_normalize(route->script)) {
                            snprintf(error, error_len,
                                     "fastcgi script path escapes its root");
                            return -1;
                        }
                    }
                    if (route->address.is_unix && route->address.path[0] &&
                        !is_absolute(route->address.path) &&
                        resolve_relative(route->address.path, sizeof(route->address.path),
                                         resolve_path)) {
                        snprintf(error, error_len, "unix socket path is too long");
                        return -1;
                    }
                }
            }
        }
    }
    return 0;
}

Route *config_route(const Site *site, const char *path) {
    const Route *best = NULL;
    size_t best_len = 0;
    unsigned i;
    for (i = 0; i < site->route_count; i++) {
        size_t len = strlen(site->routes[i].prefix);
        if (len > best_len && !strncmp(path, site->routes[i].prefix, len)) {
            best = &site->routes[i];
            best_len = len;
        }
    }
    return (Route *)best;
}

int config_gzip_mime(const Site *site, const char *mime) {
    const char *p;
    size_t blen, i;
    if (!site || !site->gzip || !mime) return 0;
    blen = strcspn(mime, ";");
    while (blen > 0 && (mime[blen - 1] == ' ' || mime[blen - 1] == '\t')) blen--;
    while (*mime == ' ') { mime++; if (blen) blen--; }
    if (!blen) return 0;
    p = site->gzip_types;
    while (*p) {
        const char *t;
        size_t tl;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        t = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        tl = (size_t)(p - t);
        if (tl == blen) {
            for (i = 0; i < blen; i++) {
                char a = mime[i], b = t[i];
                if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
                if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
                if (a != b) break;
            }
            if (i == blen) return 1;
        }
    }
    return 0;
}
