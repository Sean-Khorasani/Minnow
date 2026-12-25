/* Minnow logging subsystem.
 *
 * Design goals (fast, smallest possible footprint):
 *   - One write() per log line: no buffering, no stdio, no mutex per line.
 *   - Log level is an atomic integer; changing it at runtime requires no
 *     lock and every worker sees the new value immediately.
 *   - Each worker writes to its own fd (stderr by default), so forked
 *     workers never contend.
 *   - Request IDs are 16-hex values from a 64-bit atomic counter mixed with
 *     PID + wall-clock time; unique across workers and restarts.
 *   - `common` request lines output by default; optional JSON for log shipping.
 */
#define _GNU_SOURCE
#include "logging.h"
#include "runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/time.h>
#include <sys/types.h>
#ifdef __linux__
#include <sys/random.h>
#endif

/* ---------- globals ---------- */

volatile MfLogLevel mf_log_level = MF_LOG_INFO;
volatile MfLogFormat mf_log_format = MF_LOG_FORMAT_COMMON;
int mf_log_fd = STDERR_FILENO;

/* Set by the SIGHUP handler (sig_atomic_t, signal-safe assignment only). */
volatile sig_atomic_t mf_log_reopen_requested;

/* Bounded asynchronous log queue. Each process enables it after fork; the
 * worker's event loop only formats/enqueues a line and never blocks on the
 * log destination. A dedicated thread owns writes and log-file reopens. */
#define MF_LOG_QUEUE_BYTES (256u * 1024u)
#define MF_LOG_MAX_RECORD 4096u
static char log_path[MF_PATH_LEN];
static int log_async_allowed;
static int log_async_started;
static int log_busy;
static char *logq;
static size_t logq_rd, logq_wr, logq_used;
static uint64_t logq_dropped;
static volatile int log_async_reopen;
static pthread_mutex_t log_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t log_cv = PTHREAD_COND_INITIALIZER;

/* Monotonic request-ID counter (atomic, shared by all threads in a
 * worker; unique across workers because each has a different PID and
 * the counter starts at a different time-derived value). */
static volatile uint64_t req_id_counter;

/* ---------- helpers ---------- */

static const char *level_name(MfLogLevel l) {
    switch (l) {
    case MF_LOG_SILENT: return "silent";
    case MF_LOG_ERROR:  return "error";
    case MF_LOG_WARN:   return "warn";
    case MF_LOG_INFO:   return "info";
    case MF_LOG_DEBUG:  return "debug";
    default:            return "?";
    }
}

int mf_log_level_parse(const char *name, MfLogLevel *out) {
    if (!name || !out) return -1;
    if (!strcmp(name, "silent"))   { *out = MF_LOG_SILENT; return 0; }
    if (!strcmp(name, "error"))    { *out = MF_LOG_ERROR;  return 0; }
    if (!strcmp(name, "warn"))     { *out = MF_LOG_WARN;   return 0; }
    if (!strcmp(name, "info"))     { *out = MF_LOG_INFO;   return 0; }
    if (!strcmp(name, "debug"))    { *out = MF_LOG_DEBUG;  return 0; }
    return -1;
}

const char *mf_log_level_name(MfLogLevel level) {
    return level_name(level);
}

int mf_log_format_parse(const char *name, MfLogFormat *out) {
    if (!name || !out) return -1;
    if (!strcmp(name, "common")) { *out = MF_LOG_FORMAT_COMMON; return 0; }
    if (!strcmp(name, "json"))   { *out = MF_LOG_FORMAT_JSON;   return 0; }
    return -1;
}

const char *mf_log_format_name(MfLogFormat format) {
    switch (format) {
    case MF_LOG_FORMAT_COMMON: return "common";
    case MF_LOG_FORMAT_JSON:   return "json";
    default:                   return "?";
    }
}

MfLogLevel mf_log_get_level(void) {
    if (mf_ctl)
        return (MfLogLevel)__atomic_load_n(&mf_ctl->log_level,
                                          __ATOMIC_ACQUIRE);
    return __atomic_load_n(&mf_log_level, __ATOMIC_ACQUIRE);
}

MfLogFormat mf_log_get_format(void) {
    if (mf_ctl)
        return (MfLogFormat)__atomic_load_n(&mf_ctl->log_format,
                                           __ATOMIC_ACQUIRE);
    return __atomic_load_n(&mf_log_format, __ATOMIC_ACQUIRE);
}

void mf_log_set_runtime_level(MfLogLevel level) {
    if (mf_ctl) {
        __atomic_store_n(&mf_ctl->log_level, (uint32_t)level,
                         __ATOMIC_RELEASE);
        __atomic_fetch_or(&mf_ctl->log_override, MF_LOG_OVERRIDE_LEVEL,
                          __ATOMIC_ACQ_REL);
    }
    __atomic_store_n(&mf_log_level, level, __ATOMIC_RELEASE);
}

void mf_log_set_runtime_format(MfLogFormat format) {
    if (mf_ctl) {
        __atomic_store_n(&mf_ctl->log_format, (uint32_t)format,
                         __ATOMIC_RELEASE);
        __atomic_fetch_or(&mf_ctl->log_override, MF_LOG_OVERRIDE_FORMAT,
                          __ATOMIC_ACQ_REL);
    }
    __atomic_store_n(&mf_log_format, format, __ATOMIC_RELEASE);
}

/* Current local wall-clock time as [dd/Mon/yyyy:HH:mm:ss +/-ZZZZ]. */
static void log_timestamp(char *out, size_t cap) {
    time_t now = time(NULL);
    struct tm tm;
    static const char *months[] =
        {"Jan","Feb","Mar","Apr","May","Jun",
         "Jul","Aug","Sep","Oct","Nov","Dec"};
    long off;
    int off_h, off_m;
    char sign;
    localtime_r(&now, &tm);
    off = tm.tm_gmtoff;
    if (off < 0) { sign = '-'; off = -off; } else { sign = '+'; }
    off_h = (int)(off / 3600);
    off_m = (int)((off % 3600) / 60);
    snprintf(out, cap, "[%02d/%s/%04d:%02d:%02d:%02d %c%02d%02d]",
             tm.tm_mday, months[tm.tm_mon], tm.tm_year + 1900,
             tm.tm_hour, tm.tm_min, tm.tm_sec,
             sign, off_h, off_m);
}

/* Bounded one-line log builder. Fields are escaped into this buffer so the
 * final write is still a single complete line (no stack-heavy formatting or
 * unbounded snprintf truncation). */
#define MF_LOG_LINE_BUF 4096
typedef struct {
    char data[MF_LOG_LINE_BUF];
    size_t len;
} LogBuf;

static void logb_raw(LogBuf *b, const char *s, size_t n) {
    size_t cap = sizeof(b->data) - 1; /* keep room for trailing newline */
    if (!s || b->len >= cap) return;
    if (n > cap - b->len) n = cap - b->len;
    memcpy(b->data + b->len, s, n);
    b->len += n;
}

static void logb_str(LogBuf *b, const char *s) {
    if (s) logb_raw(b, s, strlen(s));
}

static void logb_num(LogBuf *b, unsigned long long v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", v);
    if (n > 0) logb_raw(b, tmp, (size_t)n);
}

static const char log_hex[] = "0123456789abcdef";

/* Append s[0..n) escaped for a quoted Common Log Format field. Quotes and
 * backslashes are backslash-escaped; control bytes become \n/\r/\t or \xNN
 * so request headers cannot forge extra log fields/lines. Output is bounded
 * to max bytes with an ellipsis marker. */
static void logb_clf_escape(LogBuf *b, const char *s, size_t n, size_t max) {
    size_t out = 0, i;
    if (!s) n = 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        char esc[4];
        size_t elen;
        if (c == '"') { esc[0] = '\\'; esc[1] = '"'; elen = 2; }
        else if (c == '\\') { esc[0] = '\\'; esc[1] = '\\'; elen = 2; }
        else if (c == '\n') { esc[0] = '\\'; esc[1] = 'n'; elen = 2; }
        else if (c == '\r') { esc[0] = '\\'; esc[1] = 'r'; elen = 2; }
        else if (c == '\t') { esc[0] = '\\'; esc[1] = 't'; elen = 2; }
        else if (c < 0x20 || c == 0x7f) {
            esc[0] = '\\'; esc[1] = 'x';
            esc[2] = log_hex[c >> 4];
            esc[3] = log_hex[c & 0x0f];
            elen = 4;
        } else {
            esc[0] = (char)c;
            elen = 1;
        }
        if (out + elen > max) {
            if (out + 3 <= max) logb_raw(b, "...", 3);
            return;
        }
        logb_raw(b, esc, elen);
        out += elen;
    }
}

/* Absent values emit nothing between the caller's quotes (""), never "-". */
static void logb_clf_field(LogBuf *b, const char *s, size_t n, size_t max) {
    if (s && n) logb_clf_escape(b, s, n, max);
}

/* Append s[0..n) escaped for a JSON string. Controls, quotes and backslashes
 * are escaped; valid UTF-8 sequences are copied intact while invalid bytes
 * become U+FFFD (\\ufffd), guaranteeing one valid JSON value even for hostile
 * header bytes. Output is bounded to max bytes with an ellipsis marker. */
static void logb_json_escape(LogBuf *b, const char *s, size_t n, size_t max) {
    static const char hex[] = "0123456789abcdef";
    size_t out = 0, i = 0;
    if (!s) n = 0;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        const char *tok;
        size_t tlen, adv = 1;
        char ubuf[8];
        if (c == '"') { tok = "\\\""; tlen = 2; }
        else if (c == '\\') { tok = "\\\\"; tlen = 2; }
        else if (c == '\n') { tok = "\\n"; tlen = 2; }
        else if (c == '\r') { tok = "\\r"; tlen = 2; }
        else if (c == '\t') { tok = "\\t"; tlen = 2; }
        else if (c == '\b') { tok = "\\b"; tlen = 2; }
        else if (c == '\f') { tok = "\\f"; tlen = 2; }
        else if (c < 0x20 || c == 0x7f) {
            ubuf[0] = '\\'; ubuf[1] = 'u'; ubuf[2] = '0'; ubuf[3] = '0';
            ubuf[4] = hex[c >> 4]; ubuf[5] = hex[c & 0x0f];
            tok = ubuf; tlen = 6;
        } else if (c < 0x80) {
            tok = s + i; tlen = 1;
        } else {
            size_t seq = 0;
            if (c >= 0xc2 && c <= 0xdf) {
                if (i + 1 < n && ((unsigned char)s[i + 1] & 0xc0) == 0x80)
                    seq = 2;
            } else if (c >= 0xe0 && c <= 0xef) {
                if (i + 2 < n) {
                    unsigned char c1 = (unsigned char)s[i + 1];
                    unsigned char c2 = (unsigned char)s[i + 2];
                    int ok1 = (c1 & 0xc0) == 0x80 && (c2 & 0xc0) == 0x80;
                    if (c == 0xe0 && c1 < 0xa0) ok1 = 0;
                    if (c == 0xed && c1 >= 0xa0) ok1 = 0; /* surrogates */
                    if (ok1) seq = 3;
                }
            } else if (c >= 0xf0 && c <= 0xf4) {
                if (i + 3 < n) {
                    unsigned char c1 = (unsigned char)s[i + 1];
                    unsigned char c2 = (unsigned char)s[i + 2];
                    unsigned char c3 = (unsigned char)s[i + 3];
                    int ok1 = (c1 & 0xc0) == 0x80 &&
                              (c2 & 0xc0) == 0x80 &&
                              (c3 & 0xc0) == 0x80;
                    if (c == 0xf0 && c1 < 0x90) ok1 = 0;
                    if (c == 0xf4 && c1 >= 0x90) ok1 = 0;
                    if (ok1) seq = 4;
                }
            }
            if (seq) {
                tok = s + i; tlen = seq; adv = seq;
            } else {
                tok = "\\ufffd"; tlen = 6;
            }
        }
        if (out + tlen > max) {
            if (out + 3 <= max) logb_raw(b, "...", 3);
            return;
        }
        logb_raw(b, tok, tlen);
        out += tlen;
        i += adv;
    }
}

/* Absent values emit nothing between the JSON quotes (""), never "-". */
static void logb_json_field(LogBuf *b, const char *s, size_t n, size_t max) {
    if (s && n) logb_json_escape(b, s, n, max);
}

/* Write a complete line directly to fd (used by the logger thread and by
 * processes that have not enabled the async queue). */
static void log_write_all(int fd, const char *line, size_t len) {
    if (fd < 0) return;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, line + off, len - off);
        if (n > 0) off += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else break;
    }
}

/* Reopen log_path (for SIGHUP rotation). Called either by the logger thread
 * or synchronously in the single-threaded master before/without async. */
static void log_reopen_direct(void) {
    int fd;
    if (!log_path[0]) return;
    fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return; /* keep the old destination on failure */
    if (mf_log_fd > 2) close(mf_log_fd);
    mf_log_fd = fd;
}

int mf_log_set_file(const char *path) {
    int fd;
    if (!path || !path[0]) {
        log_path[0] = 0;
        return 0;
    }
    if (strlen(path) >= sizeof(log_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    if (mf_log_fd > 2) close(mf_log_fd);
    mf_log_fd = fd;
    snprintf(log_path, sizeof(log_path), "%s", path);
    return 0;
}

/* Ring buffer helpers (caller holds log_mu). */
static void logq_put(const char *data, size_t len) {
    size_t first = MF_LOG_QUEUE_BYTES - logq_wr;
    if (first > len) first = len;
    memcpy(logq + logq_wr, data, first);
    if (len > first) memcpy(logq, data + first, len - first);
    logq_wr = (logq_wr + len) % MF_LOG_QUEUE_BYTES;
    logq_used += len;
}

static void logq_get(char *out, size_t len) {
    size_t first = MF_LOG_QUEUE_BYTES - logq_rd;
    if (first > len) first = len;
    memcpy(out, logq + logq_rd, first);
    if (len > first) memcpy(out + first, logq, len - first);
    logq_rd = (logq_rd + len) % MF_LOG_QUEUE_BYTES;
    logq_used -= len;
}

static void *log_thread_main(void *arg) {
    (void)arg;
    for (;;) {
        char line[MF_LOG_MAX_RECORD];
        size_t len = 0;
        uint64_t dropped = 0;
        uint32_t rl;
        uint8_t hdr[4];
        int reopen_now = 0;

        if (__atomic_exchange_n(&log_async_reopen, 0, __ATOMIC_ACQ_REL)) {
            log_reopen_direct();
            continue;
        }
        pthread_mutex_lock(&log_mu);
        for (;;) {
            if (__atomic_load_n(&log_async_reopen, 0)) {
                reopen_now = 1;
                break;
            }
            if (logq_used >= 4) break;
            pthread_cond_wait(&log_cv, &log_mu);
        }
        if (reopen_now) {
            pthread_mutex_unlock(&log_mu);
            continue;
        }
        logq_get((char *)hdr, 4);
        rl = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
             ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
        if (rl == 0 || rl > MF_LOG_MAX_RECORD || logq_used < rl) {
            logq_rd = logq_wr = logq_used = 0;
            pthread_mutex_unlock(&log_mu);
            continue;
        }
        logq_get(line, rl);
        len = rl;
        dropped = logq_dropped;
        logq_dropped = 0;
        log_busy = 1;
        pthread_mutex_unlock(&log_mu);

        if (dropped) {
            char msg[128];
            int n = snprintf(msg, sizeof(msg),
                             "minnow: log queue full, dropped %llu line(s)\n",
                             (unsigned long long)dropped);
            if (n > 0) log_write_all(mf_log_fd, msg, (size_t)n);
        }
        if (len) log_write_all(mf_log_fd, line, len);

        pthread_mutex_lock(&log_mu);
        log_busy = 0;
        if (logq_used == 0) pthread_cond_broadcast(&log_cv);
        pthread_mutex_unlock(&log_mu);
    }
    return NULL;
}

static int log_enqueue(const char *line, size_t len) {
    uint8_t hdr[4];
    int was_empty;
    if (len > MF_LOG_MAX_RECORD) return -1;
    pthread_mutex_lock(&log_mu);
    if (!log_async_started) {
        if (!logq) logq = malloc(MF_LOG_QUEUE_BYTES);
        if (!logq) {
            pthread_mutex_unlock(&log_mu);
            return -1;
        }
        {
            pthread_t tid;
            if (pthread_create(&tid, NULL, log_thread_main, NULL) != 0) {
                free(logq);
                logq = NULL;
                pthread_mutex_unlock(&log_mu);
                return -1;
            }
            pthread_detach(tid);
        }
        log_async_started = 1;
    }
    if (len + 4 > MF_LOG_QUEUE_BYTES - logq_used) {
        logq_dropped++;
        pthread_mutex_unlock(&log_mu);
        return 0; /* dropped, never block the caller */
    }
    hdr[0] = (uint8_t)(len >> 24);
    hdr[1] = (uint8_t)(len >> 16);
    hdr[2] = (uint8_t)(len >> 8);
    hdr[3] = (uint8_t)len;
    was_empty = (logq_used == 0 && !log_busy);
    logq_put((const char *)hdr, 4);
    logq_put(line, len);
    if (was_empty) pthread_cond_signal(&log_cv);
    pthread_mutex_unlock(&log_mu);
    return 0;
}

static void log_emit(const char *line, size_t len) {
    if (log_async_allowed && log_enqueue(line, len) == 0) return;
    log_write_all(mf_log_fd, line, len);
}

void mf_log_enable_async(void) {
    log_async_allowed = 1;
    log_async_started = 0;
    log_async_reopen = 0;
    log_busy = 0;
    logq_rd = logq_wr = logq_used = 0;
    logq_dropped = 0;
}

void mf_log_handle_reopen(void) {
    if (!mf_log_reopen_requested) return;
    mf_log_reopen_requested = 0;
    if (log_async_allowed) {
        __atomic_store_n(&log_async_reopen, 1, __ATOMIC_RELEASE);
        pthread_mutex_lock(&log_mu);
        pthread_cond_signal(&log_cv);
        pthread_mutex_unlock(&log_mu);
    } else {
        log_reopen_direct();
    }
}

void mf_log_flush(int timeout_ms) {
    struct timespec ts;
    if (timeout_ms < 0) timeout_ms = 0;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&log_mu);
    if (!log_async_started) {
        pthread_mutex_unlock(&log_mu);
        return;
    }
    while (logq_used > 0 || log_busy) {
        if (pthread_cond_timedwait(&log_cv, &log_mu, &ts) == ETIMEDOUT)
            break;
    }
    pthread_mutex_unlock(&log_mu);
}

/* ---------- public API ---------- */

static uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

void mf_log_reseed(void) {
    struct timespec ts;
    uint64_t seed;
    clock_gettime(CLOCK_REALTIME, &ts);
    seed = ((uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec)
           ^ ((uint64_t)(unsigned long)getpid() << 32)
           ^ ((uint64_t)(uintptr_t)&req_id_counter);
#ifdef __linux__
    {
        uint64_t rnd = 0;
        if (getrandom(&rnd, sizeof(rnd), 0) == (ssize_t)sizeof(rnd))
            seed ^= rnd;
    }
#endif
    __atomic_store_n(&req_id_counter, splitmix64(seed), __ATOMIC_RELEASE);
}

void mf_log_init(MfLogLevel level, MfLogFormat format, int to_stderr) {
    __atomic_store_n(&mf_log_level, level, __ATOMIC_RELEASE);
    __atomic_store_n(&mf_log_format, format, __ATOMIC_RELEASE);
    mf_log_fd = to_stderr ? STDERR_FILENO : STDOUT_FILENO;
    mf_log_reseed();
}

const char *mf_req_id(char out[17]) {
    uint64_t v = __atomic_fetch_add(&req_id_counter, 1, __ATOMIC_RELAXED) + 1;
    static const char hex2[512] =
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f"
    "404142434445464748494a4b4c4d4e4f"
    "505152535455565758595a5b5c5d5e5f"
    "606162636465666768696a6b6c6d6e6f"
    "707172737475767778797a7b7c7d7e7f"
    "808182838485868788898a8b8c8d8e8f"
    "909192939495969798999a9b9c9d9e9f"
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
    "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
    "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    int i;
    for (i = 7; i >= 0; i--) {
        unsigned b = (unsigned)(v & 0xffu);
        out[i * 2] = hex2[b * 2];
        out[i * 2 + 1] = hex2[b * 2 + 1];
        v >>= 8;
    }
    out[16] = 0;
    return out;
}

void mf_log(MfLogLevel level, const char *fmt, ...) {
    MfLogLevel cur = mf_log_get_level();
    if (level > cur) return;

    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
    buf[n++] = '\n';
    log_emit(buf, (size_t)n);
}

void mf_log_request(const char *req_id, const char *client,
                    Slice method, Slice target, const char *proto,
                    int status, uint64_t bytes,
                    Slice referer, Slice user_agent,
                    unsigned site_level, unsigned site_format,
                    uint64_t latency_us) {
    MfLogLevel cur;
    MfLogFormat fmt;
    uint32_t override;
    char ts[64];
    LogBuf b;

    if (mf_ctl) {
        override = __atomic_load_n(&mf_ctl->log_override, __ATOMIC_ACQUIRE);
        if (override & MF_LOG_OVERRIDE_LEVEL)
            cur = (MfLogLevel)__atomic_load_n(&mf_ctl->log_level,
                                              __ATOMIC_ACQUIRE);
        else
            cur = (MfLogLevel)site_level;
        if (override & MF_LOG_OVERRIDE_FORMAT)
            fmt = (MfLogFormat)__atomic_load_n(&mf_ctl->log_format,
                                               __ATOMIC_ACQUIRE);
        else
            fmt = (MfLogFormat)site_format;
    } else {
        cur = (MfLogLevel)site_level;
        fmt = (MfLogFormat)site_format;
    }
    if (cur < MF_LOG_INFO) return;

    log_timestamp(ts, sizeof(ts));
    b.len = 0;

    if (fmt == MF_LOG_FORMAT_JSON) {
        logb_str(&b, "{\"ts\":\"");
        logb_json_field(&b, ts, strlen(ts), 64);
        logb_str(&b, "\",\"level\":\"info\",\"req_id\":\"");
        logb_json_field(&b, req_id, req_id ? strlen(req_id) : 0, 64);
        logb_str(&b, "\",\"client\":\"");
        logb_json_field(&b, client, client ? strlen(client) : 0, 64);
        logb_str(&b, "\",\"method\":\"");
        logb_json_field(&b, method.p, method.n, 64);
        logb_str(&b, "\",\"target\":\"");
        logb_json_field(&b, target.p, target.n, 1024);
        logb_str(&b, "\",\"proto\":\"");
        logb_json_field(&b, proto, proto ? strlen(proto) : 0, 64);
        logb_str(&b, "\",\"status\":");
        logb_num(&b, (unsigned long long)(status < 0 ? 0 : status));
        logb_str(&b, ",\"bytes\":");
        logb_num(&b, (unsigned long long)bytes);
        logb_str(&b, ",\"referer\":\"");
        logb_json_field(&b, referer.p, referer.n, 512);
        logb_str(&b, "\",\"ua\":\"");
        logb_json_field(&b, user_agent.p, user_agent.n, 512);
        logb_str(&b, "\",\"latency_us\":");
        logb_num(&b, (unsigned long long)latency_us);
        logb_str(&b, ",\"latency_ms\":");
        logb_num(&b, (unsigned long long)(latency_us / 1000u));
        {
            unsigned frac = (unsigned)(latency_us % 1000u);
            char fb[4];
            fb[0] = '.';
            fb[1] = (char)('0' + frac / 100);
            fb[2] = (char)('0' + (frac / 10) % 10);
            fb[3] = (char)('0' + frac % 10);
            logb_raw(&b, fb, 4);
        }
        logb_str(&b, "}");
        b.data[b.len++] = '\n';
        log_emit(b.data, b.len);
        return;
    }

    /* Minnow `common` request format (no placeholder columns):
     *   client [timestamp] "METHOD /path HTTP/1.1" status bytes
     *          "referer" "user-agent" req_id=<id>
     * Absent Referer/User-Agent appear as "". */
    logb_clf_field(&b, client, client ? strlen(client) : 0, 64);
    logb_raw(&b, " ", 1);
    logb_str(&b, ts);
    logb_str(&b, " \"");
    logb_clf_field(&b, method.p, method.n, 64);
    logb_raw(&b, " ", 1);
    logb_clf_field(&b, target.p, target.n, 2048);
    logb_raw(&b, " ", 1);
    logb_clf_field(&b, proto, proto ? strlen(proto) : 0, 32);
    logb_str(&b, "\" ");
    logb_num(&b, (unsigned long long)(status < 0 ? 0 : status));
    logb_raw(&b, " ", 1);
    logb_num(&b, (unsigned long long)bytes);
    logb_str(&b, " \"");
    logb_clf_field(&b, referer.p, referer.n, 512);
    logb_str(&b, "\" \"");
    logb_clf_field(&b, user_agent.p, user_agent.n, 512);
    logb_str(&b, "\" req_id=");
    logb_clf_field(&b, req_id, req_id ? strlen(req_id) : 0, 64);
    b.data[b.len++] = '\n';
    log_emit(b.data, b.len);
}