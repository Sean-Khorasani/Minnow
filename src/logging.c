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
 *   - Common Log Format output by default; optional JSON for log shipping.
 */
#define _GNU_SOURCE
#include "logging.h"
#include "runtime.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/time.h>
#include <sys/types.h>

/* ---------- globals ---------- */

volatile MfLogLevel mf_log_level = MF_LOG_INFO;
volatile MfLogFormat mf_log_format = MF_LOG_FORMAT_COMMON;
int mf_log_fd = STDERR_FILENO;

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

/* Current wall-clock time as [dd/Mon/yyyy:HH:mm:ss +/-ZZZZ]. */
static void log_timestamp(char *out, size_t cap) {
    time_t now = time(NULL);
    struct tm tm;
    static const char *months[] =
        {"Jan","Feb","Mar","Apr","May","Jun",
         "Jul","Aug","Sep","Oct","Nov","Dec"};
    long tz;
    int tz_sign, tz_h, tz_m;
    gmtime_r(&now, &tm);
    tz = (long)timezone;
    if (tz < 0) { tz_sign = '+'; tz = -tz; } else { tz_sign = '-'; }
    tz_h = (int)(tz / 3600);
    tz_m = (int)((tz % 3600) / 60);
    snprintf(out, cap, "[%02d/%s/%04d:%02d:%02d:%02d %c%02d%02d]",
             tm.tm_mday, months[tm.tm_mon], tm.tm_year + 1900,
             tm.tm_hour, tm.tm_min, tm.tm_sec,
             (char)tz_sign, tz_h, tz_m);
}

/* JSON-escape a string into out (cap bytes including NUL). Returns length
 * written (not counting NUL). Never overflows. */
static size_t json_escape(char *out, size_t cap, const char *s) {
    size_t o = 0;
    if (!s) s = "-";
    for (const char *p = s; *p && o + 1 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        switch (c) {
        case '"':  if (o + 2 < cap) { out[o++] = '\\'; out[o++] = '"'; } break;
        case '\\': if (o + 2 < cap) { out[o++] = '\\'; out[o++] = '\\'; } break;
        case '\n': if (o + 2 < cap) { out[o++] = '\\'; out[o++] = 'n'; } break;
        case '\r': if (o + 2 < cap) { out[o++] = '\\'; out[o++] = 'r'; } break;
        case '\t': if (o + 2 < cap) { out[o++] = '\\'; out[o++] = 't'; } break;
        case '\b': if (o + 2 < cap) { out[o++] = '\\'; out[o++] = 'b'; } break;
        case '\f': if (o + 2 < cap) { out[o++] = '\\'; out[o++] = 'f'; } break;
        default:
            if (c < 0x20) {
                if (o + 6 < cap) {
                    o += (size_t)snprintf(out + o, cap - o, "\\u%04x", c);
                }
            } else {
                out[o++] = (char)c;
            }
            break;
        }
    }
    out[o] = 0;
    return o;
}

/* Write a single complete line to mf_log_fd. One write() call so lines
 * from concurrent workers cannot interleave (writes < PIPE_BUF are atomic
 * to regular files/terminals). */
static void log_write(const char *line, size_t len) {
    if (mf_log_fd < 0) return;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(mf_log_fd, line + off, len - off);
        if (n > 0) off += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else break;
    }
}

/* ---------- public API ---------- */

void mf_log_init(MfLogLevel level, MfLogFormat format, int to_stderr) {
    __atomic_store_n(&mf_log_level, level, __ATOMIC_RELEASE);
    __atomic_store_n(&mf_log_format, format, __ATOMIC_RELEASE);
    mf_log_fd = to_stderr ? STDERR_FILENO : STDOUT_FILENO;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    uint64_t seed = ((uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec)
                    ^ ((uint64_t)getpid() << 16);
    __atomic_store_n(&req_id_counter, seed, __ATOMIC_RELEASE);
}

const char *mf_req_id(char out[17]) {
    uint64_t v = __atomic_fetch_add(&req_id_counter, 1, __ATOMIC_RELAXED) + 1;
    static const char hex[] = "0123456789abcdef";
    for (int i = 15; i >= 0; i--) {
        out[i] = hex[v & 0xF];
        v >>= 4;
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
    log_write(buf, (size_t)n);
}

void mf_log_request(const char *req_id, const char *client,
                    const char *method, const char *target, const char *proto,
                    int status, uint64_t bytes,
                    const char *referer, const char *ua,
                    unsigned site_level, unsigned site_format) {
    MfLogLevel cur;
    MfLogFormat fmt;
    uint32_t override;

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

    if (fmt == MF_LOG_FORMAT_JSON) {
        char buf[2048];
        char ts[64];
        log_timestamp(ts, sizeof(ts));
        char e_ts[512], e_rid[512], e_cli[512], e_m[512];
        char e_t[512], e_p[512], e_ref[512], e_ua[512];
        json_escape(e_ts, sizeof(e_ts), ts);
        json_escape(e_rid, sizeof(e_rid), req_id ? req_id : "-");
        json_escape(e_cli, sizeof(e_cli), client ? client : "-");
        json_escape(e_m, sizeof(e_m), method ? method : "-");
        json_escape(e_t, sizeof(e_t), target ? target : "-");
        json_escape(e_p, sizeof(e_p), proto ? proto : "-");
        json_escape(e_ref, sizeof(e_ref), referer ? referer : "-");
        json_escape(e_ua, sizeof(e_ua), ua ? ua : "-");
        int n = snprintf(buf, sizeof(buf),
            "{\"ts\":\"%s\",\"level\":\"info\",\"req_id\":\"%s\",\"client\":\"%s\","
            "\"method\":\"%s\",\"target\":\"%s\",\"proto\":\"%s\","
            "\"status\":%d,\"bytes\":%llu,\"referer\":\"%s\",\"ua\":\"%s\"}",
            e_ts, e_rid, e_cli, e_m, e_t, e_p,
            status, (unsigned long long)bytes, e_ref, e_ua);
        if (n < 0) return;
        if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
        buf[n++] = '\n';
        log_write(buf, (size_t)n);
        return;
    }

    /* Common Log Format:
     *   req_id - - [timestamp] "METHOD /path HTTP/1.1" status bytes "referer" "ua"
     */
    char buf[1024];
    char ts[64];
    log_timestamp(ts, sizeof(ts));
    int n = snprintf(buf, sizeof(buf),
        "%s - - %s \"%s %s %s\" %d %llu \"%s\" \"%s\"",
        req_id ? req_id : "-",
        ts,
        method ? method : "-", target ? target : "-", proto ? proto : "-",
        status, (unsigned long long)bytes,
        referer && referer[0] ? referer : "-",
        ua && ua[0] ? ua : "-");
    if (n < 0) return;
    if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
    buf[n++] = '\n';
    log_write(buf, (size_t)n);
}