#ifndef MF_LOGGING_H
#define MF_LOGGING_H

#include "common.h"
#include "http.h"

#include <signal.h>
#include <stddef.h>

/* Verbosity levels: higher = more verbose. Runtime-changeable via admin.
 * Only messages with level <= mf_log_level are emitted. */
typedef enum {
    MF_LOG_SILENT = 0,   /* nothing at all */
    MF_LOG_ERROR  = 1,   /* errors only */
    MF_LOG_WARN   = 2,   /* warnings + errors */
    MF_LOG_INFO   = 3,   /* informational + warnings + errors */
    MF_LOG_DEBUG  = 4,   /* debug + everything */
} MfLogLevel;

/* Log output format. */
typedef enum {
    MF_LOG_FORMAT_COMMON = 0, /* common request log line */
    MF_LOG_FORMAT_JSON   = 1, /* structured JSON, one line per event */
} MfLogFormat;

/* Current process-wide log level (atomic, runtime-changeable via admin). */
extern volatile MfLogLevel mf_log_level;

/* Current process-wide log format. */
extern volatile MfLogFormat mf_log_format;

/* File descriptor for log output (stderr by default). */
extern int mf_log_fd;

/* Initialize logging: set default level/format, open log file if configured. */
void mf_log_init(MfLogLevel level, MfLogFormat format, int to_stderr);

/* Set (or clear with ""/NULL) the process log file path, opening it with
 * O_APPEND. Returns 0 on success, -1 with errno set on failure. */
int mf_log_set_file(const char *path);

/* Enable the bounded asynchronous logger after fork. Worker processes call
 * this once; log writes are then enqueued and drained by a detached thread
 * so a full pipe or slow disk never blocks the event loop. */
void mf_log_enable_async(void);

/* Reopen the configured log file if a SIGHUP request flag was set by the
 * signal handler (called from the worker/master loops). */
extern volatile sig_atomic_t mf_log_reopen_requested;
void mf_log_handle_reopen(void);

/* Best-effort wait until queued log lines are written or timeout_ms elapses. */
void mf_log_flush(int timeout_ms);

/* Format and write a log message if level >= current verbosity.
 * Each call performs a single write() of one complete line to mf_log_fd,
 * so concurrent workers cannot interleave lines (as long as each line is
 * smaller than PIPE_BUF, which is guaranteed on Linux for writes to a
 * regular file or terminal). */
void mf_log(MfLogLevel level, const char *fmt, ...)
    __attribute__((format (printf, 2, 3)));

/* Log a completed HTTP request (`common` request format by default).
 *
 * Common format:
 *   client [timestamp] "METHOD target proto" status bytes
 *          "referer" "user-agent" req_id=<req_id>
 *
 *   req_id    16-hex request identifier
 *   client    client IP address string (first field)
 *   timestamp [dd/Mon/yyyy:HH:mm:ss +/-ZZZZ] in local time (numeric UTC offset)
 *   request   "METHOD target proto" (quoted, with inner quotes escaped)
 *   status    HTTP status code
 *   bytes     response body bytes sent
 *   referer   Referer header value ("" when the header is absent)
 *   user_agent User-Agent header value ("" when the header is absent)
 *
 * There are no "-" placeholder columns. Header values are length-delimited
 * (they may point into the request buffer), escaped for log safety, and
 * bounded. When mf_log_format == MF_LOG_FORMAT_JSON, emits a single JSON
 * object with the same fields ("req_id","client","method","target",
 * "proto","status","bytes","referer","ua","latency_us","latency_ms";
 * absent values are ""). Strings are escaped to valid JSON (invalid UTF-8
 * becomes U+FFFD). latency_us/latency_ms are numeric request durations.
 */
void mf_log_request(const char *req_id, const char *client,
                    Slice method, Slice target, const char *proto,
                    int status, uint64_t bytes,
                    Slice referer, Slice user_agent,
                    unsigned site_level, unsigned site_format,
                    uint64_t latency_us);

/* Re-seed the request-ID counter for the current process. Call after fork()
 * so forked workers do not share the parent's initial counter value. */
void mf_log_reseed(void);

/* Generate a unique request ID (16 hex chars + NUL) into out (>=17 bytes).
 * Uses a per-process atomic counter seeded from time, PID and OS randomness
 * so IDs are unique across workers and restarts. Returns out. */
const char *mf_req_id(char out[17]);

/* Parse a log level name ("silent"|"error"|"warn"|"info"|"debug").
 * Returns 0 on success, -1 on unknown name. */
int mf_log_level_parse(const char *name, MfLogLevel *out);

/* Return the string name of a log level. */
const char *mf_log_level_name(MfLogLevel level);

/* Parse a log format name ("common"|"json"). */
int mf_log_format_parse(const char *name, MfLogFormat *out);

/* Return the string name of a log format. */
const char *mf_log_format_name(MfLogFormat format);

/* Current global runtime log level / format (shared by all workers when
 * the runtime control block is available). */
MfLogLevel mf_log_get_level(void);
MfLogFormat mf_log_get_format(void);

/* Change the runtime log level / format. When runtime control is enabled
 * the new value is stored in shared memory so every worker sees it
 * immediately; the value also overrides per-site config for request logs. */
void mf_log_set_runtime_level(MfLogLevel level);
void mf_log_set_runtime_format(MfLogFormat format);

#endif /* MF_LOGGING_H */
