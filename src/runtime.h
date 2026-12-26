#ifndef MF_RUNTIME_H
#define MF_RUNTIME_H

#include "common.h"
#include "gateway.h"
#include "http.h"
#include "util.h"

#include <stdint.h>
#include <sys/epoll.h>
#include <sys/types.h>

/* Runtime control plane.
 *
 * A shared-memory control block, created once before fork and inherited by
 * every worker, carries:
 *   - per-site state (running / paused) — pause/resume without killing the
 *     server or dropping in-flight connections (the site's cache, keep-alive
 *     buffers and WebSocket tunnels all survive a pause);
 *   - atomic per-site stats (requests, 4xx/5xx, bytes out, active conns);
 *   - a connection table (fd, client, site, state) for `conns`;
 *   - the worker PID registry used by `quit`.
 *
 * The admin control socket (config: admin_listen, default
 * /tmp/mfws-admin-<uid>.sock, mode 0600) exposes a line protocol:
 *   ping | list | status <site> | stats | conns | pause <site> |
 *   resume <site> | enable <site> | drain <site> | undrain <site> | quit
 * where <site> is a site index or a server_name. The same operations are
 * available from the CLI (`minnow list`, `minnow pause 2`, ...), which sends
 * each verb over the admin socket. */

#define MF_CTL_MAGIC 0x4d4643544c3031ULL /* "MFCTL01" */
#define MF_CTL_MAX_CONNS 4096
#define MF_CTL_MAX_WORKERS 256
#define MF_REPLAY_ENTRIES 512
#define MF_LOG_OVERRIDE_LEVEL  1u
#define MF_LOG_OVERRIDE_FORMAT 2u

typedef enum {
    MF_SITE_RUNNING = 0,
    MF_SITE_PAUSED = 1,
    MF_SITE_DRAINING = 2 /* accept new conns; new requests get 503 */
} SiteState;

/* Bounded anti-replay cache entry for QUIC 0-RTT tickets (keyed by the
 * ticket/session-id hash; entries expire after the ticket-age policy). */
typedef struct {
    volatile uint32_t used;
    uint8_t id[32];
    uint64_t seen_ms;
} MfReplayEntry;

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t site_count;
    uint32_t max_sites;
    uint64_t boot_ms;          /* CLOCK_MONOTONIC ms at creation */
    pid_t master_pid;
    uint32_t worker_count;
    pid_t workers[MF_CTL_MAX_WORKERS];
    /* Zero-downtime config reload: the config file path and a
     * generation counter. A reload sets the path (once) and bumps
     * config_gen; every worker notices the change in its loop,
     * re-reads the config file and swaps its own copy. */
    char config_path[MF_PATH_LEN];
    uint64_t config_gen;
    volatile uint32_t config_lock; /* serializes config_path/config_gen publish */
    /* Runtime logging state shared by every worker (logging.c):
     * log_level/log_format are the current global values; the bits in
     * log_override (MF_LOG_OVERRIDE_*) mark values explicitly changed via
     * the admin socket, which then override per-site config for request
     * logs. */
    volatile uint32_t log_level;
    volatile uint32_t log_format;
    volatile uint32_t log_override;
    /* Per-site control + stats. */
    struct {
        volatile uint32_t state;   /* SiteState */
        volatile uint32_t active;  /* open connections attributed here */
        volatile uint64_t requests;
        volatile uint64_t err_4xx;
        volatile uint64_t err_5xx;
        volatile uint64_t bytes_out;
    } sites[MF_MAX_SITES];
    /* Shared API-gateway rate-limit state (used when workers > 1). */
    volatile uint32_t gateway_lock;               /* protects gateway */
    uint64_t gateway_reset_gen;                  /* last reset config gen */
    MfGateway gateway;
    /* Shared 0-RTT anti-replay cache (bounded, fail-closed). */
    volatile uint32_t replay_lock;
    MfReplayEntry replay[MF_REPLAY_ENTRIES];
    /* Connection table: spinlock-protected LIFO free list of slot indices. */
    volatile uint32_t conn_free_head;             /* index, or UINT32_MAX */
    volatile uint32_t conn_lock;                  /* spinlock for free list/counters */
    volatile uint32_t conn_count;
    struct ConnRow {
        volatile uint32_t in_use;
        volatile uint32_t fd;
        volatile uint32_t site;    /* site index, UINT32_MAX = unattributed */
        volatile uint32_t state;   /* Conn state: 0 req 1 backend 2 send 3 ws */
        volatile uint64_t opened_ms;
        volatile uint64_t deadline;
        char client[48];
    } conns[MF_CTL_MAX_CONNS];
    volatile uint32_t free_list[MF_CTL_MAX_CONNS];
} MfCtl;

/* --- server side (worker processes) --- */

/* The shared control block created in main() before fork. NULL when
 * unavailable (e.g. /dev/shm missing); every helper tolerates it. */
extern MfCtl *mf_ctl;

/* Creates/opens the SHM control block (called once in main before fork).
 * The name is namespaced by config path hash so multiple instances on one
 * host never share or unlink each other's block. Returns 0, or -1 (errno) —
 * the server then runs without runtime control. */
int mf_ctl_init(void);

/* Unmaps and unlinks the instance's SHM block (master exit). */
void mf_ctl_destroy(void);

/* Sets the admin socket path used by CLI verbs (client mode). */
void mf_admin_set_path(const char *path);

/* Serializes access to the shared rate-limit table in the SHM control
 * block. No-ops when runtime control is unavailable. */
void mf_ctl_gateway_lock(void);
void mf_ctl_gateway_unlock(void);

/* Bounded 0-RTT ticket replay check-and-record. Returns 0 and records a
 * fresh ticket fingerprint (SHA-256 of the ticket/session identity), or -1
 * when the same identity is already present, the entry is stale/invalid, or
 * the cache is full (fail-closed: caller must reject early data). Uses the
 * worker-shared SHM cache when mf_ctl is available, otherwise a per-process
 * cache of the same size. */
int mf_replay_check_record(const uint8_t id[32], uint64_t now_ms,
                           uint64_t max_age_ms);

/* Publishes a config file path for zero-downtime reloads: stores the
 * path and bumps config_gen in the shared control block. */
void mf_ctl_set_config(const char *path);

/* Atomically snapshots the published reload path and returns its
 * generation counter (0 if runtime control is unavailable). */
uint64_t mf_ctl_config_snapshot(char *out, size_t cap);

/* Creates the admin listener (unix socket at path, 0600) and binds it.
 * Called once in main() before fork; workers inherit the fd. Returns the
 * fd, or -1 (errno) when unavailable. */
int mf_admin_listen(const char *path);

/* Starts the admin control thread (epoll over the inherited listener fd
 * plus one connection per admin client). Called once per process inside
 * worker_loop(), after fork. Requires mf_admin_listen() to have
 * succeeded; without it there is no admin control plane. */
void mf_admin_thread_start(void);

/* Accepts and drains pending admin connections. Called from the worker's
 * epoll loop when the admin listener fires (level-triggered). Requires
 * mf_admin_listen() to have succeeded (otherwise it is a no-op). */
void mf_admin_accept(void);

/* Registers this worker's PID in the registry (idempotent per worker). */
void mf_ctl_register_worker(MfCtl *ctl, pid_t pid);
/* Removes a worker PID (master reaps a dead worker). */
void mf_ctl_unregister_worker(MfCtl *ctl, pid_t pid);

/* Per-site state helpers. idx >= cfg.site_count is inert. */
int mf_site_state(unsigned idx);                 /* SiteState, or -1 */
void mf_site_set_state(unsigned idx, SiteState st);
const char *mf_site_state_name(SiteState st);

/* Stats: attribute one completed request to a site. */
void mf_stat_request(unsigned idx, int status, uint64_t bytes);

/* Connection table: reserve a row for an accepted connection.
 * Returns the slot index, or UINT32_MAX when the table is full. */
uint32_t mf_conn_add(uint32_t fd, unsigned site, uint64_t now);
void mf_conn_update(uint32_t slot, uint32_t state, uint64_t deadline);
void mf_conn_set_site(uint32_t slot, unsigned site);
void mf_conn_set_client(uint32_t slot, const char *client);
void mf_conn_del(uint32_t slot);

/* Resolves a "<site>" argument (index or server_name) to a site index.
 * Returns 0 on success, -1 when unknown/ambiguous. */
int mf_ctl_resolve_site(const char *arg, unsigned *out);

/* Shared server_name matcher (exact + single-label wildcard). Host must
 * be lower-cased (config names are stored lower-cased). */
int mf_name_matches(const SiteName *name, Slice host);

/* Executes one admin-socket command line; appends the reply (without the
 * trailing newline) to out. Returns 0 on success (reply written), or a
 * negative errno-style code the caller maps to a protocol error. When
 * `int arg` is nonzero, the command line may carry a second token
 * (e.g. "pause 2") which is passed through as the site argument. */
int mf_admin_command(const char *line, int argc, char **argv, Buffer *out);

/* --- client side (CLI verbs) --- */

/* Default admin socket path for the current user:
 * /tmp/mfws-admin-<uid>.sock (override: MFWS_ADMIN env). */
const char *mf_admin_socket_path(void);

/* Sends one command line to the admin socket and returns the reply in
 * *out (Buffer). Returns 0 on success, -1 on transport error
 * (errno describes it: ENOENT = no server running, etc.). */
int mf_admin_request(const char *socket_path, const char *line, Buffer *out);

#endif
