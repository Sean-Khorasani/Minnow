#ifndef MF_URING_H
#define MF_URING_H

#include <stddef.h>
#include <stdint.h>

/* Minimal raw io_uring wrapper (no liburing dependency). Single-threaded
 * worker use: init, submit one SQE per call, reap completions. Falls back to
 * -1 if io_uring is unavailable/disabled by the kernel. */

typedef struct {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
} MfUringCqe;

typedef struct MfUring {
    int fd;
    unsigned entries;
    unsigned *sq_head, *sq_tail, *sq_mask, *sq_entries, *sq_flags, *sq_dropped;
    unsigned *sq_array;
    unsigned *cq_head, *cq_tail, *cq_mask, *cq_entries;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
    void *sq_ring;
    void *cq_ring;
    size_t sq_ring_sz;
    size_t cq_ring_sz;
    int single_mmap;
} MfUring;

int mf_uring_init(MfUring *u, unsigned entries);
void mf_uring_destroy(MfUring *u);
int mf_uring_submit_read(MfUring *u, int fd, void *buf, unsigned len,
                         uint64_t offset, uint64_t user_data);
int mf_uring_submit_write(MfUring *u, int fd, const void *buf, unsigned len,
                          uint64_t offset, uint64_t user_data);
int mf_uring_submit_splice(MfUring *u, int fd_in, uint64_t off_in,
                           int fd_out, uint64_t off_out, unsigned len,
                           uint64_t user_data);
unsigned mf_uring_reap(MfUring *u, MfUringCqe *out, unsigned max);

#endif /* MF_URING_H */
