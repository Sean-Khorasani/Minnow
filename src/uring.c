#define _GNU_SOURCE
#include "uring.h"

#include <errno.h>
#include <linux/io_uring.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int uring_enter(MfUring *u, unsigned to_submit) {
    int ret;
    do {
        ret = (int)syscall(__NR_io_uring_enter, u->fd, to_submit, 0, 0,
                           NULL, 0);
    } while (ret < 0 && errno == EINTR);
    return ret < 0 ? -1 : ret;
}

int mf_uring_init(MfUring *u, unsigned entries) {
    struct io_uring_params p;
    size_t sq_sz, cq_sz;
    if (!u || entries == 0) return -1;
    memset(u, 0, sizeof(*u));
    u->fd = -1;
    memset(&p, 0, sizeof(p));
    u->fd = (int)syscall(__NR_io_uring_setup, entries, &p);
    if (u->fd < 0) return -1;
    u->entries = p.sq_entries;
    sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    u->single_mmap = (p.features & IORING_FEAT_SINGLE_MMAP) != 0;
    if (u->single_mmap || sq_sz >= cq_sz) {
        u->sq_ring = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, u->fd,
                          IORING_OFF_SQ_RING);
        if (u->sq_ring == MAP_FAILED) goto fail;
        u->sq_ring_sz = sq_sz;
        if (u->single_mmap) {
            u->cq_ring = u->sq_ring;
            u->cq_ring_sz = sq_sz;
        } else {
            u->cq_ring = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_POPULATE, u->fd,
                              IORING_OFF_CQ_RING);
            if (u->cq_ring == MAP_FAILED) goto fail;
            u->cq_ring_sz = cq_sz;
        }
    } else {
        u->sq_ring = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, u->fd,
                          IORING_OFF_SQ_RING);
        if (u->sq_ring == MAP_FAILED) goto fail;
        u->sq_ring_sz = sq_sz;
        u->cq_ring = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, u->fd,
                          IORING_OFF_CQ_RING);
        if (u->cq_ring == MAP_FAILED) goto fail;
        u->cq_ring_sz = cq_sz;
    }
    u->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe),
                   PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                   u->fd, IORING_OFF_SQES);
    if (u->sqes == MAP_FAILED) goto fail;
    u->sq_head = (unsigned *)((char *)u->sq_ring + p.sq_off.head);
    u->sq_tail = (unsigned *)((char *)u->sq_ring + p.sq_off.tail);
    u->sq_mask = (unsigned *)((char *)u->sq_ring + p.sq_off.ring_mask);
    u->sq_entries = (unsigned *)((char *)u->sq_ring + p.sq_off.ring_entries);
    u->sq_flags = (unsigned *)((char *)u->sq_ring + p.sq_off.flags);
    u->sq_dropped = (unsigned *)((char *)u->sq_ring + p.sq_off.dropped);
    u->sq_array = (unsigned *)((char *)u->sq_ring + p.sq_off.array);
    u->cq_head = (unsigned *)((char *)u->cq_ring + p.cq_off.head);
    u->cq_tail = (unsigned *)((char *)u->cq_ring + p.cq_off.tail);
    u->cq_mask = (unsigned *)((char *)u->cq_ring + p.cq_off.ring_mask);
    u->cq_entries = (unsigned *)((char *)u->cq_ring + p.cq_off.ring_entries);
    u->cqes = (struct io_uring_cqe *)((char *)u->cq_ring + p.cq_off.cqes);
    return 0;
fail:
    mf_uring_destroy(u);
    return -1;
}

void mf_uring_destroy(MfUring *u) {
    if (!u) return;
    if (u->sqes && u->sqes != MAP_FAILED)
        munmap(u->sqes, u->entries * sizeof(struct io_uring_sqe));
    if (u->sq_ring && u->sq_ring != MAP_FAILED) munmap(u->sq_ring, u->sq_ring_sz);
    if (u->cq_ring && u->cq_ring != MAP_FAILED && !u->single_mmap)
        munmap(u->cq_ring, u->cq_ring_sz);
    if (u->fd >= 0) close(u->fd);
    memset(u, 0, sizeof(*u));
    u->fd = -1;
}

static struct io_uring_sqe *uring_get_sqe(MfUring *u) {
    unsigned tail, head, idx;
    if (!u || u->fd < 0) return NULL;
    tail = __atomic_load_n(u->sq_tail, __ATOMIC_RELAXED);
    head = __atomic_load_n(u->sq_head, __ATOMIC_ACQUIRE);
    if (tail - head >= *u->sq_entries) return NULL;
    idx = tail & *u->sq_mask;
    memset(&u->sqes[idx], 0, sizeof(u->sqes[idx]));
    return &u->sqes[idx];
}

static int uring_queue_sqe(MfUring *u, struct io_uring_sqe *sqe) {
    unsigned tail, idx;
    if (!u || !sqe) return -1;
    tail = __atomic_load_n(u->sq_tail, __ATOMIC_RELAXED);
    idx = (unsigned)(sqe - u->sqes);
    u->sq_array[tail & *u->sq_mask] = idx;
    __atomic_store_n(u->sq_tail, tail + 1, __ATOMIC_RELEASE);
    return uring_enter(u, 1) < 0 ? -1 : 0;
}

int mf_uring_submit_read(MfUring *u, int fd, void *buf, unsigned len,
                         uint64_t offset, uint64_t user_data) {
    struct io_uring_sqe *sqe = uring_get_sqe(u);
    if (!sqe || !buf || !len) return -1;
    sqe->opcode = IORING_OP_READ;
    sqe->fd = fd;
    sqe->off = offset;
    sqe->addr = (uint64_t)(uintptr_t)buf;
    sqe->len = len;
    sqe->user_data = user_data;
    return uring_queue_sqe(u, sqe);
}

int mf_uring_submit_write(MfUring *u, int fd, const void *buf, unsigned len,
                          uint64_t offset, uint64_t user_data) {
    struct io_uring_sqe *sqe = uring_get_sqe(u);
    if (!sqe || !buf || !len) return -1;
    sqe->opcode = IORING_OP_WRITE;
    sqe->fd = fd;
    sqe->off = offset;
    sqe->addr = (uint64_t)(uintptr_t)buf;
    sqe->len = len;
    sqe->user_data = user_data;
    return uring_queue_sqe(u, sqe);
}

int mf_uring_submit_splice(MfUring *u, int fd_in, uint64_t off_in,
                           int fd_out, uint64_t off_out, unsigned len,
                           uint64_t user_data) {
    struct io_uring_sqe *sqe = uring_get_sqe(u);
    if (!sqe || !len) return -1;
    sqe->opcode = IORING_OP_SPLICE;
    sqe->fd = fd_out;
    sqe->off = off_out;
    sqe->splice_fd_in = fd_in;
    sqe->splice_off_in = off_in;
    sqe->len = len;
    sqe->splice_flags = 0;
    sqe->user_data = user_data;
    return uring_queue_sqe(u, sqe);
}

unsigned mf_uring_reap(MfUring *u, MfUringCqe *out, unsigned max) {
    unsigned head, tail, n = 0;
    if (!u || u->fd < 0 || !out || max == 0) return 0;
    head = __atomic_load_n(u->cq_head, __ATOMIC_RELAXED);
    tail = __atomic_load_n(u->cq_tail, __ATOMIC_ACQUIRE);
    while (head != tail && n < max) {
        struct io_uring_cqe *cqe = &u->cqes[head & *u->cq_mask];
        out[n].user_data = cqe->user_data;
        out[n].res = cqe->res;
        out[n].flags = cqe->flags;
        n++;
        head++;
    }
    if (n)
        __atomic_store_n(u->cq_head, head, __ATOMIC_RELEASE);
    return n;
}
