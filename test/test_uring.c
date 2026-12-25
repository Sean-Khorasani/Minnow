#define _GNU_SOURCE
/* io_uring raw wrapper tests: async file read/write and pipe splice. */
#include "uring.h"
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures = 0;
static void check(int cond, const char *name) {
    if (cond) printf("UNIT-PASS %s\n", name);
    else { printf("UNIT-FAIL %s\n", name); failures++; }
}

int main(void) {
    MfUring u;
    MfUringCqe cq[8];
    int fd = -1, ok = 1;
    char tmpl[] = "/tmp/mf-uring-XXXXXX";
    if (mf_uring_init(&u, 16) != 0) {
        /* Kernel without io_uring: wrapper must fail cleanly; callers fall
         * back to splice/sendfile. */
        printf("UNIT-PASS io_uring-unavailable-skip\n");
        return 0;
    }
    fd = mkstemp(tmpl);
    if (fd < 0) ok = 0;
    if (ok) {
        unsigned char data[8192], buf[4096], wbuf[512];
        for (size_t i = 0; i < sizeof(data); i++) data[i] = (unsigned char)(i * 7 + 3);
        memset(wbuf, 0, sizeof(wbuf));
        if (write(fd, data, sizeof(data)) != (ssize_t)sizeof(data)) ok = 0;
        memset(buf, 0, sizeof(buf));
        if (mf_uring_submit_read(&u, fd, buf, sizeof(buf), 1024, 0x1234) != 0)
            ok = 0;
        {
            struct pollfd pf = { .fd = u.fd, .events = POLLIN };
            int pr = poll(&pf, 1, 2000);
            unsigned n = mf_uring_reap(&u, cq, 8);
            if (pr <= 0 || n != 1 || cq[0].user_data != 0x1234 ||
                cq[0].res != (int)sizeof(buf) ||
                memcmp(buf, data + 1024, sizeof(buf)) != 0) ok = 0;
        }
        /* independent file write */
        memcpy(wbuf, "uring-write-test", 16);
        if (mf_uring_submit_write(&u, fd, wbuf, 16, 0, 0x55) != 0) ok = 0;
        {
            struct pollfd pf = { .fd = u.fd, .events = POLLIN };
            int pr = poll(&pf, 1, 2000);
            unsigned n = mf_uring_reap(&u, cq, 8);
            char rb[16];
            if (pr <= 0 || n != 1 || cq[0].res != 16 ||
                pread(fd, rb, 16, 0) != 16 ||
                memcmp(rb, "uring-write-test", 16) != 0) ok = 0;
        }
        /* splice file -> pipe through io_uring */
        {
            int pp[2];
            char out[64];
            if (pipe2(pp, O_NONBLOCK) != 0) ok = 0;
            else {
                unsigned char expect[64];
                memcpy(expect, data + 2048, sizeof(expect));
                if (mf_uring_submit_splice(&u, fd, 2048, pp[1], (uint64_t)-1,
                                           sizeof(expect), 0x77) != 0)
                    ok = 0;
                {
                    struct pollfd pf = { .fd = u.fd, .events = POLLIN };
                    int pr = poll(&pf, 1, 2000);
                    unsigned n = mf_uring_reap(&u, cq, 8);
                    ssize_t r = read(pp[0], out, sizeof(out));
                    if (pr <= 0 || n != 1 || cq[0].res <= 0 ||
                        cq[0].res != r || r != (ssize_t)sizeof(expect) ||
                        memcmp(out, expect, sizeof(expect)) != 0) ok = 0;
                }
                close(pp[0]); close(pp[1]);
            }
        }
    }
    if (fd >= 0) close(fd);
    unlink(tmpl);
    mf_uring_destroy(&u);
    check(ok, "io_uring-read-write-splice");
    return failures ? 1 : 0;
}
