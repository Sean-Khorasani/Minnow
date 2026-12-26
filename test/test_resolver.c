/* Unit tests for cached backend hostname resolution. */
#include "resolver.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *name) {
    if (cond) printf("UNIT-PASS %s\n", name);
    else { printf("UNIT-FAIL %s\n", name); failures++; }
}

int main(void) {
    Address a, out;
    int ok = 1;
    memset(&a, 0, sizeof(a));
    a.ipv6 = 0;
    a.v4[0] = 127; a.v4[1] = 0; a.v4[2] = 0; a.v4[3] = 1;
    a.port = 4242;
    if (resolver_lookup(&a, &out) != 0 || out.port != 4242 ||
        out.is_hostname || memcmp(out.v4, a.v4, 4) != 0)
        ok = 0;
    check(ok, "resolver-literal-passthrough");

    ok = 1;
    memset(&a, 0, sizeof(a));
    a.is_hostname = 1;
    snprintf(a.host, sizeof(a.host), "localhost");
    a.port = 8080;
    if (resolver_warm(a.host, a.port, &out) != 0 ||
        out.is_hostname || out.port != 8080 || out.ipv6 ||
        out.v4[0] != 127 || out.v4[3] != 1)
        ok = 0;
    if (ok) {
        Address cached;
        if (resolver_lookup(&a, &cached) != 0 ||
            cached.is_hostname || cached.port != 8080 || cached.ipv6 ||
            memcmp(cached.v4, out.v4, 4) != 0)
            ok = 0;
    }
    check(ok, "resolver-warm-and-cached-lookup");

    ok = 1;
    memset(&out, 0, sizeof(out));
    if (resolver_warm("does-not-exist.invalid", 80, &out) == 0)
        ok = 0;
    check(ok, "resolver-invalid-host-fails");
    resolver_reset();
    if (failures) {
        fprintf(stderr, "%d resolver test(s) failed\n", failures);
        return 1;
    }
    return 0;
}
