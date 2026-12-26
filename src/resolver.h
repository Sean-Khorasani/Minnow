#ifndef MF_RESOLVER_H
#define MF_RESOLVER_H

#include "common.h"

/* Cached asynchronous backend hostname resolver.
 *
 * Literal IP and unix-socket Address values pass through unchanged. For
 * hostname backend addresses configured at startup/reload, resolver_warm()
 * performs the initial getaddrinfo() before workers start; worker event-loop
 * lookups then use the cache and refresh expired entries on a detached
 * background thread (returning the stale cached address while refreshing).
 * Cache misses in a worker fall back to a synchronous lookup so a route is
 * never silently dropped. Lookups prefer IPv4 when both families resolve. */
int resolver_lookup(const Address *configured, Address *out);
/* Blocking resolution used by config validation/startup; fills *out with the
 * resolved physical address and seeds the cache. Returns 0 or -1. */
int resolver_warm(const char *host, uint16_t port, Address *out);
/* Tests/teardown helper: stop background refresh state (optional). */
void resolver_reset(void);

#endif /* MF_RESOLVER_H */
