#include "gateway.h"
#include "sha256.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- helpers ---------- */

int mf_gateway_ct_equal(const void *a, size_t alen, const void *b,
                        size_t blen) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    size_t n = alen < blen ? alen : blen, i;
    unsigned diff = (unsigned)(alen ^ blen);
    for (i = 0; i < n; i++) diff |= (unsigned)(pa[i] ^ pb[i]);
    return diff == 0;
}

const char *mf_gateway_scope_name(unsigned scope) {
    switch (scope) {
    case MF_RATE_IP: return "ip";
    case MF_RATE_API_KEY: return "api_key";
    case MF_RATE_CLIENT: return "client";
    default: return "unknown";
    }
}

static int name_ieq(const char *p, size_t n, const char *lit) {
    size_t i, ln = strlen(lit);
    if (n != ln) return 0;
    for (i = 0; i < n; i++) {
        unsigned char a = (unsigned char)p[i];
        unsigned char b = (unsigned char)lit[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
        if (a != b) return 0;
    }
    return 1;
}

/* Safe header line iterator over a complete HTTP/1 header block (request line
 * or status line first, ending in CRLFCRLF). Rejects lines without a colon
 * instead of dereferencing NULL, unlike the raw parser helper. */
typedef struct {
    const char *p;
    const char *end;
} GwHdrIter;

static int gw_hdr_iter_init(GwHdrIter *it, const char *raw, size_t raw_len) {
    const char *nl;
    if (!raw || raw_len < 4 || raw[raw_len - 4] != '\r' ||
        raw[raw_len - 3] != '\n' || raw[raw_len - 2] != '\r' ||
        raw[raw_len - 1] != '\n')
        return -1;
    nl = memchr(raw, '\n', raw_len);
    if (!nl) return -1;
    it->p = nl + 1;
    it->end = raw + raw_len - 2;
    return 0;
}

static int gw_hdr_next(GwHdrIter *it, const char **name, size_t *name_len,
                       const char **value, size_t *value_len) {
    const char *nl, *colon, *v;
    size_t vlen;
    if (it->p >= it->end) return 0;
    nl = memchr(it->p, '\n', (size_t)(it->end - it->p));
    if (!nl) return 0;
    colon = memchr(it->p, ':', (size_t)(nl - it->p));
    if (!colon) {
        it->p = it->end;
        return 0;
    }
    *name = it->p;
    *name_len = (size_t)(colon - it->p);
    v = colon + 1;
    vlen = (size_t)(nl - v);
    if (vlen && v[vlen - 1] == '\r') vlen--;
    while (vlen && (*v == ' ' || *v == '\t')) { v++; vlen--; }
    while (vlen && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) vlen--;
    *value = v;
    *value_len = vlen;
    it->p = nl + 1;
    return 1;
}

static int header_name_valid(const char *s) {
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

int mf_gateway_header_get(const char *raw, size_t raw_len, const char *name,
                          char *out, size_t cap) {
    GwHdrIter it;
    const char *nm, *val;
    size_t nl, vl;
    int found = 0, bad = 0;
    if (!name || !out || cap == 0) return -1;
    if (gw_hdr_iter_init(&it, raw, raw_len) != 0) return -1;
    while (gw_hdr_next(&it, &nm, &nl, &val, &vl)) {
        if (!name_ieq(nm, nl, name)) continue;
        found++;
        if (found > 1) { bad = 1; break; }
        if (vl + 1 > cap) { bad = 1; break; }
        if (vl) memcpy(out, val, vl);
        out[vl] = 0;
    }
    if (bad) return -1;
    return found == 1 ? 1 : 0;
}

/* ---------- API key auth ---------- */

int mf_gateway_authenticate(const Site *site, const char *raw, size_t raw_len,
                            MfGatewayResult *res) {
    char val[MF_GW_SECRET_LEN + 64];
    char auth[MF_GW_SECRET_LEN + 64];
    const char *key = NULL;
    size_t key_len = 0;
    unsigned i, matched = 0;
    int r;
    if (!site || !site->api_auth) return 0;
    if (res) { res->status = 0; res->error = NULL; res->reason = NULL; }
    if (!raw || raw_len < 4) {
        if (res) { res->status = 401; res->error = "missing_api_key";
                   res->reason = "request headers unavailable"; }
        return 1;
    }
    {
        const char *hname = site->api_key_header[0] ? site->api_key_header
                                                     : "X-API-Key";
        r = mf_gateway_header_get(raw, raw_len, hname, val, sizeof(val));
        if (r < 0) {
            if (res) { res->status = 401; res->error = "invalid_api_key";
                       res->reason = "duplicate or oversized API key header"; }
            return 1;
        }
        if (r == 1) {
            key = val;
            key_len = strlen(val);
        } else {
            r = mf_gateway_header_get(raw, raw_len, "Authorization", auth,
                                      sizeof(auth));
            if (r < 0) {
                if (res) { res->status = 401; res->error = "invalid_api_key";
                           res->reason = "duplicate Authorization header"; }
                return 1;
            }
            if (r == 1) {
                if (strncasecmp(auth, "Bearer ", 7) == 0) {
                    key = auth + 7;
                    key_len = strlen(key);
                } else if (strncasecmp(auth, "ApiKey ", 7) == 0) {
                    key = auth + 7;
                    key_len = strlen(key);
                }
            }
        }
    }
    if (!key || key_len == 0) {
        if (res) { res->status = 401; res->error = "missing_api_key";
                   res->reason = "no API key presented"; }
        return 1;
    }
    for (i = 0; i < site->api_key_count; i++) {
        const MfApiKey *k = &site->api_keys[i];
        size_t sl = strlen(k->secret);
        if (mf_gateway_ct_equal(key, key_len, k->secret, sl)) {
            matched = 1;
            if (res)
                snprintf(res->api_key_id, sizeof(res->api_key_id), "%s", k->id);
        }
    }
    if (!matched) {
        if (res) { res->status = 401; res->error = "invalid_api_key";
                   res->reason = "API key not recognised"; }
        return 1;
    }
    return 0;
}

/* ---------- rate limiting ---------- */

void mf_gateway_init(MfGateway *gw) {
    if (gw) memset(gw, 0, sizeof(*gw));
}

static int rate_key_for(unsigned scope, const char *client_ip,
                        const char *api_key_id, char *out, size_t cap) {
    const char *ip = (client_ip && client_ip[0]) ? client_ip : "unknown";
    const char *kid = (api_key_id && api_key_id[0]) ? api_key_id : "";
    int n;
    if (scope == MF_RATE_IP)
        n = snprintf(out, cap, "ip:%s", ip);
    else if (scope == MF_RATE_API_KEY) {
        if (kid[0]) n = snprintf(out, cap, "key:%s", kid);
        else n = snprintf(out, cap, "ip:%s", ip);
    } else
        n = snprintf(out, cap, "client:%s:%s", ip, kid[0] ? kid : "-");
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int mf_gateway_rate_limit(MfGateway *gw, const Site *site,
                          unsigned site_index, const char *client_ip,
                          const char *api_key_id, uint64_t now_ms,
                          MfGatewayResult *res) {
    unsigned r;
    if (!gw || !site || site->rate_limit_count == 0) return 0;
    for (r = 0; r < site->rate_limit_count; r++) {
        const MfRateLimitRule *rule = &site->rate_limits[r];
        char keybuf[192];
        MfGwRateEntry *e = NULL;
        uint64_t cap_milli, elapsed, add;
        unsigned i;
        if (rule->limit == 0 || rule->window == 0) continue;
        if (rate_key_for(rule->scope, client_ip, api_key_id, keybuf,
                         sizeof(keybuf)) != 0) {
            if (res) { res->status = 500; res->error = "rate_key_too_long";
                       res->reason = "rate limit identity is too long"; }
            return 1;
        }
        for (i = 0; i < MF_GW_RATE_ENTRIES; i++) {
            MfGwRateEntry *cand = &gw->entries[i];
            if (cand->used && cand->site == site_index &&
                cand->scope == rule->scope &&
                strcmp(cand->key, keybuf) == 0) {
                e = cand;
                break;
            }
        }
        if (!e) {
            for (i = 0; i < MF_GW_RATE_ENTRIES; i++) {
                if (!gw->entries[i].used) { e = &gw->entries[i]; break; }
            }
            if (!e) {
                uint64_t oldest = UINT64_MAX;
                for (i = 0; i < MF_GW_RATE_ENTRIES; i++) {
                    if (gw->entries[i].last_ms < oldest) {
                        oldest = gw->entries[i].last_ms;
                        e = &gw->entries[i];
                    }
                }
            }
            e->used = 1;
            e->site = site_index;
            e->scope = rule->scope;
            snprintf(e->key, sizeof(e->key), "%s", keybuf);
            e->tokens_milli = (uint64_t)rule->limit * 1000u;
            e->last_ms = now_ms;
        }
        cap_milli = (uint64_t)rule->limit * 1000u;
        if (e->tokens_milli > cap_milli) e->tokens_milli = cap_milli;
        elapsed = now_ms >= e->last_ms ? now_ms - e->last_ms : 0;
        if (elapsed > (uint64_t)rule->window * 1000u)
            elapsed = (uint64_t)rule->window * 1000u;
        add = elapsed * (uint64_t)rule->limit / (uint64_t)rule->window;
        if (add > 0) {
            if (e->tokens_milli >= cap_milli ||
                add >= cap_milli - e->tokens_milli)
                e->tokens_milli = cap_milli;
            else
                e->tokens_milli += add;
            e->last_ms = now_ms;
        }
        if (e->tokens_milli >= 1000u) {
            e->tokens_milli -= 1000u;
            if (res) {
                res->limit = rule->limit;
                res->remaining = (unsigned)(e->tokens_milli / 1000u);
            }
            continue;
        }
        {
            uint64_t deficit = 1000u - e->tokens_milli;
            uint64_t need_ms = (deficit * (uint64_t)rule->window +
                                rule->limit - 1) / rule->limit;
            unsigned retry = (unsigned)((need_ms + 999u) / 1000u);
            if (retry == 0) retry = 1;
            if (res) {
                res->status = 429;
                res->error = "rate_limited";
                res->reason = mf_gateway_scope_name(rule->scope);
                res->retry_after = retry;
                res->limit = rule->limit;
                res->remaining = 0;
            }
            return 1;
        }
    }
    return 0;
}

/* ---------- request signing ---------- */

int mf_gateway_canonical(const char *method, size_t method_len,
                         const char *target, size_t target_len,
                         const char *timestamp, size_t timestamp_len,
                         const char *body, size_t body_len,
                         const char *key_id, size_t key_id_len,
                         char *out, size_t out_cap) {
    unsigned char digest[32];
    char hex[65];
    size_t need, off = 0;
    if (!out || !out_cap) return -1;
    sha256_buf(body ? body : "", body_len, digest);
    sha256_hex(digest, sizeof(digest), hex);
    need = method_len + target_len + timestamp_len + strlen(hex) +
           key_id_len + 4 + 1;
    if (need > out_cap) return -1;
#define APPEND(ptr_, len_) do { \
        if ((len_)) memcpy(out + off, (ptr_), (len_)); \
        off += (len_); \
    } while (0)
    APPEND(method, method_len);
    out[off++] = '\n';
    APPEND(target, target_len);
    out[off++] = '\n';
    APPEND(timestamp, timestamp_len);
    out[off++] = '\n';
    APPEND(hex, 64);
    out[off++] = '\n';
    APPEND(key_id, key_id_len);
    out[off] = 0;
#undef APPEND
    return (int)off;
}

static int parse_timestamp(const char *s, uint64_t *out) {
    uint64_t v = 0;
    size_t i, n = strlen(s);
    if (n == 0 || n > 20) return -1;
    for (i = 0; i < n; i++) {
        unsigned d;
        if (s[i] < '0' || s[i] > '9') return -1;
        d = (unsigned)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10) return -1;
        v = v * 10 + d;
    }
    *out = v;
    return 0;
}

#define GATEWAY_REPLAY_NONE ((size_t)-1)
static int gateway_replay_check(MfGateway *gw, const uint8_t fp[32],
                                uint64_t now_ms, uint64_t ttl_ms) {
    uint32_t i, slot;
    size_t free_i = GATEWAY_REPLAY_NONE;
    if (!gw || !fp || ttl_ms == 0) return -1;
    /* Check every entry first so an expired/reused slot earlier in the
     * table can never hide a still-valid duplicate. */
    for (i = 0; i < MF_GW_REPLAY_ENTRIES; i++) {
        MfGwReplayEntry *e = &gw->replay[i];
        if (!e->used || e->expires_ms <= now_ms) {
            if (free_i == GATEWAY_REPLAY_NONE) free_i = i;
            continue;
        }
        if (memcmp(e->hash, fp, 32) == 0) return 1;
    }
    if (free_i != GATEWAY_REPLAY_NONE) {
        slot = (uint32_t)free_i;
    } else {
        /* Table full of unexpired fingerprints: evict the oldest insertion
         * in FIFO order so sustained signed traffic never fails closed. */
        slot = gw->replay_cursor % MF_GW_REPLAY_ENTRIES;
        gw->replay_cursor = (slot + 1) % MF_GW_REPLAY_ENTRIES;
    }
    {
        MfGwReplayEntry *e = &gw->replay[slot];
        memcpy(e->hash, fp, 32);
        e->expires_ms = now_ms + ttl_ms;
        e->used = 1;
    }
    return 0;
}

int mf_gateway_check_signature(MfGateway *gw, const Site *site,
                               const char *raw, size_t raw_len,
                               const char *method, size_t method_len,
                               const char *target, size_t target_len,
                               const char *body, size_t body_len,
                               uint64_t now_sec, MfGatewayResult *res) {
    char keyid[MF_GW_NAME_LEN], ts[32], sig[160];
    char stack_canon[512];
    size_t keyid_len = 0, ts_len = 0, sig_len = 0;
    int have_keyid = 0, have_ts = 0, have_sig = 0;
    int bad_keyid = 0, bad_ts = 0, bad_sig = 0;
    GwHdrIter it;
    unsigned char provided[32], mac[32];
    size_t sig_bytes = 0;
    uint64_t tsval;
    const MfSigningKey *key = NULL;
    unsigned i;
    char *canon_heap = NULL;
    char *canon;
    int clen;
    if (!site || !site->request_signing) return 0;
    if (res) { res->status = 0; res->error = NULL; res->reason = NULL; }
    if (!raw || raw_len < 4) {
        if (res) { res->status = 401; res->error = "missing_signature";
                   res->reason = "request headers unavailable"; }
        return 1;
    }
    /* Extract all three signature headers in one header-block pass. */
    if (gw_hdr_iter_init(&it, raw, raw_len) != 0) {
        bad_keyid = 1;
    } else {
        const char *nm, *val;
        size_t nl, vl;
        while (gw_hdr_next(&it, &nm, &nl, &val, &vl)) {
            if (name_ieq(nm, nl, "X-MF-Key-Id")) {
                have_keyid++;
                if (have_keyid > 1 || vl + 1 > sizeof(keyid)) bad_keyid = 1;
                else {
                    memcpy(keyid, val, vl);
                    keyid[vl] = 0;
                    keyid_len = vl;
                }
            } else if (name_ieq(nm, nl, "X-MF-Timestamp")) {
                have_ts++;
                if (have_ts > 1 || vl + 1 > sizeof(ts)) bad_ts = 1;
                else {
                    memcpy(ts, val, vl);
                    ts[vl] = 0;
                    ts_len = vl;
                }
            } else if (name_ieq(nm, nl, "X-MF-Signature")) {
                have_sig++;
                if (have_sig > 1 || vl + 1 > sizeof(sig)) bad_sig = 1;
                else {
                    memcpy(sig, val, vl);
                    sig[vl] = 0;
                    sig_len = vl;
                }
            }
        }
    }
    if (bad_keyid || !have_keyid) {
        if (res) { res->status = 401; res->error = "missing_signature";
                   res->reason = bad_keyid ? "duplicate key-id header"
                                           : "missing X-MF-Key-Id"; }
        return 1;
    }
    if (bad_ts || !have_ts) {
        if (res) { res->status = 401; res->error = "missing_signature";
                   res->reason = bad_ts ? "duplicate timestamp header"
                                        : "missing X-MF-Timestamp"; }
        return 1;
    }
    if (bad_sig || !have_sig) {
        if (res) { res->status = 401; res->error = "missing_signature";
                   res->reason = bad_sig ? "duplicate signature header"
                                         : "missing X-MF-Signature"; }
        return 1;
    }
    if (sig_len < 4 || strncmp(sig, "v1=", 3) != 0 ||
        sha256_hex_decode(sig + 3, sig_len - 3, provided,
                          sizeof(provided), &sig_bytes) != 0 ||
        sig_bytes != 32) {
        if (res) { res->status = 401; res->error = "invalid_signature";
                   res->reason = "malformed v1 signature"; }
        return 1;
    }
    for (i = 0; i < site->signing_key_count; i++) {
        if (strcmp(site->signing_keys[i].id, keyid) == 0) {
            key = &site->signing_keys[i];
            break;
        }
    }
    if (!key) {
        if (res) { res->status = 401; res->error = "unknown_signing_key";
                   res->reason = "signing key id not configured"; }
        return 1;
    }
    if (parse_timestamp(ts, &tsval) != 0) {
        if (res) { res->status = 401; res->error = "stale_timestamp";
                   res->reason = "malformed timestamp"; }
        return 1;
    }
    {
        unsigned skew = site->signing_max_skew ? site->signing_max_skew : 300u;
        uint64_t diff = tsval > now_sec ? tsval - now_sec : now_sec - tsval;
        if (diff > (uint64_t)skew) {
            if (res) { res->status = 401; res->error = "stale_timestamp";
                       res->reason = "timestamp outside allowed skew"; }
            return 1;
        }
    }
    {
        size_t need = method_len + target_len + ts_len + 64 + keyid_len
                      + 4 + 1;
        if (need <= sizeof(stack_canon)) {
            canon = stack_canon;
        } else {
            canon_heap = malloc(need);
            canon = canon_heap;
        }
        if (!canon) {
            if (res) { res->status = 500; res->error = "internal_error";
                       res->reason = "out of memory"; }
            return 1;
        }
        clen = mf_gateway_canonical(method, method_len, target, target_len,
                                    ts, ts_len, body, body_len, keyid,
                                    keyid_len, canon, need);
        if (clen < 0) {
            free(canon_heap);
            if (res) { res->status = 401; res->error = "invalid_signature";
                       res->reason = "canonical string too long"; }
            return 1;
        }
    }
    hmac_sha256(key->secret, strlen(key->secret), canon, (size_t)clen, mac);
    free(canon_heap);
    if (!mf_gateway_ct_equal(provided, sizeof(provided), mac, sizeof(mac))) {
        if (res) { res->status = 401; res->error = "invalid_signature";
                   res->reason = "HMAC mismatch"; }
        return 1;
    }
    {
        unsigned skew = site->signing_max_skew ? site->signing_max_skew : 300u;
        Sha256 sh;
        unsigned char fp[32];
        int rr;
        sha256_init(&sh);
        sha256_update(&sh, keyid, keyid_len);
        sha256_update(&sh, "\n", 1);
        sha256_update(&sh, ts, ts_len);
        sha256_update(&sh, "\n", 1);
        sha256_update(&sh, mac, sizeof(mac));
        sha256_final(&sh, fp);
        rr = gateway_replay_check(gw, fp, now_sec * 1000ull,
                                  ((uint64_t)skew * 2u + 1u) * 1000ull);
        if (rr != 0) {
            if (res) {
                res->status = rr > 0 ? 401 : 503;
                res->error = rr > 0 ? "replay_detected" : "replay_cache_full";
                res->reason = rr > 0 ? "signature already used within skew window"
                                     : "replay cache unavailable";
            }
            return 1;
        }
    }
    if (res) snprintf(res->signer_id, sizeof(res->signer_id), "%s", keyid);
    return 0;
}

/* ---------- request/response transforms ---------- */

int mf_gateway_has_request_transform(const Site *site) {
    return site && (site->req_header_set_count ||
                    site->req_header_remove_count);
}

int mf_gateway_has_response_transform(const Site *site) {
    return site && (site->resp_header_set_count ||
                    site->resp_header_remove_count ||
                    site->resp_body_replace_count);
}

static int append_checked(Buffer *out, const char *data, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)data[i];
        if (c == '\r' || c == '\n' || c == 0) return -1;
    }
    return buffer_append(out, data, len);
}

static int is_ident_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

static int expand_vars_buf(const char *tmpl, const MfGatewayVars *vars,
                           char *out, size_t cap, size_t *out_len) {
    size_t i = 0, o = 0, n = strlen(tmpl);
    if (!out || cap == 0) return -1;
    while (i < n) {
        if (tmpl[i] != '$') {
            size_t start = i, k;
            while (i < n && tmpl[i] != '$') i++;
            for (k = start; k < i; k++) {
                unsigned char ch = (unsigned char)tmpl[k];
                if (ch == '\r' || ch == '\n' || ch == 0) return -1;
            }
            if (o + (i - start) + 1 > cap) return -1;
            memcpy(out + o, tmpl + start, i - start);
            o += i - start;
            continue;
        }
        {
            size_t start = i + 1, end;
            int brace = 0;
            const char *val = NULL;
            size_t val_len = 0, name_len, k;
            if (start < n && tmpl[start] == '{') { brace = 1; start++; }
            end = start;
            while (end < n && is_ident_char((unsigned char)tmpl[end])) end++;
            if (brace) {
                if (end >= n || tmpl[end] != '}') {
                    if (o + 2 > cap) return -1;
                    out[o++] = '$';
                    i++;
                    continue;
                }
            }
            name_len = end - start;
            if (name_len == 10 && strncmp(tmpl + start, "api_key_id", 10) == 0) {
                val = vars && vars->api_key_id ? vars->api_key_id : "";
                val_len = strlen(val);
            } else if (name_len == 9 &&
                       strncmp(tmpl + start, "client_ip", 9) == 0) {
                val = vars && vars->client_ip ? vars->client_ip : "";
                val_len = strlen(val);
            } else if (name_len == 10 &&
                       strncmp(tmpl + start, "request_id", 10) == 0) {
                val = vars && vars->request_id ? vars->request_id : "";
                val_len = strlen(val);
            } else if (name_len == 6 &&
                       strncmp(tmpl + start, "method", 6) == 0) {
                val = vars && vars->method ? vars->method : "";
                val_len = vars && vars->method ? vars->method_len : 0;
            } else if (name_len == 4 &&
                       strncmp(tmpl + start, "path", 4) == 0) {
                val = vars && vars->path ? vars->path : "";
                val_len = vars && vars->path ? vars->path_len : 0;
            }
            if (val) {
                for (k = 0; k < val_len; k++) {
                    unsigned char ch = (unsigned char)val[k];
                    if (ch == '\r' || ch == '\n' || ch == 0) return -1;
                }
                if (o + val_len + 1 > cap) return -1;
                if (val_len) memcpy(out + o, val, val_len);
                o += val_len;
                i = brace ? end + 1 : end;
            } else {
                if (o + 2 > cap) return -1;
                out[o++] = '$';
                i++;
            }
        }
    }
    out[o] = 0;
    if (out_len) *out_len = o;
    return 0;
}

int mf_gateway_build_request_headers(const Site *site, const char *raw,
                                     size_t raw_len,
                                     const MfGatewayVars *vars, Buffer *out) {
    GwHdrIter it;
    const char *nm, *val, *first_nl;
    size_t nl, vl, line_len;
    unsigned i;
    if (!site || !raw || !out) return -1;
    out->len = 0;
    if (out->data) out->data[0] = 0;
    if (!mf_gateway_has_request_transform(site)) return 0;
    if (gw_hdr_iter_init(&it, raw, raw_len) != 0) return -1;
    first_nl = memchr(raw, '\n', raw_len);
    if (!first_nl) return -1;
    line_len = (size_t)(first_nl - raw) + 1;
    if (buffer_append(out, raw, line_len)) return -1;
    while (gw_hdr_next(&it, &nm, &nl, &val, &vl)) {
        int drop = 0;
        for (i = 0; i < site->req_header_remove_count; i++)
            if (name_ieq(nm, nl, site->req_header_remove[i])) drop = 1;
        for (i = 0; i < site->req_header_set_count; i++)
            if (name_ieq(nm, nl, site->req_header_set[i].name)) drop = 1;
        if (drop) continue;
        if (append_checked(out, nm, nl) ||
            buffer_puts(out, ": ") ||
            append_checked(out, val, vl) ||
            buffer_puts(out, "\r\n"))
            return -1;
    }
    for (i = 0; i < site->req_header_set_count; i++) {
        const MfHeaderRule *hr = &site->req_header_set[i];
        char expanded[2048];
        size_t elen = 0;
        if (!header_name_valid(hr->name) ||
            expand_vars_buf(hr->value, vars, expanded, sizeof(expanded),
                            &elen))
            return -1;
        if (buffer_append(out, hr->name, strlen(hr->name)) ||
            buffer_puts(out, ": ") ||
            append_checked(out, expanded, elen) ||
            buffer_puts(out, "\r\n"))
            return -1;
    }
    if (buffer_puts(out, "\r\n")) return -1;
    if (out->len > 131072) return -1;
    return 0;
}

static int body_replace_all(const char *body, size_t body_len,
                            const Site *site, Buffer *out) {
    Buffer cur = {0};
    unsigned r;
    if (body_len && buffer_append(&cur, body, body_len)) return -1;
    for (r = 0; r < site->resp_body_replace_count; r++) {
        const MfBodyRule *br = &site->resp_body_replace[r];
        size_t mlen = strlen(br->match), rlen = strlen(br->replace);
        const char *p, *end, *hit;
        Buffer next = {0};
        if (mlen == 0) continue;
        p = cur.data ? cur.data : "";
        end = p + cur.len;
        while (p < end) {
            const char *q = p;
            hit = NULL;
            while (q + mlen <= end) {
                if (memcmp(q, br->match, mlen) == 0) { hit = q; break; }
                q++;
            }
            if (!hit) {
                if (buffer_append(&next, p, (size_t)(end - p))) {
                    buffer_free(&cur); buffer_free(&next); return -1;
                }
                break;
            }
            if (hit > p && buffer_append(&next, p, (size_t)(hit - p))) {
                buffer_free(&cur); buffer_free(&next); return -1;
            }
            if (rlen && buffer_append(&next, br->replace, rlen)) {
                buffer_free(&cur); buffer_free(&next); return -1;
            }
            if (next.len > 32u * 1024u * 1024u) {
                buffer_free(&cur); buffer_free(&next); return -1;
            }
            p = hit + mlen;
        }
        buffer_free(&cur);
        cur = next;
    }
    *out = cur;
    return 0;
}

/* Small stack-first output buffer for header transformations: avoids a
 * malloc/free per proxied request and keeps the original response allocation
 * reusable in place. */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int heap;
} SmallOut;

static int sout_reserve(SmallOut *o, size_t need) {
    size_t ncap;
    char *nd;
    if (need + 1 <= o->cap) return 0;
    ncap = o->heap ? o->cap : 0;
    if (ncap < 1024) ncap = 1024;
    while (ncap < need + 1) {
        if (ncap > SIZE_MAX / 2) { ncap = need + 1; break; }
        ncap *= 2;
    }
    nd = o->heap ? realloc(o->data, ncap) : malloc(ncap);
    if (!nd) return -1;
    if (!o->heap && o->len) memcpy(nd, o->data, o->len);
    o->data = nd;
    o->cap = ncap;
    o->heap = 1;
    return 0;
}

static int sout_raw(SmallOut *o, const char *p, size_t n) {
    if (n > SIZE_MAX - o->len - 1) return -1;
    if (sout_reserve(o, o->len + n)) return -1;
    if (n) memcpy(o->data + o->len, p, n);
    o->len += n;
    o->data[o->len] = 0;
    return 0;
}

static int sout_checked(SmallOut *o, const char *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)p[i];
        if (ch == '\r' || ch == '\n' || ch == 0) return -1;
    }
    return sout_raw(o, p, n);
}

int mf_gateway_filter_response(const Site *site, Buffer *resp,
                               const MfGatewayVars *vars) {
    GwHdrIter it;
    const char *nm, *val, *base, *first_nl, *sep = NULL;
    size_t nl, vl, n, slen, hdr_end, body_len;
    int have_cl = 0, have_te = 0, body_changed = 0, body_modified = 0;
    int changed = 0;
    Buffer body = {0};
    char hstack[1024];
    SmallOut ho;
    unsigned i;
    if (!site || !resp || !resp->data) return 0;
    if (!mf_gateway_has_response_transform(site)) return 0;
    n = resp->len;
    if (n < 17) return 0;
    base = resp->data;
    if (memcmp(base, "HTTP/1.", 7) != 0) return 0;
    for (size_t k = 0; k + 3 < n; k++) {
        if (base[k] == '\r' && base[k + 1] == '\n' &&
            base[k + 2] == '\r' && base[k + 3] == '\n') {
            sep = base + k;
            break;
        }
    }
    if (!sep) return 0;
    first_nl = memchr(base, '\n', n);
    if (!first_nl || first_nl > sep) return 0;
    slen = (size_t)(first_nl - base) + 1;
    hdr_end = (size_t)(sep - base) + 4;
    body_len = n - hdr_end;
    /* Fast path for the common header-set-only case: append new headers
     * just before the final CRLF when none of them already exists. */
    if (site->resp_header_set_count && !site->resp_header_remove_count &&
        !site->resp_body_replace_count) {
        char addbuf[2048];
        size_t addlen = 0;
        int conflict = 0;
        unsigned si;
        if (gw_hdr_iter_init(&it, base, hdr_end) == 0) {
            while (gw_hdr_next(&it, &nm, &nl, &val, &vl)) {
                for (si = 0; si < site->resp_header_set_count; si++)
                    if (name_ieq(nm, nl, site->resp_header_set[si].name))
                        conflict = 1;
            }
        }
        if (!conflict) {
            for (si = 0; si < site->resp_header_set_count; si++) {
                const MfHeaderRule *hr = &site->resp_header_set[si];
                char expanded[2048];
                size_t elen = 0, need;
                int n2;
                if (!header_name_valid(hr->name) ||
                    expand_vars_buf(hr->value, vars, expanded,
                                    sizeof(expanded), &elen)) {
                    conflict = 1;
                    break;
                }
                need = strlen(hr->name) + 2 + elen + 2;
                if (addlen + need >= sizeof(addbuf)) { conflict = 1; break; }
                n2 = snprintf(addbuf + addlen, sizeof(addbuf) - addlen,
                              "%s: %s\r\n", hr->name, expanded);
                if (n2 <= 0 || (size_t)n2 >= sizeof(addbuf) - addlen) {
                    conflict = 1;
                    break;
                }
                addlen += (size_t)n2;
            }
            if (!conflict && addlen) {
                size_t insert = (size_t)(sep - base) + 2;
                if (buffer_reserve(resp, addlen)) return -1;
                memmove(resp->data + insert + addlen, resp->data + insert,
                        n - insert);
                memcpy(resp->data + insert, addbuf, addlen);
                resp->len = n + addlen;
                resp->data[resp->len] = 0;
                return 1;
            }
        }
    }
    if (gw_hdr_iter_init(&it, base, hdr_end) != 0) return 0;
    while (gw_hdr_next(&it, &nm, &nl, &val, &vl)) {
        if (name_ieq(nm, nl, "content-length")) have_cl++;
        if (name_ieq(nm, nl, "transfer-encoding")) have_te = 1;
    }
    if (site->resp_body_replace_count && have_cl == 1 && !have_te &&
        body_len > 0) {
        if (body_replace_all(base + hdr_end, body_len, site, &body) != 0) {
            buffer_free(&body);
            return -1;
        }
        if (body.len != body_len) {
            body_changed = 1;
            body_modified = 1;
        } else if (body_len &&
                   memcmp(body.data ? body.data : "", base + hdr_end,
                          body_len) != 0) {
            body_modified = 1;
        }
        if (!body_modified) buffer_free(&body);
    }
    ho.data = hstack;
    ho.len = 0;
    ho.cap = sizeof(hstack);
    ho.heap = 0;
    hstack[0] = 0;
    if (sout_raw(&ho, base, slen)) goto fail;
    if (gw_hdr_iter_init(&it, base, hdr_end) != 0) goto fail;
    while (gw_hdr_next(&it, &nm, &nl, &val, &vl)) {
        int drop = 0;
        for (i = 0; i < site->resp_header_remove_count; i++)
            if (name_ieq(nm, nl, site->resp_header_remove[i])) drop = 1;
        for (i = 0; i < site->resp_header_set_count; i++)
            if (name_ieq(nm, nl, site->resp_header_set[i].name)) drop = 1;
        if (body_changed && name_ieq(nm, nl, "content-length")) drop = 1;
        if (drop) { changed = 1; continue; }
        if (sout_checked(&ho, nm, nl) || sout_raw(&ho, ": ", 2) ||
            sout_checked(&ho, val, vl) || sout_raw(&ho, "\r\n", 2))
            goto fail;
    }
    if (body_changed) {
        char clbuf[64];
        int cln = snprintf(clbuf, sizeof(clbuf), "Content-Length: %zu\r\n",
                           body.len);
        if (cln <= 0 || sout_raw(&ho, clbuf, (size_t)cln)) goto fail;
        changed = 1;
    }
    for (i = 0; i < site->resp_header_set_count; i++) {
        const MfHeaderRule *hr = &site->resp_header_set[i];
        char expanded[2048];
        size_t elen = 0;
        if (!header_name_valid(hr->name) ||
            expand_vars_buf(hr->value, vars, expanded, sizeof(expanded),
                            &elen) ||
            sout_checked(&ho, hr->name, strlen(hr->name)) ||
            sout_raw(&ho, ": ", 2) ||
            sout_checked(&ho, expanded, elen) ||
            sout_raw(&ho, "\r\n", 2))
            goto fail;
        changed = 1;
    }
    if (sout_raw(&ho, "\r\n", 2)) goto fail;
    if (!changed && !body_modified) {
        if (ho.heap) free(ho.data);
        buffer_free(&body);
        return 0;
    }
    {
        const char *bptr;
        size_t blen = body_modified ? body.len : body_len;
        size_t total = ho.len + blen;
        if (total > resp->len) {
            if (buffer_reserve(resp, total - resp->len)) goto fail;
        }
        /* resp->data may have moved during buffer_reserve; derive the body
         * source from the new buffer, not the pre-reserve base pointer. */
        bptr = body_modified ? (body.data ? body.data : "")
                             : (resp->data + hdr_end);
        if (blen) memmove(resp->data + ho.len, bptr, blen);
        memcpy(resp->data, ho.data, ho.len);
        resp->len = total;
        resp->data[total] = 0;
    }
    if (ho.heap) free(ho.data);
    buffer_free(&body);
    return 1;
fail:
    if (ho.heap) free(ho.data);
    buffer_free(&body);
    return -1;
}
