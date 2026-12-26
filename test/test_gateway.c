/* API gateway unit tests: SHA-256/HMAC vectors, API key auth, rate limiting,
 * request signing, request/response transforms. */
#include "gateway.h"
#include "sha256.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
static void check(int cond, const char *name) {
    if (cond) printf("UNIT-PASS %s\n", name);
    else { printf("UNIT-FAIL %s\n", name); failures++; }
}

static int hexeq(const unsigned char *d, size_t n, const char *expected) {
    char hex[129];
    if (n * 2 + 1 > sizeof(hex)) return 0;
    sha256_hex(d, n, hex);
    return strcmp(hex, expected) == 0;
}

static int test_sha256(void) {
    unsigned char d[32], mac[32];
    const char *abc = "abc";
    int ok = 1;
    sha256_buf("", 0, d);
    if (!hexeq(d, 32, "e3b0c44298fc1c149afbf4c8996fb924"
                       "27ae41e4649b934ca495991b7852b855")) ok = 0;
    sha256_buf(abc, 3, d);
    if (!hexeq(d, 32, "ba7816bf8f01cfea414140de5dae2223"
                       "b00361a396177a9cb410ff61f20015ad")) ok = 0;
    /* RFC 4231 test case 1 */
    {
        unsigned char key[20];
        memset(key, 0x0b, sizeof(key));
        hmac_sha256(key, sizeof(key), "Hi There", 8, mac);
        if (!hexeq(mac, 32, "b0344c61d8db38535ca8afceaf0bf12b"
                             "881dc200c9833da726e9376c2e32cff7")) ok = 0;
    }
    /* RFC 4231 test case 2 */
    hmac_sha256("Jefe", 4, "what do ya want for nothing?", 28, mac);
    if (!hexeq(mac, 32, "5bdcc146bf60754e6a042426089575c7"
                         "5a003f089d2739839dec58b964ec3843")) ok = 0;
    /* RFC 4231 test case 3 (key 0xaa*20, data 0xdd*50) */
    {
        unsigned char key[20], data[50];
        memset(key, 0xaa, sizeof(key));
        memset(data, 0xdd, sizeof(data));
        hmac_sha256(key, sizeof(key), data, sizeof(data), mac);
        if (!hexeq(mac, 32, "773ea91e36800e46854db8ebd09181a7"
                             "2959098b3ef8c122d9635514ced565fe")) ok = 0;
    }
    /* key longer than block size gets hashed */
    {
        unsigned char key[131];
        memset(key, 0xaa, sizeof(key));
        hmac_sha256(key, sizeof(key), "Test Using Larger Than Block-Size Key - Hash Key First", 54, mac);
        if (!hexeq(mac, 32, "60e431591ee0b67f0d8a26aacbf5b77f"
                             "8e0bc6213728c5140546040f0ee37f54")) ok = 0;
    }
    {
        unsigned char out[4];
        size_t out_len = 0;
        if (sha256_hex_decode("00ff10aB", 8, out, sizeof(out), &out_len) != 0 ||
            out_len != 4 || out[0] != 0 || out[1] != 0xff ||
            out[2] != 0x10 || out[3] != 0xab) ok = 0;
        if (sha256_hex_decode("0", 1, out, sizeof(out), &out_len) == 0) ok = 0;
        if (sha256_hex_decode("zz", 2, out, sizeof(out), &out_len) == 0) ok = 0;
    }
    return ok;
}

static void build_request(char *out, size_t cap, const char *extra) {
    snprintf(out, cap, "GET /api/v1 HTTP/1.1\r\nHost: alpha.local\r\n%s\r\n",
             extra ? extra : "");
}

static int test_auth(void) {
    Site site;
    MfGatewayResult res;
    char raw[512];
    int ok = 1;
    memset(&site, 0, sizeof(site));
    site.api_auth = 1;
    strcpy(site.api_key_header, "X-API-Key");
    strcpy(site.api_keys[0].id, "client-one");
    strcpy(site.api_keys[0].secret, "secret-one");
    strcpy(site.api_keys[1].id, "client-two");
    strcpy(site.api_keys[1].secret, "secret-two");
    site.api_key_count = 2;

    build_request(raw, sizeof(raw), NULL);
    memset(&res, 0, sizeof(res));
    if (mf_gateway_authenticate(&site, raw, strlen(raw), &res) != 1 ||
        res.status != 401 || strcmp(res.error, "missing_api_key") != 0) ok = 0;

    build_request(raw, sizeof(raw), "X-API-Key: wrong\r\n");
    memset(&res, 0, sizeof(res));
    if (mf_gateway_authenticate(&site, raw, strlen(raw), &res) != 1 ||
        res.status != 401 || strcmp(res.error, "invalid_api_key") != 0) ok = 0;

    build_request(raw, sizeof(raw), "X-API-Key: secret-two\r\n");
    memset(&res, 0, sizeof(res));
    if (mf_gateway_authenticate(&site, raw, strlen(raw), &res) != 0 ||
        strcmp(res.api_key_id, "client-two") != 0) ok = 0;

    build_request(raw, sizeof(raw), "Authorization: Bearer secret-one\r\n");
    memset(&res, 0, sizeof(res));
    if (mf_gateway_authenticate(&site, raw, strlen(raw), &res) != 0 ||
        strcmp(res.api_key_id, "client-one") != 0) ok = 0;

    build_request(raw, sizeof(raw), "Authorization: ApiKey secret-two\r\n");
    memset(&res, 0, sizeof(res));
    if (mf_gateway_authenticate(&site, raw, strlen(raw), &res) != 0 ||
        strcmp(res.api_key_id, "client-two") != 0) ok = 0;

    build_request(raw, sizeof(raw),
                  "X-API-Key: secret-one\r\nX-API-Key: secret-two\r\n");
    memset(&res, 0, sizeof(res));
    if (mf_gateway_authenticate(&site, raw, strlen(raw), &res) != 1 ||
        res.status != 401) ok = 0;

    strcpy(site.api_key_header, "X-Custom-Key");
    build_request(raw, sizeof(raw), "X-Custom-Key: secret-one\r\n");
    memset(&res, 0, sizeof(res));
    if (mf_gateway_authenticate(&site, raw, strlen(raw), &res) != 0 ||
        strcmp(res.api_key_id, "client-one") != 0) ok = 0;

    site.api_auth = 0;
    memset(&res, 0, sizeof(res));
    if (mf_gateway_authenticate(&site, raw, strlen(raw), &res) != 0) ok = 0;
    return ok;
}

static int test_rate_limit(void) {
    Site site;
    MfGateway gw;
    MfGatewayResult res;
    int ok = 1;
    memset(&site, 0, sizeof(site));
    site.rate_limit_count = 1;
    site.rate_limits[0].limit = 2;
    site.rate_limits[0].window = 60;
    site.rate_limits[0].scope = MF_RATE_IP;
    mf_gateway_init(&gw);

    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 0, &res) != 0 ||
        res.remaining != 1) ok = 0;
    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 0, &res) != 0 ||
        res.remaining != 0) ok = 0;
    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 0, &res) != 1 ||
        res.status != 429 || res.error == NULL ||
        strcmp(res.error, "rate_limited") != 0 ||
        res.retry_after != 30 || res.limit != 2) ok = 0;
    /* another IP is independent */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.2", "", 0, &res) != 0) ok = 0;
    /* refill: one token after 30s, full after 60s */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 30000, &res) != 0) ok = 0;
    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 30000, &res) != 1) ok = 0;
    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 60000, &res) != 0) ok = 0;
    /* time going backwards does not gain tokens */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 50000, &res) != 1) ok = 0;
    /* different site index isolates state */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_rate_limit(&gw, &site, 1, "10.0.0.1", "", 0, &res) != 0) ok = 0;

    /* per-API-key scope */
    memset(&site, 0, sizeof(site));
    site.rate_limit_count = 1;
    site.rate_limits[0].limit = 1;
    site.rate_limits[0].window = 10;
    site.rate_limits[0].scope = MF_RATE_API_KEY;
    mf_gateway_init(&gw);
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "key-a", 0, &res) != 0) ok = 0;
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "key-a", 0, &res) != 1) ok = 0;
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "key-b", 0, &res) != 0) ok = 0;
    /* missing api key falls back to client IP identity */
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 0, &res) != 0) ok = 0;
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "", 0, &res) != 1) ok = 0;

    /* per-client (IP+key) scope */
    memset(&site, 0, sizeof(site));
    site.rate_limit_count = 1;
    site.rate_limits[0].limit = 1;
    site.rate_limits[0].window = 5;
    site.rate_limits[0].scope = MF_RATE_CLIENT;
    mf_gateway_init(&gw);
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "k1", 0, &res) != 0) ok = 0;
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "k1", 0, &res) != 1) ok = 0;
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.1", "k2", 0, &res) != 0) ok = 0;
    if (mf_gateway_rate_limit(&gw, &site, 0, "10.0.0.2", "k1", 0, &res) != 0) ok = 0;

    /* bounded table + eviction */
    memset(&site, 0, sizeof(site));
    site.rate_limit_count = 1;
    site.rate_limits[0].limit = 1;
    site.rate_limits[0].window = 60;
    site.rate_limits[0].scope = MF_RATE_IP;
    mf_gateway_init(&gw);
    for (int i = 0; i < (int)MF_GW_RATE_ENTRIES + 32; i++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "10.1.%d.%d", i / 250, i % 250);
        memset(&res, 0, sizeof(res));
        if (mf_gateway_rate_limit(&gw, &site, 0, ip, "", (uint64_t)i, &res) != 0)
            ok = 0;
    }
    if (mf_gateway_scope_name(MF_RATE_IP)[0] != 'i' ||
        mf_gateway_scope_name(MF_RATE_API_KEY)[0] != 'a' ||
        mf_gateway_scope_name(MF_RATE_CLIENT)[0] != 'c') ok = 0;
    return ok;
}

static void sign_request(const char *secret, const char *keyid,
                         const char *method, const char *target,
                         const char *body, const char *timestamp,
                         char *sig_out) {
    char canon[1024];
    unsigned char mac[32];
    int n = mf_gateway_canonical(method, strlen(method), target, strlen(target),
                                 timestamp, strlen(timestamp), body,
                                 strlen(body), keyid, strlen(keyid),
                                 canon, sizeof(canon));
    hmac_sha256(secret, strlen(secret), canon, n > 0 ? (size_t)n : 0, mac);
    strcpy(sig_out, "v1=");
    sha256_hex(mac, 32, sig_out + 3);
}

static int test_signing(void) {
    Site site;
    MfGateway gw;
    MfGatewayResult res;
    char raw[1024], sig[160];
    int ok = 1;
    mf_gateway_init(&gw);
    uint64_t now = 1700000000ULL;
    const char *ts = "1700000000";
    memset(&site, 0, sizeof(site));
    site.request_signing = 1;
    site.signing_max_skew = 300;
    strcpy(site.signing_keys[0].id, "signer1");
    strcpy(site.signing_keys[0].secret, "supersecret");
    site.signing_key_count = 1;

    sign_request("supersecret", "signer1", "POST", "/api/v1?x=1",
                 "hello-body", ts, sig);
    snprintf(raw, sizeof(raw),
             "POST /api/v1?x=1 HTTP/1.1\r\nHost: alpha.local\r\n"
             "X-MF-Key-Id: signer1\r\nX-MF-Timestamp: %s\r\n"
             "X-MF-Signature: %s\r\n\r\nhello-body", ts, sig);
    memset(&res, 0, sizeof(res));
    if (mf_gateway_check_signature(&gw, &site, raw, strstr(raw, "\r\n\r\n") - raw + 4,
                                   "POST", 4, "/api/v1?x=1", 11,
                                   "hello-body", 10, now, &res) != 0 ||
        strcmp(res.signer_id, "signer1") != 0) ok = 0;

    /* body tampering fails */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_check_signature(&gw, &site, raw, strstr(raw, "\r\n\r\n") - raw + 4,
                                   "POST", 4, "/api/v1?x=1", 11,
                                   "hello-BODY", 10, now, &res) != 1 ||
        strcmp(res.error, "invalid_signature") != 0) ok = 0;
    /* target/method tampering fails */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_check_signature(&gw, &site, raw, strstr(raw, "\r\n\r\n") - raw + 4,
                                   "POST", 4, "/api/v2?x=1", 11,
                                   "hello-body", 10, now, &res) != 1) ok = 0;
    memset(&res, 0, sizeof(res));
    if (mf_gateway_check_signature(&gw, &site, raw, strstr(raw, "\r\n\r\n") - raw + 4,
                                   "PUT", 3, "/api/v1?x=1", 11,
                                   "hello-body", 10, now, &res) != 1) ok = 0;
    /* stale timestamp (diff 301 > 300) */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_check_signature(&gw, &site, raw, strstr(raw, "\r\n\r\n") - raw + 4,
                                   "POST", 4, "/api/v1?x=1", 11,
                                   "hello-body", 10, now + 301, &res) != 1 ||
        strcmp(res.error, "stale_timestamp") != 0) ok = 0;
    /* Replaying an already accepted signed request is rejected; a fresh
     * cache with a different (still in-window) timestamp accepts it. */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_check_signature(&gw, &site, raw, strstr(raw, "\r\n\r\n") - raw + 4,
                                   "POST", 4, "/api/v1?x=1", 11,
                                   "hello-body", 10, now, &res) != 1 ||
        strcmp(res.error, "replay_detected") != 0) ok = 0;
    mf_gateway_init(&gw);
    if (mf_gateway_check_signature(&gw, &site, raw, strstr(raw, "\r\n\r\n") - raw + 4,
                                   "POST", 4, "/api/v1?x=1", 11,
                                   "hello-body", 10, now - 300, &res) != 0) ok = 0;

    /* unknown key */
    {
        char raw2[512];
        char keyid[16];
        strcpy(keyid, "nope");
        sign_request("supersecret", keyid, "GET", "/", "", ts, sig);
        snprintf(raw2, sizeof(raw2),
                 "GET / HTTP/1.1\r\nX-MF-Key-Id: nope\r\n"
                 "X-MF-Timestamp: %s\r\nX-MF-Signature: %s\r\n\r\n", ts, sig);
        memset(&res, 0, sizeof(res));
        if (mf_gateway_check_signature(&gw, &site, raw2, strlen(raw2),
                                       "GET", 3, "/", 1, "", 0, now, &res) != 1 ||
            strcmp(res.error, "unknown_signing_key") != 0) ok = 0;
    }
    /* missing header */
    memset(&res, 0, sizeof(res));
    if (mf_gateway_check_signature(&gw, &site, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", 25,
                                   "GET", 3, "/", 1, "", 0, now, &res) != 1 ||
        strcmp(res.error, "missing_signature") != 0) ok = 0;
    /* malformed signature */
    {
        char bad[512];
        snprintf(bad, sizeof(bad),
                 "GET / HTTP/1.1\r\nX-MF-Key-Id: signer1\r\n"
                 "X-MF-Timestamp: %s\r\nX-MF-Signature: v1=deadbeef\r\n\r\n",
                 ts);
        memset(&res, 0, sizeof(res));
        if (mf_gateway_check_signature(&gw, &site, bad, strlen(bad), "GET", 3,
                                       "/", 1, "", 0, now, &res) != 1 ||
            strcmp(res.error, "invalid_signature") != 0) ok = 0;
    }
    /* duplicate signature headers rejected */
    {
        char dup[1024];
        snprintf(dup, sizeof(dup),
                 "POST /api/v1?x=1 HTTP/1.1\r\nX-MF-Key-Id: signer1\r\n"
                 "X-MF-Timestamp: %s\r\nX-MF-Signature: %s\r\n"
                 "X-MF-Signature: %s\r\n\r\n", ts, sig, sig);
        memset(&res, 0, sizeof(res));
        if (mf_gateway_check_signature(&gw, &site, dup, strstr(dup, "\r\n\r\n") - dup + 4,
                                       "POST", 4, "/api/v1?x=1", 11,
                                       "hello-body", 10, now, &res) != 1) ok = 0;
    }
    /* Bounded replay cache evicts the oldest entry once full instead of
     * rejecting fresh signatures at high request rates. */
    mf_gateway_init(&gw);
    {
        int i, all_ok = 1;
        char tgt[64], rsig[160], rraw[512], rts[32];
        snprintf(rts, sizeof(rts), "%llu", (unsigned long long)now);
        for (i = 0; i < (int)MF_GW_REPLAY_ENTRIES + 8; i++) {
            snprintf(tgt, sizeof(tgt), "/unique/%d", i);
            sign_request("supersecret", "signer1", "GET", tgt, "", rts, rsig);
            snprintf(rraw, sizeof(rraw),
                     "GET %s HTTP/1.1\r\nX-MF-Key-Id: signer1\r\n"
                     "X-MF-Timestamp: %s\r\nX-MF-Signature: %s\r\n\r\n",
                     tgt, rts, rsig);
            memset(&res, 0, sizeof(res));
            if (mf_gateway_check_signature(&gw, &site, rraw, strlen(rraw),
                                           "GET", 3, tgt, strlen(tgt), "", 0,
                                           now, &res) != 0)
                all_ok = 0;
        }
        memset(&res, 0, sizeof(res));
        if (mf_gateway_check_signature(&gw, &site, rraw, strlen(rraw),
                                       "GET", 3, tgt, strlen(tgt), "", 0,
                                       now, &res) != 1 ||
            strcmp(res.error, "replay_detected") != 0)
            all_ok = 0;
        if (!all_ok) ok = 0;
    }
    /* signing disabled allows unsigned requests */
    site.request_signing = 0;
    memset(&res, 0, sizeof(res));
    if (mf_gateway_check_signature(&gw, &site, "GET / HTTP/1.1\r\n\r\n", 18,
                                   "GET", 3, "/", 1, "", 0, now, &res) != 0) ok = 0;
    (void)ok;
    return ok;
}

static int test_request_transform(void) {
    Site site;
    MfGatewayVars vars;
    Buffer out = {0};
    char raw[512];
    int ok = 1;
    memset(&site, 0, sizeof(site));
    memset(&vars, 0, sizeof(vars));
    build_request(raw, sizeof(raw),
                  "X-API-Key: secret-one\r\nX-Remove: gone\r\nX-Keep: yes\r\n");
    if (mf_gateway_has_request_transform(&site)) ok = 0;
    if (mf_gateway_build_request_headers(&site, raw, strlen(raw), &vars, &out) != 0)
        ok = 0;

    strcpy(site.req_header_remove[0], "X-Remove");
    site.req_header_remove_count = 1;
    strcpy(site.req_header_set[0].name, "X-Gateway-Key");
    strcpy(site.req_header_set[0].value, "$api_key_id");
    strcpy(site.req_header_set[1].name, "X-Client-IP");
    strcpy(site.req_header_set[1].value, "ip=$client_ip");
    strcpy(site.req_header_set[2].name, "X-API-Key");
    strcpy(site.req_header_set[2].value, "redacted");
    strcpy(site.req_header_set[3].name, "X-Literal");
    strcpy(site.req_header_set[3].value, "$unknown-${method}");
    site.req_header_set_count = 4;
    vars.api_key_id = "client-one";
    vars.client_ip = "127.0.0.1";
    vars.request_id = "req123";
    vars.method = "GET";
    vars.method_len = 3;
    vars.path = "/api/v1";
    vars.path_len = 7;
    if (mf_gateway_build_request_headers(&site, raw, strlen(raw), &vars, &out) != 0) {
        ok = 0;
    } else {
        if (!strstr(out.data, "GET /api/v1 HTTP/1.1\r\n")) ok = 0;
        if (!strstr(out.data, "Host: alpha.local\r\n")) ok = 0;
        if (strstr(out.data, "X-Remove")) ok = 0;
        if (!strstr(out.data, "X-Keep: yes\r\n")) ok = 0;
        if (!strstr(out.data, "X-Gateway-Key: client-one\r\n")) ok = 0;
        if (!strstr(out.data, "X-Client-IP: ip=127.0.0.1\r\n")) ok = 0;
        if (!strstr(out.data, "X-API-Key: redacted\r\n")) ok = 0;
        if (!strstr(out.data, "X-Literal: $unknown-GET\r\n")) ok = 0;
        if (!strstr(out.data, "\r\n\r\n")) ok = 0;
        if (strstr(out.data, "secret-one")) ok = 0;
    }
    buffer_free(&out);
    /* header injection through runtime variable must fail closed */
    {
        MfGatewayVars bad = vars;
        bad.api_key_id = "evil\r\nX-Injected: 1";
        strcpy(site.req_header_set[0].name, "X-Test");
        strcpy(site.req_header_set[0].value, "$api_key_id");
        site.req_header_set_count = 1;
        site.req_header_remove_count = 0;
        memset(&out, 0, sizeof(out));
        if (mf_gateway_build_request_headers(&site, raw, strlen(raw), &bad, &out) != -1)
            ok = 0;
        buffer_free(&out);
    }
    (void)ok;
    return ok;
}

static int test_response_transform(void) {
    Site site;
    MfGatewayVars vars;
    Buffer resp = {0};
    static const char base[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 11\r\n"
        "Accept-Ranges: bytes\r\n"
        "X-Keep: yes\r\n"
        "\r\nhello hello";
    int ok = 1;
    memset(&site, 0, sizeof(site));
    memset(&vars, 0, sizeof(vars));
    vars.api_key_id = "client-one";
    vars.request_id = "req123";
    buffer_append(&resp, base, strlen(base));
    if (mf_gateway_has_response_transform(&site)) ok = 0;
    if (mf_gateway_filter_response(&site, &resp, &vars) != 0) ok = 0;

    strcpy(site.resp_header_set[0].name, "X-Transformed");
    strcpy(site.resp_header_set[0].value, "$api_key_id");
    site.resp_header_set_count = 1;
    strcpy(site.resp_header_remove[0], "Accept-Ranges");
    site.resp_header_remove_count = 1;
    strcpy(site.resp_body_replace[0].match, "hello");
    strcpy(site.resp_body_replace[0].replace, "world!");
    site.resp_body_replace_count = 1;
    if (mf_gateway_filter_response(&site, &resp, &vars) != 1) {
        ok = 0;
    } else {
        if (!strstr(resp.data, "Content-Length: 13\r\n")) ok = 0;
        if (!strstr(resp.data, "X-Transformed: client-one\r\n")) ok = 0;
        if (!strstr(resp.data, "X-Keep: yes\r\n")) ok = 0;
        if (strstr(resp.data, "Accept-Ranges")) ok = 0;
        if (!strstr(resp.data, "\r\n\r\nworld! world!")) ok = 0;
    }
    buffer_free(&resp);

    /* no match leaves Content-Length and body intact */
    buffer_append(&resp, base, strlen(base));
    strcpy(site.resp_body_replace[0].match, "notpresent");
    strcpy(site.resp_body_replace[0].replace, "x");
    site.resp_header_set_count = 0;
    site.resp_header_remove_count = 0;
    if (mf_gateway_filter_response(&site, &resp, &vars) != 0) ok = 0;
    if (strcmp(resp.data, base) != 0) ok = 0;
    buffer_free(&resp);

    /* chunked responses skip body replacement */
    {
        static const char chunked[] =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            "b\r\nhello hello\r\n0\r\n\r\n";
        buffer_append(&resp, chunked, strlen(chunked));
        strcpy(site.resp_body_replace[0].match, "hello");
        strcpy(site.resp_body_replace[0].replace, "x");
        site.resp_body_replace_count = 1;
        mf_gateway_filter_response(&site, &resp, &vars);
        if (!strstr(resp.data, "hello hello")) ok = 0;
        buffer_free(&resp);
    }
    /* malformed backend header line must not crash */
    {
        static const char malformed[] =
            "HTTP/1.1 200 OK\r\nBadHeaderNoColon\r\nX-Test: 1\r\n\r\nbody";
        buffer_append(&resp, malformed, strlen(malformed));
        mf_gateway_filter_response(&site, &resp, &vars);
        buffer_free(&resp);
    }
    return ok;
}

int main(void) {
    check(test_sha256(), "gateway-sha256-hmac");
    check(test_auth(), "gateway-api-key-auth");
    check(test_rate_limit(), "gateway-rate-limit");
    check(test_signing(), "gateway-request-signing");
    check(test_request_transform(), "gateway-request-transform");
    check(test_response_transform(), "gateway-response-transform");
    return failures ? 1 : 0;
}
