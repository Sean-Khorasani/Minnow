/* Unit tests for RFC 9002 loss detection/recovery and RFC 9438 CUBIC. */
#include "quic_recovery.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;
static void check(int cond, const char *name) {
    if (cond) printf("UNIT-PASS %s\n", name);
    else { printf("UNIT-FAIL %s\n", name); failures++; }
}

typedef struct {
    int acked;
    int lost;
    int discarded;
    uint64_t last_acked_pn;
    uint64_t last_lost_pn;
    uint64_t last_discarded_pn;
    uint64_t last_user;
} CbCtx;

static void on_acked(void *arg, int space, uint64_t pn, uint64_t user) {
    CbCtx *c = (CbCtx *)arg;
    (void)space;
    c->acked++;
    c->last_acked_pn = pn;
    c->last_user = user;
}
static void on_lost(void *arg, int space, uint64_t pn, uint64_t user) {
    CbCtx *c = (CbCtx *)arg;
    (void)space;
    c->lost++;
    c->last_lost_pn = pn;
    c->last_user = user;
}
static void on_discarded(void *arg, int space, uint64_t pn, uint64_t user) {
    CbCtx *c = (CbCtx *)arg;
    (void)space;
    c->discarded++;
    c->last_discarded_pn = pn;
    c->last_user = user;
}

static void test_initial_window(void) {
    QuicRecovery r;
    quic_recovery_init(&r, NULL, 1200);
    int ok = 1;
    if (r.max_datagram_size != 1200) ok = 0;
    if (r.initial_window != 12000) ok = 0;
    if (r.cwnd != 12000) ok = 0;
    if (r.min_window != 2400) ok = 0;
    if (r.ssthresh != UINT64_MAX) ok = 0;
    if (r.bytes_in_flight != 0) ok = 0;
    if (!quic_recovery_can_send(&r, 12000)) ok = 0;
    if (quic_recovery_can_send(&r, 12001)) ok = 0;
    if (quic_recovery_pto_time(&r, NULL) != 0) ok = 0;
    check(ok, "quic-recovery-initial-window");
}

static void test_rtt_update(void) {
    QuicRecovery r;
    CbCtx cb;
    QuicRecoveryCallbacks cbs = { &cb, on_acked, on_lost, on_discarded };
    QuicAckRange rng[1];
    uint64_t t0 = 1000000;
    int ok = 1;
    memset(&cb, 0, sizeof(cb));
    quic_recovery_init(&r, &cbs, 1200);
    /* First sample: app space, 100ms, ack_delay 10ms ignored for first RTT. */
    if (quic_recovery_on_packet_sent(&r, 2, 0, t0, 1200, 1, 1, 100) != 0)
        ok = 0;
    if (r.bytes_in_flight != 1200) ok = 0;
    rng[0].lo = rng[0].hi = 0;
    if (quic_recovery_on_ack(&r, 2, 0, 10000, t0 + 100000, rng, 1) != 1)
        ok = 0;
    if (!r.has_rtt || r.latest_rtt_us != 100000 || r.min_rtt_us != 100000 ||
        r.smoothed_rtt_us != 100000 || r.rttvar_us != 50000) ok = 0;
    if (r.first_rtt_sample_us != t0 + 100000) ok = 0;
    if (r.cwnd != 13200 || r.bytes_in_flight != 0) ok = 0;
    if (cb.acked != 1 || cb.last_acked_pn != 0 || cb.last_user != 100) ok = 0;
    /* Second sample: latest=150ms, ack_delay 20ms -> adjusted 130ms. */
    t0 = 1100000;
    if (quic_recovery_on_packet_sent(&r, 2, 1, t0, 1200, 1, 1, 101) != 0)
        ok = 0;
    rng[0].lo = rng[0].hi = 1;
    if (quic_recovery_on_ack(&r, 2, 1, 20000, t0 + 150000, rng, 1) != 1)
        ok = 0;
    if (r.latest_rtt_us != 150000 || r.min_rtt_us != 100000 ||
        r.smoothed_rtt_us != 103750 || r.rttvar_us != 45000) ok = 0;
    if (r.cwnd != 14400) ok = 0;
    /* Handshake space ignores ack_delay: 100ms 0ms delay. */
    t0 = 1300000;
    if (quic_recovery_on_packet_sent(&r, 1, 0, t0, 1200, 1, 1, 102) != 0)
        ok = 0;
    rng[0].lo = rng[0].hi = 0;
    if (quic_recovery_on_ack(&r, 1, 0, 100000, t0 + 100000, rng, 1) != 1)
        ok = 0;
    if (r.latest_rtt_us != 100000 || r.min_rtt_us != 100000) ok = 0;
    if (r.smoothed_rtt_us != 103281 || r.rttvar_us != 34687) ok = 0;
    /* Duplicate ACK (no newly acked) returns 0 and does not alter RTT. */
    {
        uint64_t srtt_before = r.smoothed_rtt_us;
        rng[0].lo = rng[0].hi = 0;
        if (quic_recovery_on_ack(&r, 1, 0, 0, t0 + 200000, rng, 1) != 0)
            ok = 0;
        if (r.smoothed_rtt_us != srtt_before) ok = 0;
    }
    /* App-space ack_delay is capped at max_ack_delay (25ms). */
    t0 = 1500000;
    if (quic_recovery_on_packet_sent(&r, 2, 2, t0, 1200, 1, 1, 103) != 0)
        ok = 0;
    rng[0].lo = rng[0].hi = 2;
    if (quic_recovery_on_ack(&r, 2, 2, 100000, t0 + 200000, rng, 1) != 1)
        ok = 0;
    /* adjusted = 200ms - 25ms = 175ms; min_rtt stays 100ms. */
    if (r.latest_rtt_us != 200000 || r.min_rtt_us != 100000) ok = 0;
    if (r.smoothed_rtt_us >= 130000) ok = 0; /* capped delay, not 100ms delay */
    check(ok, "quic-recovery-rtt-update");
}

static void test_ack_and_loss(void) {
    QuicRecovery r;
    CbCtx cb;
    QuicRecoveryCallbacks cbs = { &cb, on_acked, on_lost, on_discarded };
    QuicAckRange rng[2];
    uint64_t t = 2000000;
    int ok = 1, i;
    memset(&cb, 0, sizeof(cb));
    quic_recovery_init(&r, &cbs, 1200);
    for (i = 0; i < 6; i++)
        if (quic_recovery_on_packet_sent(&r, 2, (uint64_t)i, t, 1200,
                                         1, 1, (uint64_t)i) != 0) ok = 0;
    if (r.bytes_in_flight != 7200 || r.ack_eliciting_in_flight[2] != 6)
        ok = 0;
    /* ACK pn 4..5 -> pn 0..2 lost by packet threshold (3), pn3 pending. */
    rng[0].lo = rng[1].lo = 4; rng[0].hi = rng[1].hi = 5;
    if (quic_recovery_on_ack(&r, 2, 5, 0, t + 100000, rng, 2) != 2) ok = 0;
    if (cb.acked != 2 || cb.lost != 3) ok = 0;
    if (r.bytes_in_flight != 1200) ok = 0;
    if (r.cwnd != 8400 || r.ssthresh != 8400) ok = 0;
    if (r.congestion_recovery_start_us != t + 100000) ok = 0;
    if (r.loss_time[2] == 0) ok = 0;
    if (quic_recovery_loss_time(&r) != r.loss_time[2]) ok = 0;
    /* Loss alarm detects pn3 after loss_delay (112.5ms at 100ms RTT). */
    if (quic_recovery_detect_lost(&r, t + 100000 + 112501) != 1) ok = 0;
    if (cb.lost != 4 || cb.last_lost_pn != 3) ok = 0;
    if (r.bytes_in_flight != 0 || r.loss_time[2] != 0) ok = 0;
    if (r.cwnd != 8400) ok = 0; /* same recovery period: no further cut */
    /* Packet sent after recovery starts grows cwnd in CUBIC avoidance. */
    t = 2130000;
    if (quic_recovery_on_packet_sent(&r, 2, 6, t, 1200, 1, 1, 6) != 0)
        ok = 0;
    rng[0].lo = rng[0].hi = 6;
    if (quic_recovery_on_ack(&r, 2, 6, 0, t + 100000, rng, 1) != 1) ok = 0;
    if (r.cwnd <= 8400) ok = 0;
    if (r.bytes_in_flight != 0) ok = 0;
    check(ok, "quic-recovery-ack-and-loss");
}

static void test_pto_backoff(void) {
    QuicRecovery r;
    uint64_t pt, base;
    int space = -1, ok = 1;
    quic_recovery_init(&r, NULL, 1200);
    /* Before RTT sample: smoothed=333ms, rttvar=166.5ms -> base 999ms;
     * ApplicationData adds max_ack_delay (25ms) -> 1,024,000us. */
    if (quic_recovery_pto_duration(&r, 2) != 1024000) ok = 0;
    if (quic_recovery_pto_duration(&r, 1) != 999000) ok = 0;
    if (quic_recovery_on_packet_sent(&r, 2, 0, 1000000, 1200, 1, 1, 1) != 0)
        ok = 0;
    pt = quic_recovery_pto_time(&r, &space);
    if (space != 2 || pt != 1000000 + 1024000) ok = 0;
    base = quic_recovery_pto_duration(&r, 2);
    quic_recovery_on_pto(&r, 2, 2500000);
    if (r.pto_count != 1) ok = 0;
    pt = quic_recovery_pto_time(&r, &space);
    if (space != 2 || pt != 2500000 + 2 * base) ok = 0;
    quic_recovery_on_pto(&r, 2, 5000000);
    if (r.pto_count != 2) ok = 0;
    pt = quic_recovery_pto_time(&r, &space);
    if (pt != 5000000 + 4 * base) ok = 0;
    /* ACK resets PTO count and clears timer when nothing is in flight. */
    {
        QuicAckRange rng = { 0, 0 };
        if (quic_recovery_on_ack(&r, 2, 0, 0, 6000000, &rng, 1) != 1) ok = 0;
        if (r.pto_count != 0) ok = 0;
        if (quic_recovery_pto_time(&r, &space) != 0) ok = 0;
    }
    check(ok, "quic-recovery-pto-backoff");
}

static void test_cubic_loss_and_fast_convergence(void) {
    QuicRecovery r;
    CbCtx cb;
    QuicRecoveryCallbacks cbs = { &cb, on_acked, on_lost, on_discarded };
    QuicAckRange rng[1];
    uint64_t t = 1000000;
    int ok = 1, i;
    memset(&cb, 0, sizeof(cb));
    quic_recovery_init(&r, &cbs, 1200);
    for (i = 0; i < 10; i++)
        if (quic_recovery_on_packet_sent(&r, 2, (uint64_t)i, t, 1200,
                                         1, 1, (uint64_t)i) != 0) ok = 0;
    /* ACK 5..9 -> 0..4 lost (packet threshold); slow-start cwnd 12000 (10 seg)
     * multiplied by beta 0.7 -> 8400, ssthresh 8400. */
    rng[0].lo = 5; rng[0].hi = 9;
    if (quic_recovery_on_ack(&r, 2, 9, 0, t + 100000, rng, 1) != 5) ok = 0;
    if (r.cwnd != 8400 || r.ssthresh != 8400) ok = 0;
    if (cb.lost != 5 || cb.acked != 5) ok = 0;
    {
        double diff = r.cubic_w_max - 10.0;
        if (diff < -1e-9 || diff > 1e-9) ok = 0;
        diff = r.cubic_cwnd_epoch - 7.0;
        if (diff < -1e-9 || diff > 1e-9) ok = 0;
        if (r.cubic_k <= 1.9 || r.cubic_k >= 2.0) ok = 0; /* cbrt(7.5) */
    }
    if (quic_recovery_in_recovery(&r, t) != 1) ok = 0;
    if (quic_recovery_in_recovery(&r, t + 100001) != 0) ok = 0;
    /* Slow-start ACK growth on packets sent outside recovery. */
    t = 1500000;
    if (quic_recovery_on_packet_sent(&r, 2, 10, t, 1200, 1, 1, 10) != 0)
        ok = 0;
    rng[0].lo = rng[0].hi = 10;
    if (quic_recovery_on_ack(&r, 2, 10, 0, t + 50000, rng, 1) != 1) ok = 0;
    if (r.cwnd <= 8400) ok = 0;
    /* Fast convergence on a second loss while cwnd < previous W_max. */
    quic_recovery_set_fast_convergence(&r, 1);
    {
        uint64_t saved_w_cwnd = r.cwnd;
        t = 2000000;
        for (i = 0; i < 6; i++)
            if (quic_recovery_on_packet_sent(&r, 2, (uint64_t)(20 + i), t,
                                             1200, 1, 1, (uint64_t)(20 + i)) != 0)
                ok = 0;
        rng[0].lo = 24; rng[0].hi = 25;
        if (quic_recovery_on_ack(&r, 2, 25, 0, t + 100000, rng, 1) != 2) ok = 0;
        if (r.cwnd >= saved_w_cwnd) ok = 0;
        {
            double expected_wmax = ((double)saved_w_cwnd / 1200.0) *
                                   (1.0 + 0.7) / 2.0;
            double diff = r.cubic_w_max - expected_wmax;
            if (diff < -1e-9 || diff > 1e-9) ok = 0;
        }
        if (r.ssthresh >= saved_w_cwnd) ok = 0;
        if (r.cwnd < r.min_window) ok = 0;
    }
    check(ok, "quic-recovery-cubic-loss-fast-convergence");
}

static void test_discard_space(void) {
    QuicRecovery r;
    CbCtx cb;
    QuicRecoveryCallbacks cbs = { &cb, on_acked, on_lost, on_discarded };
    int ok = 1;
    memset(&cb, 0, sizeof(cb));
    quic_recovery_init(&r, &cbs, 1200);
    quic_recovery_on_packet_sent(&r, 0, 0, 1000000, 1200, 1, 1, 11);
    quic_recovery_on_packet_sent(&r, 1, 0, 1000000, 1200, 1, 1, 22);
    quic_recovery_on_packet_sent(&r, 2, 0, 1000000, 1200, 1, 1, 33);
    if (r.bytes_in_flight != 3600) ok = 0;
    r.pto_count = 3;
    quic_recovery_discard_space(&r, 0);
    if (cb.discarded != 1 || cb.last_discarded_pn != 0 || cb.last_user != 11)
        ok = 0;
    if (r.bytes_in_flight != 2400) ok = 0;
    if (r.ack_eliciting_in_flight[0] != 0 ||
        r.time_of_last_ack_eliciting_us[0] != 0 ||
        r.loss_time[0] != 0 || r.pto_count != 0) ok = 0;
    if (r.ack_eliciting_in_flight[1] != 1 ||
        r.ack_eliciting_in_flight[2] != 1) ok = 0;
    if (r.cwnd != 12000) ok = 0; /* congestion window unchanged */
    check(ok, "quic-recovery-discard-space");
}

static void test_persistent_congestion(void) {
    QuicRecovery r;
    CbCtx cb;
    QuicRecoveryCallbacks cbs = { &cb, on_acked, on_lost, on_discarded };
    QuicAckRange rng[1];
    uint64_t t = 1000000;
    int ok = 1, i;
    memset(&cb, 0, sizeof(cb));
    quic_recovery_init(&r, &cbs, 1200);
    /* Establish an RTT sample at 1.1s. */
    quic_recovery_on_packet_sent(&r, 2, 0, t, 1200, 1, 1, 0);
    rng[0].lo = rng[0].hi = 0;
    quic_recovery_on_ack(&r, 2, 0, 0, t + 100000, rng, 1);
    if (r.first_rtt_sample_us != t + 100000) ok = 0;
    /* pn10 sent at 2s; pn11..15 sent at 5s; ACK only pn15 at 5.1s.
     * packet threshold declares pn10 (2s) and pn11/12 (5s) lost, spanning
     * 3 seconds > 3*PTO -> persistent congestion drops cwnd to minimum. */
    quic_recovery_on_packet_sent(&r, 2, 10, 2000000, 1200, 1, 1, 10);
    for (i = 11; i <= 15; i++)
        quic_recovery_on_packet_sent(&r, 2, (uint64_t)i, 5000000, 1200,
                                     1, 1, (uint64_t)i);
    rng[0].lo = rng[0].hi = 15;
    if (quic_recovery_on_ack(&r, 2, 15, 0, 5100000, rng, 1) != 1) ok = 0;
    if (cb.lost < 3) ok = 0;
    if (r.cwnd != r.min_window) ok = 0; /* 2400 */
    if (r.congestion_recovery_start_us != 0) ok = 0;
    check(ok, "quic-recovery-persistent-congestion");
}

int main(void) {
    test_initial_window();
    test_rtt_update();
    test_ack_and_loss();
    test_pto_backoff();
    test_cubic_loss_and_fast_convergence();
    test_discard_space();
    test_persistent_congestion();
    if (failures) {
        fprintf(stderr, "%d recovery test(s) failed\n", failures);
        return 1;
    }
    return 0;
}
