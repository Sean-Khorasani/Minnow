/* RFC 9002 loss detection and recovery + RFC 9438 CUBIC congestion control.
 *
 * Self-contained double math (cbrt/abs) avoids a libm dependency in the
 * server build.
 */
#include "quic_recovery.h"

#include <limits.h>
#include <string.h>

#define CUBIC_C 0.4
#define CUBIC_BETA 0.7
#define CUBIC_FAST_CONV_CWND_THRESH 0.7
#define CUBIC_ALPHA ((1.0 - CUBIC_BETA) * 3.0 / (1.0 + CUBIC_BETA))

static double q_abs(double x) { return x < 0.0 ? -x : x; }

static double q_cbrt(double x) {
    double y;
    int i;
    if (x <= 0.0) return 0.0;
    y = x > 1.0 ? x : 1.0;
    for (i = 0; i < 60; i++) {
        double ny = (2.0 * y + x / (y * y)) / 3.0;
        if (q_abs(ny - y) <= 1e-12 * (ny > 1.0 ? ny : 1.0)) { y = ny; break; }
        y = ny;
    }
    return y;
}

void quic_recovery_init(QuicRecovery *r, const QuicRecoveryCallbacks *cb,
                        uint64_t max_datagram_size) {
    uint64_t mds = max_datagram_size;
    if (!r) return;
    memset(r, 0, sizeof(*r));
    if (cb) r->cb = *cb;
    if (mds < 1200) mds = 1200;
    r->max_datagram_size = mds;
    r->min_window = 2 * mds;
    {
        uint64_t ten = 10 * mds;
        uint64_t floor = 2 * mds > 14720 ? 2 * mds : 14720;
        r->initial_window = ten < floor ? ten : floor;
    }
    r->cwnd = r->initial_window;
    r->ssthresh = UINT64_MAX;
    r->max_ack_delay_us = QUIC_REC_DEFAULT_MAX_ACK_DELAY_US;
    r->smoothed_rtt_us = QUIC_REC_INITIAL_RTT_US;
    r->rttvar_us = QUIC_REC_INITIAL_RTT_US / 2;
    r->min_rtt_us = UINT64_MAX;
    r->cubic_cwnd_epoch = (double)r->cwnd / (double)mds;
    r->cubic_w_est = r->cubic_cwnd_epoch;
    r->cubic_cwnd_prior = r->cubic_cwnd_epoch;
    r->cubic_w_max = 0.0;
    r->fast_convergence = 0;
}

/* Active sent packets are kept compact in sent[0..sent_count-1]. Scanning
 * only sent_count entries keeps ACK/loss processing O(in-flight) instead of
 * walking all QUIC_REC_MAX_SENT slots on every ACK. Removals compact in a
 * single forward pass (no per-entry memmove). */
int quic_recovery_on_packet_sent(QuicRecovery *r, int space, uint64_t pn,
                                 uint64_t now_us, uint64_t size,
                                 int ack_eliciting, int in_flight,
                                 uint64_t user) {
    QuicSentPacket *p;
    if (!r || space < 0 || space >= QUIC_REC_PN_SPACES) return -1;
    if (r->sent_count >= QUIC_REC_MAX_SENT) return -1;
    p = &r->sent[r->sent_count];
    memset(p, 0, sizeof(*p));
    p->in_use = 1;
    p->space = space;
    p->pn = pn;
    p->time_sent_us = now_us;
    p->size = size;
    p->user = user;
    p->ack_eliciting = ack_eliciting ? 1 : 0;
    p->in_flight = in_flight ? 1 : 0;
    r->sent_count++;
    if (ack_eliciting) {
        r->time_of_last_ack_eliciting_us[space] = now_us;
        r->ack_eliciting_in_flight[space]++;
    }
    if (in_flight) r->bytes_in_flight += size;
    return 0;
}

static int ranges_cover(const QuicAckRange *ranges, size_t nranges,
                        uint64_t pn) {
    size_t i;
    for (i = 0; i < nranges; i++) {
        if (ranges[i].lo <= ranges[i].hi &&
            pn >= ranges[i].lo && pn <= ranges[i].hi)
            return 1;
    }
    return 0;
}

static void update_rtt(QuicRecovery *r, int space, uint64_t now_us,
                       uint64_t latest_rtt_us, uint64_t ack_delay_us) {
    uint64_t adjusted;
    uint64_t diff;
    uint64_t old_smoothed;
    r->latest_rtt_us = latest_rtt_us;
    if (!r->has_rtt) {
        r->min_rtt_us = latest_rtt_us;
        r->smoothed_rtt_us = latest_rtt_us;
        r->rttvar_us = latest_rtt_us / 2;
        r->has_rtt = 1;
        r->first_rtt_sample_us = now_us;
        return;
    }
    if (latest_rtt_us < r->min_rtt_us) r->min_rtt_us = latest_rtt_us;
    if (space == 2) {
        if (ack_delay_us > r->max_ack_delay_us)
            ack_delay_us = r->max_ack_delay_us;
    } else {
        ack_delay_us = 0;
    }
    adjusted = latest_rtt_us;
    if (latest_rtt_us >= r->min_rtt_us &&
        latest_rtt_us - r->min_rtt_us >= ack_delay_us)
        adjusted = latest_rtt_us - ack_delay_us;
    old_smoothed = r->smoothed_rtt_us;
    diff = old_smoothed > adjusted ? old_smoothed - adjusted
                                   : adjusted - old_smoothed;
    r->rttvar_us = (3 * r->rttvar_us + diff) / 4;
    r->smoothed_rtt_us = (7 * old_smoothed + adjusted) / 8;
}

static void cubic_on_congestion_event(QuicRecovery *r, uint64_t now_us) {
    double mds = (double)r->max_datagram_size;
    double cwnd_s = (double)r->cwnd / mds;
    double ssthresh_s;
    double delta;
    if (r->cubic_has_wmax && r->fast_convergence &&
        cwnd_s < r->cubic_w_max)
        r->cubic_w_max = cwnd_s * (1.0 + CUBIC_BETA) / 2.0;
    else
        r->cubic_w_max = cwnd_s;
    r->cubic_cwnd_prior = cwnd_s;
    ssthresh_s = cwnd_s * CUBIC_BETA;
    if ((uint64_t)(ssthresh_s * mds) < r->min_window)
        r->ssthresh = r->min_window;
    else
        r->ssthresh = (uint64_t)(ssthresh_s * mds);
    r->cwnd = r->ssthresh;
    r->cubic_cwnd_epoch = (double)r->cwnd / mds;
    r->cubic_t_epoch = (double)now_us / 1000000.0;
    delta = r->cubic_w_max - r->cubic_cwnd_epoch;
    if (delta < 0.0) delta = 0.0;
    r->cubic_k = q_cbrt(delta / CUBIC_C);
    r->cubic_w_est = r->cubic_cwnd_epoch;
    r->cubic_has_wmax = 1;
}

static void congestion_event(QuicRecovery *r, uint64_t trigger_sent_us,
                             uint64_t now_us) {
    if (trigger_sent_us <= r->congestion_recovery_start_us) return;
    r->congestion_recovery_start_us = now_us;
    cubic_on_congestion_event(r, now_us);
}

static void cubic_on_ack(QuicRecovery *r, uint64_t acked_bytes,
                         uint64_t now_us) {
    double mds = (double)r->max_datagram_size;
    double cwnd_s = (double)r->cwnd / mds;
    double acked_s = (double)acked_bytes / mds;
    double now_s = (double)now_us / 1000000.0;
    double rtt_s = (double)r->smoothed_rtt_us / 1000000.0;
    double t, w_cubic_t, w_cubic_next, target, new_cwnd_s;
    if (rtt_s <= 0.0) rtt_s = 0.001;
    if (!r->cubic_has_wmax) {
        r->cubic_has_wmax = 1;
        r->cubic_w_max = cwnd_s;
        r->cubic_cwnd_prior = cwnd_s;
        r->cubic_cwnd_epoch = cwnd_s;
        r->cubic_w_est = cwnd_s;
        r->cubic_t_epoch = now_s;
        r->cubic_k = 0.0;
    }
    t = now_s - r->cubic_t_epoch;
    if (t < 0.0) t = 0.0;
    {
        double d1 = t - r->cubic_k;
        double d2 = t + rtt_s - r->cubic_k;
        w_cubic_t = CUBIC_C * d1 * d1 * d1 + r->cubic_w_max;
        w_cubic_next = CUBIC_C * d2 * d2 * d2 + r->cubic_w_max;
    }
    target = w_cubic_next;
    if (target < cwnd_s) target = cwnd_s;
    if (target > 1.5 * cwnd_s) target = 1.5 * cwnd_s;
    if (cwnd_s > 0.0)
        r->cubic_w_est += CUBIC_ALPHA * acked_s / cwnd_s;
    if (w_cubic_t < r->cubic_w_est)
        new_cwnd_s = r->cubic_w_est;
    else
        new_cwnd_s = cwnd_s + (target - cwnd_s) / (cwnd_s > 0.0 ? cwnd_s : 1.0);
    if (new_cwnd_s < cwnd_s) new_cwnd_s = cwnd_s;
    {
        uint64_t ncwnd = (uint64_t)(new_cwnd_s * mds);
        if (ncwnd < r->min_window) ncwnd = r->min_window;
        r->cwnd = ncwnd;
    }
}

static size_t detect_space_lost(QuicRecovery *r, int space, uint64_t now_us,
                                QuicSentPacket *out, size_t outcap) {
    size_t i, n = 0;
    uint64_t max_rtt, loss_delay, lost_send_time;
    if (!r->has_largest_acked[space]) return 0;
    r->loss_time[space] = 0;
    max_rtt = r->latest_rtt_us > r->smoothed_rtt_us
                  ? r->latest_rtt_us : r->smoothed_rtt_us;
    if (max_rtt > UINT64_MAX / 9) loss_delay = UINT64_MAX;
    else loss_delay = max_rtt * 9 / 8;
    if (loss_delay < QUIC_REC_GRANULARITY_US)
        loss_delay = QUIC_REC_GRANULARITY_US;
    lost_send_time = now_us > loss_delay ? now_us - loss_delay : 0;
    {
        size_t out_i = 0, old_count = r->sent_count;
        for (i = 0; i < old_count; i++) {
            QuicSentPacket *p = &r->sent[i];
            int lost = 0;
            if (p->space == space && p->pn <= r->largest_acked[space] &&
                (p->time_sent_us <= lost_send_time ||
                 (r->largest_acked[space] >= QUIC_REC_PACKET_THRESHOLD &&
                  p->pn <= r->largest_acked[space] - QUIC_REC_PACKET_THRESHOLD)))
                lost = 1;
            if (lost) {
                QuicSentPacket cp = *p;
                if (n < outcap) out[n] = cp;
                n++;
                if (r->cb.on_lost)
                    r->cb.on_lost(r->cb.arg, space, cp.pn, cp.user);
                continue;
            }
            if (p->space == space && p->pn <= r->largest_acked[space]) {
                uint64_t lt = p->time_sent_us > UINT64_MAX - loss_delay
                                  ? UINT64_MAX : p->time_sent_us + loss_delay;
                if (r->loss_time[space] == 0 || lt < r->loss_time[space])
                    r->loss_time[space] = lt;
            }
            if (out_i != i) r->sent[out_i] = *p;
            out_i++;
        }
        if (out_i < old_count)
            memset(&r->sent[out_i], 0,
                   (old_count - out_i) * sizeof(r->sent[0]));
        r->sent_count = out_i;
    }
    return n;
}

static void subtract_in_flight(QuicRecovery *r, const QuicSentPacket *p,
                               int lost) {
    if (p->in_flight) {
        if (r->bytes_in_flight >= p->size) r->bytes_in_flight -= p->size;
        else r->bytes_in_flight = 0;
    }
    if (p->ack_eliciting && p->space >= 0 && p->space < QUIC_REC_PN_SPACES) {
        uint64_t *cnt = &r->ack_eliciting_in_flight[p->space];
        if (*cnt) (*cnt)--;
    }
    (void)lost;
}

static int on_packets_lost(QuicRecovery *r, QuicSentPacket *lost,
                           size_t n, uint64_t now_us) {
    size_t i;
    uint64_t time_of_last_loss = 0;
    int any_in_flight = 0;
    int pc_any = 0;
    uint64_t pc_oldest = UINT64_MAX, pc_newest = 0;
    uint64_t pto_duration, pc_duration;
    for (i = 0; i < n; i++) {
        QuicSentPacket *p = &lost[i];
        if (p->in_flight) {
            any_in_flight = 1;
            if (p->time_sent_us > time_of_last_loss)
                time_of_last_loss = p->time_sent_us;
            if (r->first_rtt_sample_us != 0 &&
                p->time_sent_us > r->first_rtt_sample_us && p->ack_eliciting) {
                if (p->time_sent_us < pc_oldest) pc_oldest = p->time_sent_us;
                if (p->time_sent_us > pc_newest) pc_newest = p->time_sent_us;
                pc_any = 1;
            }
        }
        subtract_in_flight(r, p, 1);
    }
    if (any_in_flight)
        congestion_event(r, time_of_last_loss, now_us);
    if (pc_any && r->first_rtt_sample_us != 0) {
        uint64_t extra = 4 * r->rttvar_us;
        if (extra < QUIC_REC_GRANULARITY_US) extra = QUIC_REC_GRANULARITY_US;
        pto_duration = r->smoothed_rtt_us + extra + r->max_ack_delay_us;
        if (pto_duration > UINT64_MAX / 3) pc_duration = UINT64_MAX;
        else pc_duration = 3 * pto_duration;
        if (pc_newest > pc_oldest && pc_newest - pc_oldest >= pc_duration) {
            r->cwnd = r->min_window;
            r->congestion_recovery_start_us = 0;
            return 1;
        }
    }
    return 0;
}

size_t quic_recovery_on_ack(QuicRecovery *r, int space, uint64_t largest_acked,
                            uint64_t ack_delay_us, uint64_t now_us,
                            const QuicAckRange *ranges, size_t nranges) {
    QuicSentPacket newly[QUIC_REC_MAX_SENT];
    QuicSentPacket lost[QUIC_REC_MAX_SENT];
    size_t nnew = 0, nlost = 0, i;
    int has_ack_eliciting = 0;
    const QuicSentPacket *largest_new = NULL;
    if (!r || space < 0 || space >= QUIC_REC_PN_SPACES || !ranges ||
        nranges == 0)
        return 0;
    if (!r->has_largest_acked[space] ||
        largest_acked > r->largest_acked[space]) {
        r->largest_acked[space] = largest_acked;
        r->has_largest_acked[space] = 1;
    }
    {
        size_t out_i = 0, old_count = r->sent_count;
        for (i = 0; i < old_count; i++) {
            QuicSentPacket *p = &r->sent[i];
            if (p->space == space && ranges_cover(ranges, nranges, p->pn)) {
                newly[nnew] = *p;
                newly[nnew].in_use = 0;
                if (p->pn == largest_acked) largest_new = &newly[nnew];
                if (p->ack_eliciting) has_ack_eliciting = 1;
                nnew++;
                continue;
            }
            if (out_i != i) r->sent[out_i] = *p;
            out_i++;
        }
        if (out_i < old_count)
            memset(&r->sent[out_i], 0,
                   (old_count - out_i) * sizeof(r->sent[0]));
        r->sent_count = out_i;
    }
    if (nnew == 0) return 0;
    if (largest_new) {
        r->time_of_largest_acked[space] = largest_new->time_sent_us;
    }
    if (largest_new && has_ack_eliciting && now_us >= largest_new->time_sent_us)
        update_rtt(r, space, now_us, now_us - largest_new->time_sent_us,
                   ack_delay_us);
    nlost = detect_space_lost(r, space, now_us, lost, QUIC_REC_MAX_SENT);
    if (nlost > QUIC_REC_MAX_SENT) nlost = QUIC_REC_MAX_SENT;
    {
        int persistent = 0;
        if (nlost) persistent = on_packets_lost(r, lost, nlost, now_us);
        if (persistent) goto skip_growth;
    }
    for (i = 0; i < nnew; i++) {
        const QuicSentPacket *p = &newly[i];
        subtract_in_flight(r, p, 0);
        if (r->cb.on_acked)
            r->cb.on_acked(r->cb.arg, space, p->pn, p->user);
    }
    for (i = 0; i < nnew; i++) {
        const QuicSentPacket *p = &newly[i];
        if (!p->in_flight || r->app_limited) continue;
        if (quic_recovery_in_recovery(r, p->time_sent_us)) continue;
        if (r->cwnd < r->ssthresh) {
            r->cwnd += p->size;
        } else {
            cubic_on_ack(r, p->size, now_us);
        }
    }
skip_growth:
    if (has_ack_eliciting) r->pto_count = 0;
    return nnew;
}

size_t quic_recovery_detect_lost(QuicRecovery *r, uint64_t now_us) {
    size_t total = 0;
    int space;
    if (!r) return 0;
    for (space = 0; space < QUIC_REC_PN_SPACES; space++) {
        QuicSentPacket lost[QUIC_REC_MAX_SENT];
        size_t n;
        if (!r->has_largest_acked[space]) continue;
        n = detect_space_lost(r, space, now_us, lost, QUIC_REC_MAX_SENT);
        if (n > QUIC_REC_MAX_SENT) n = QUIC_REC_MAX_SENT;
        if (n) (void)on_packets_lost(r, lost, n, now_us);
        total += n;
    }
    return total;
}

uint64_t quic_recovery_loss_time(const QuicRecovery *r) {
    uint64_t t = 0;
    int space;
    if (!r) return 0;
    for (space = 0; space < QUIC_REC_PN_SPACES; space++) {
        uint64_t lt = r->loss_time[space];
        if (lt && (t == 0 || lt < t)) t = lt;
    }
    return t;
}

void quic_recovery_discard_space(QuicRecovery *r, int space) {
    size_t i;
    if (!r || space < 0 || space >= QUIC_REC_PN_SPACES) return;
    {
        size_t out_i = 0, old_count = r->sent_count;
        for (i = 0; i < old_count; i++) {
            QuicSentPacket *p = &r->sent[i];
            if (p->space == space) {
                QuicSentPacket cp = *p;
                subtract_in_flight(r, &cp, 1);
                if (r->cb.on_discarded)
                    r->cb.on_discarded(r->cb.arg, space, cp.pn, cp.user);
                continue;
            }
            if (out_i != i) r->sent[out_i] = *p;
            out_i++;
        }
        if (out_i < old_count)
            memset(&r->sent[out_i], 0,
                   (old_count - out_i) * sizeof(r->sent[0]));
        r->sent_count = out_i;
    }
    r->time_of_last_ack_eliciting_us[space] = 0;
    r->ack_eliciting_in_flight[space] = 0;
    r->loss_time[space] = 0;
    r->has_largest_acked[space] = 0;
    r->largest_acked[space] = 0;
    r->pto_count = 0;
}

uint64_t quic_recovery_pto_duration(const QuicRecovery *r, int space) {
    uint64_t extra, duration;
    if (!r) return 0;
    extra = 4 * r->rttvar_us;
    if (extra < QUIC_REC_GRANULARITY_US) extra = QUIC_REC_GRANULARITY_US;
    duration = r->smoothed_rtt_us + extra;
    if (space == 2) duration += r->max_ack_delay_us;
    return duration;
}

uint64_t quic_recovery_pto_time(const QuicRecovery *r, int *space_out) {
    uint64_t best = 0;
    int best_space = 0;
    int space;
    uint64_t backoff;
    if (!r) return 0;
    backoff = 1ULL << (r->pto_count > QUIC_REC_PTO_MAX_BACKOFF
                           ? QUIC_REC_PTO_MAX_BACKOFF : r->pto_count);
    for (space = 0; space < QUIC_REC_PN_SPACES; space++) {
        uint64_t duration, t;
        if (r->ack_eliciting_in_flight[space] == 0) continue;
        duration = quic_recovery_pto_duration(r, space);
        if (duration > UINT64_MAX / backoff) duration = UINT64_MAX;
        else duration *= backoff;
        if (r->time_of_last_ack_eliciting_us[space] >
            UINT64_MAX - duration)
            t = UINT64_MAX;
        else
            t = r->time_of_last_ack_eliciting_us[space] + duration;
        if (best == 0 || t < best) { best = t; best_space = space; }
    }
    if (space_out) *space_out = best_space;
    return best;
}

void quic_recovery_on_pto(QuicRecovery *r, int space, uint64_t now_us) {
    if (!r) return;
    if (r->pto_count < QUIC_REC_PTO_MAX_BACKOFF) r->pto_count++;
    if (space >= 0 && space < QUIC_REC_PN_SPACES)
        r->time_of_last_ack_eliciting_us[space] = now_us;
}

int quic_recovery_can_send(const QuicRecovery *r, uint64_t bytes) {
    if (!r) return 0;
    if (r->bytes_in_flight > UINT64_MAX - bytes) return 0;
    return r->bytes_in_flight + bytes <= r->cwnd;
}

int quic_recovery_in_recovery(const QuicRecovery *r, uint64_t sent_time_us) {
    if (!r) return 0;
    return sent_time_us <= r->congestion_recovery_start_us;
}

void quic_recovery_set_fast_convergence(QuicRecovery *r, int enabled) {
    if (r) r->fast_convergence = enabled ? 1 : 0;
}

void quic_recovery_set_max_ack_delay(QuicRecovery *r, uint64_t us) {
    if (r) r->max_ack_delay_us = us;
}
