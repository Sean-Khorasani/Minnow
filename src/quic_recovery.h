#ifndef MF_QUIC_RECOVERY_H
#define MF_QUIC_RECOVERY_H

#include <stddef.h>
#include <stdint.h>

/* RFC 9002 loss detection and recovery + RFC 9438 CUBIC congestion control.
 *
 * Time is in microseconds. Packet number spaces match RFC 9000 §12.3:
 * 0 = Initial, 1 = Handshake, 2 = Application data.
 *
 * The module owns a bounded table of sent packets. Callers supply an opaque
 * per-packet token (`user`) which is returned in on_acked/on_lost/on_discarded
 * callbacks so frames can be retransmitted or freed.
 */

#define QUIC_REC_PN_SPACES 3
#define QUIC_REC_MAX_SENT 1024
#define QUIC_REC_INITIAL_RTT_US 333000ull
#define QUIC_REC_GRANULARITY_US 1000ull
#define QUIC_REC_DEFAULT_MAX_ACK_DELAY_US 25000ull
#define QUIC_REC_PACKET_THRESHOLD 3u
#define QUIC_REC_PTO_MAX_BACKOFF 20u

typedef struct {
    uint64_t lo;             /* inclusive, lo <= hi */
    uint64_t hi;
} QuicAckRange;

typedef struct {
    int in_use;
    int space;
    uint64_t pn;
    uint64_t time_sent_us;
    uint64_t size;
    uint64_t user;
    int ack_eliciting;
    int in_flight;
} QuicSentPacket;

typedef struct {
    void *arg;
    void (*on_acked)(void *arg, int space, uint64_t pn, uint64_t user);
    void (*on_lost)(void *arg, int space, uint64_t pn, uint64_t user);
    void (*on_discarded)(void *arg, int space, uint64_t pn, uint64_t user);
} QuicRecoveryCallbacks;

typedef struct {
    QuicSentPacket sent[QUIC_REC_MAX_SENT];
    size_t sent_count;
    QuicRecoveryCallbacks cb;

    uint64_t max_datagram_size;
    uint64_t min_window;
    uint64_t initial_window;
    uint64_t cwnd;
    uint64_t ssthresh;
    uint64_t bytes_in_flight;
    uint64_t ack_eliciting_in_flight[QUIC_REC_PN_SPACES];
    uint64_t time_of_last_ack_eliciting_us[QUIC_REC_PN_SPACES];

    int has_rtt;
    uint64_t latest_rtt_us;
    uint64_t min_rtt_us;
    uint64_t smoothed_rtt_us;
    uint64_t rttvar_us;
    uint64_t max_ack_delay_us;
    uint64_t first_rtt_sample_us;

    uint64_t largest_acked[QUIC_REC_PN_SPACES];
    int has_largest_acked[QUIC_REC_PN_SPACES];
    uint64_t time_of_largest_acked[QUIC_REC_PN_SPACES];
    uint64_t loss_time[QUIC_REC_PN_SPACES]; /* absolute us, 0 = none */
    uint64_t pto_count;

    /* Congestion control / CUBIC (RFC 9438). */
    uint64_t congestion_recovery_start_us;
    int app_limited;         /* when set, ACKs do not grow cwnd */
    int fast_convergence;
    int cubic_has_wmax;
    double cubic_w_max;      /* segments */
    double cubic_cwnd_prior; /* segments */
    double cubic_w_est;      /* segments */
    double cubic_k;          /* seconds */
    double cubic_t_epoch;    /* seconds */
    double cubic_cwnd_epoch; /* segments */
} QuicRecovery;

void quic_recovery_init(QuicRecovery *r, const QuicRecoveryCallbacks *cb,
                        uint64_t max_datagram_size);
/* Record a sent packet. Returns 0 on success, -1 if the sent table is full. */
int quic_recovery_on_packet_sent(QuicRecovery *r, int space, uint64_t pn,
                                 uint64_t now_us, uint64_t size,
                                 int ack_eliciting, int in_flight,
                                 uint64_t user);
/* Process a received ACK frame. `ranges` are inclusive ACK ranges (e.g.
 * decoded from RFC 9000 §19.3.1). Returns the number of newly acked packets. */
size_t quic_recovery_on_ack(QuicRecovery *r, int space, uint64_t largest_acked,
                            uint64_t ack_delay_us, uint64_t now_us,
                            const QuicAckRange *ranges, size_t nranges);
/* Detect and remove time-threshold/retransmission losses at now_us for all
 * spaces. Returns the number of newly lost packets. */
size_t quic_recovery_detect_lost(QuicRecovery *r, uint64_t now_us);
/* Discard all sent packets in a packet number space (keys discarded). */
void quic_recovery_discard_space(QuicRecovery *r, int space);
/* Earliest absolute loss-detection time across spaces, or 0 if none. */
uint64_t quic_recovery_loss_time(const QuicRecovery *r);
/* Absolute PTO deadline (us) and its packet number space; 0 if no ack-eliciting
 * packets are in flight. */
uint64_t quic_recovery_pto_time(const QuicRecovery *r, int *space_out);
/* Note that the PTO timer fired for `space` at `now_us` (backs off the next
 * PTO and re-arms from the probe time). */
void quic_recovery_on_pto(QuicRecovery *r, int space, uint64_t now_us);
/* Base PTO duration for `space` before backoff, in microseconds. */
uint64_t quic_recovery_pto_duration(const QuicRecovery *r, int space);

int quic_recovery_can_send(const QuicRecovery *r, uint64_t bytes);
int quic_recovery_in_recovery(const QuicRecovery *r, uint64_t sent_time_us);
void quic_recovery_set_fast_convergence(QuicRecovery *r, int enabled);
void quic_recovery_set_max_ack_delay(QuicRecovery *r, uint64_t us);

#endif /* MF_QUIC_RECOVERY_H */
