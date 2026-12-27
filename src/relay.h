#ifndef ALFREDSPOOF_RELAY_H
#define ALFREDSPOOF_RELAY_H

#include "config.h"
#include "nfq.h"
#include "packet_craft.h"
#include <pthread.h>
#include <signal.h>
#include <stdint.h>

#define MAX_RELAY_SLOTS 256

#define RS_FREE          0
#define RS_WAIT_SYN      1
#define RS_WAIT_SYNACK   2
#define RS_WAIT_ACK      3
#define RS_WAIT_FAKE_ACK 4
#define RS_READY         5
#define RS_FAILED        6

typedef struct {
    int state;
    uint64_t gen_id;
    int family;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t sport;
    uint16_t dport;
    uint32_t syn_seq;
    uint32_t syn_ack_seq;
    int fake_sent;
    int fake_acked;
    uint64_t deadline_ms;
    char out_iface[16];
    /* Owned solely by relay thread: */
    int client_fd;
    int server_fd;
    int connecting;
    uint8_t *c2s_buf;
    size_t c2s_off;
    size_t c2s_len;
    uint8_t *s2c_buf;
    size_t s2c_off;
    size_t s2c_len;
    int c_eof;
    int s_eof;
    int c_shut;
    int s_shut;
} relay_slot_t;

typedef struct {
    pthread_mutex_t lock;
    relay_slot_t slots[MAX_RELAY_SLOTS];
    uint64_t next_gen;
    int wake_efd;
    spoof_stats_t *stats;
} relay_table_t;

typedef struct {
    uint32_t verdict;     /* NF_ACCEPT or NF_DROP */
    int schedule_fake;
    int slot_idx;
    uint64_t gen_id;
    int need_wait_ack;
    int wake_relay;
} relay_action_t;

void relay_table_init(relay_table_t *rt, spoof_stats_t *stats);
void relay_table_destroy(relay_table_t *rt);

/* Exposed for unit testing of the handshake + dup-ACK state machine. */
void relay_handle_packet_event(
    relay_table_t *rt,
    const spoof_config_t *cfg,
    uint8_t hook,
    const parsed_tcp_t *pkt,
    uint64_t now_ms,
    relay_action_t *act
);

int relay_resolve_connect_addr(
    const spoof_config_t *cfg,
    int *out_family,
    char *out_ip_str,
    size_t ip_str_cap
);

int relay_run(const spoof_config_t *cfg, volatile sig_atomic_t *stop_flag, spoof_stats_t *stats);

#endif
