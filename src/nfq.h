#ifndef ALFREDSPOOF_NFQ_H
#define ALFREDSPOOF_NFQ_H

#include "config.h"
#include "flow_cache.h"
#include "packet_craft.h"
#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#define NFT_TABLE_NFQ   "alfredspoof"
#define NFT_TABLE_RELAY "alfredspoof_relay"

typedef struct {
    uint64_t packets;
    uint64_t tls_hellos;
    uint64_t spoofed;
    uint64_t injected;
    uint64_t skipped_mark;
    uint64_t skipped_sni;
    uint64_t skipped_flow;
    uint64_t inject_errors;
    uint64_t relay_conns;
    uint64_t fake_acked;
    uint64_t ack_timeouts;
    uint64_t rst_aborts;
    uint64_t dropped_dupacks;
} spoof_stats_t;

typedef struct {
    int has_id;
    uint32_t pkt_id_be;
    uint8_t hook;
    uint32_t pkt_mark;
    const uint8_t *payload;
    size_t payload_len;
} nfq_pkt_meta_t;

uint64_t spoof_monotonic_ms(void);
uint32_t spoof_resolve_tricks(const spoof_config_t *cfg, const parsed_tcp_t *pkt);
size_t spoof_inject_decoy(
    const spoof_config_t *cfg,
    raw_sender_t *rs,
    const parsed_tcp_t *pkt,
    const uint8_t *decoy,
    size_t decoy_len,
    const char *fake_sni,
    const char *real_sni,
    uint32_t active_mask,
    spoof_stats_t *stats
);

int nft_format_rules(const spoof_config_t *cfg, char *buf, size_t buf_cap);
int nft_format_relay_rules(
    const spoof_config_t *cfg,
    int connect_family,
    const char *connect_ip_str,
    char *buf,
    size_t buf_cap
);
int nft_install_rules(const spoof_config_t *cfg);
int nft_install_relay_rules(const spoof_config_t *cfg, int connect_family, const char *connect_ip_str);
int nft_cleanup_table(const char *table_name);
int nft_cleanup_rules(void);

int nfq_open_queue(uint16_t queue_num, uint32_t copy_range, uint32_t *seq);
void nfq_send_verdict(int fd, uint16_t queue_num, uint32_t pkt_id_be, uint32_t verdict, uint32_t *seq);
void nfq_send_verdict_mark(
    int fd,
    uint16_t queue_num,
    uint32_t pkt_id_be,
    uint32_t verdict,
    uint32_t mark,
    uint32_t *seq
);
void nfq_parse_attrs(uint8_t *attr_ptr, size_t attr_rem, nfq_pkt_meta_t *out);

/* Exposed for unit testing of the core packet decision + crafting pipeline. */
void nfq_process_payload(
    const spoof_config_t *cfg,
    flow_cache_t *fc,
    raw_sender_t *rs,
    const uint8_t *payload,
    size_t payload_len,
    uint32_t pkt_mark,
    spoof_stats_t *stats
);

int nfq_run_loop(const spoof_config_t *cfg, volatile sig_atomic_t *stop_flag, spoof_stats_t *stats);

#endif
