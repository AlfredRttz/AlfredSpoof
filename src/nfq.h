#ifndef ALFREDSPOOF_NFQ_H
#define ALFREDSPOOF_NFQ_H

#include "config.h"
#include "flow_cache.h"
#include "packet_craft.h"
#include <signal.h>
#include <stdint.h>

typedef struct {
    uint64_t packets;
    uint64_t tls_hellos;
    uint64_t spoofed;
    uint64_t injected;
    uint64_t skipped_mark;
    uint64_t skipped_sni;
    uint64_t skipped_flow;
    uint64_t inject_errors;
} spoof_stats_t;

int nft_format_rules(const spoof_config_t *cfg, char *buf, size_t buf_cap);
int nft_install_rules(const spoof_config_t *cfg);
int nft_cleanup_rules(void);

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
