#ifndef ALFREDSPOOF_FLOW_CACHE_H
#define ALFREDSPOOF_FLOW_CACHE_H

#include "packet_craft.h"
#include <stdint.h>
#include <time.h>

#define FLOW_CACHE_CAP 1024

typedef struct {
    int used;
    int family;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t sport;
    uint16_t dport;
    time_t seen_at;
} flow_entry_t;

typedef struct {
    flow_entry_t entries[FLOW_CACHE_CAP];
    int ttl_secs;
} flow_cache_t;

void flow_cache_init(flow_cache_t *fc, int ttl_secs);
/* Returns 1 if flow was already seen within TTL; otherwise records it and returns 0. */
int flow_cache_seen_or_add(flow_cache_t *fc, const parsed_tcp_t *pkt, time_t now);

#endif
