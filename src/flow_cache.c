#include "flow_cache.h"

#include <string.h>
#include <sys/socket.h>

static uint32_t hash_flow(const parsed_tcp_t *p) {
    uint32_t h = 2166136261u;
    h = (h ^ (uint32_t)p->family) * 16777619u;
    size_t n = (p->family == AF_INET) ? 4 : 16;
    for (size_t i = 0; i < n; i++) h = (h ^ p->src_ip[i]) * 16777619u;
    for (size_t i = 0; i < n; i++) h = (h ^ p->dst_ip[i]) * 16777619u;
    h = (h ^ p->sport) * 16777619u;
    h = (h ^ p->dport) * 16777619u;
    return h;
}

void flow_cache_init(flow_cache_t *fc, int ttl_secs) {
    memset(fc, 0, sizeof(*fc));
    fc->ttl_secs = (ttl_secs > 0) ? ttl_secs : 30;
}

int flow_cache_seen_or_add(flow_cache_t *fc, const parsed_tcp_t *p, time_t now) {
    if (!fc || !p) return 0;
    uint32_t base = hash_flow(p) % FLOW_CACHE_CAP;
    int oldest_idx = (int)base;

    for (uint32_t probe = 0; probe < 8; probe++) {
        int idx = (int)((base + probe) % FLOW_CACHE_CAP);
        flow_entry_t *e = &fc->entries[idx];
        if (!e->used) {
            e->used = 1;
            e->family = p->family;
            memcpy(e->src_ip, p->src_ip, 16);
            memcpy(e->dst_ip, p->dst_ip, 16);
            e->sport = p->sport;
            e->dport = p->dport;
            e->seen_at = now;
            return 0;
        }
        if (e->family == p->family &&
            e->sport == p->sport &&
            e->dport == p->dport &&
            memcmp(e->src_ip, p->src_ip, 16) == 0 &&
            memcmp(e->dst_ip, p->dst_ip, 16) == 0) {
            if ((now - e->seen_at) < fc->ttl_secs) {
                return 1;
            }
            e->seen_at = now;
            return 0;
        }
        if (e->seen_at < fc->entries[oldest_idx].seen_at) {
            oldest_idx = idx;
        }
    }

    flow_entry_t *e = &fc->entries[oldest_idx];
    e->used = 1;
    e->family = p->family;
    memcpy(e->src_ip, p->src_ip, 16);
    memcpy(e->dst_ip, p->dst_ip, 16);
    e->sport = p->sport;
    e->dport = p->dport;
    e->seen_at = now;
    return 0;
}
