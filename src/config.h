#ifndef ALFREDSPOOF_CONFIG_H
#define ALFREDSPOOF_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#define MAX_PORTS 32
#define MAX_DOMAINS 32

typedef struct {
    int ports[MAX_PORTS];
    int port_count;
    uint16_t queue_num;
    uint32_t fwmark;
    uint32_t tricks;        /* bitmask of TRICK_* */
    uint8_t ttl;
    int32_t seq_offset;
    uint32_t ts_delta;
    uint32_t ack_delta;
    int repeat;
    int match_len;
    int auto_nft;
    int verbose;
    char fake_sni[256];
    char exclude_sni[MAX_DOMAINS][128];
    int exclude_count;
    char only_sni[MAX_DOMAINS][128];
    int only_count;
} spoof_config_t;

void config_init_defaults(spoof_config_t *cfg);
int config_parse_tricks(const char *s, uint32_t *out_mask);
int config_parse_ports(const char *s, int *ports, int max_ports);
int config_parse_domains(const char *s, char out[MAX_DOMAINS][128], int max_items);
int config_load_file(spoof_config_t *cfg, const char *path);
int config_sni_allowed(const spoof_config_t *cfg, const char *sni);
void config_format_tricks(uint32_t mask, char *buf, size_t buf_cap);

#endif
