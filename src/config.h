#ifndef ALFREDSPOOF_CONFIG_H
#define ALFREDSPOOF_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#define MAX_PORTS 32
#define MAX_DOMAINS 32

#define MODE_NFQ   0
#define MODE_RELAY 1

#define TIMING_HELLO     0
#define TIMING_HANDSHAKE 1
#define TIMING_BOTH      2

typedef struct {
    int mode;               /* MODE_NFQ or MODE_RELAY */
    int timing;             /* TIMING_HELLO, TIMING_HANDSHAKE, or TIMING_BOTH (nfq mode) */
    int ports[MAX_PORTS];
    int port_count;
    uint16_t queue_num;
    uint32_t fwmark;
    uint32_t relay_mark;
    uint32_t bypass_mark;   /* set after NFQ in relay mode (0x2024 bypasses sing-box/Throne auto_redirect) */
    uint32_t tricks;        /* bitmask of TRICK_* */
    uint8_t ttl;
    int32_t seq_offset;
    uint32_t ts_delta;
    uint32_t ack_delta;
    int repeat;
    int match_len;
    int decoy_profile;      /* DECOY_PROFILE_CHROME | DECOY_PROFILE_PQ | DECOY_PROFILE_COMPACT */
    int delay_ms;           /* delay after final 3-way ACK before injecting decoy (0..500) */
    int ack_timeout_ms;     /* wait for server duplicate ACK in relay mode (100..15000) */
    int wait_ack;           /* 1 = hold relay until dup ACK received (or timeout) */
    int strict_ack;         /* 1 = abort relay connection if dup ACK times out */
    int max_conns;          /* max concurrent relay sessions (1..512) */
    int auto_nft;
    int verbose;
    char fake_sni[512];
    char listen_host[128];
    uint16_t listen_port;
    char connect_host[256];
    uint16_t connect_port;
    char interface[64];     /* "auto" (bypass TUN), "off", or physical NIC name (e.g. wlan0) */
    char exclude_sni[MAX_DOMAINS][128];
    int exclude_count;
    char only_sni[MAX_DOMAINS][128];
    int only_count;
} spoof_config_t;

void config_init_defaults(spoof_config_t *cfg);
int config_parse_mode(const char *s, int *out_mode);
int config_parse_timing(const char *s, int *out_timing);
int config_parse_decoy_profile(const char *s, int *out_profile);
int config_parse_tricks(const char *s, uint32_t *out_mask);
int config_parse_ports(const char *s, int *ports, int max_ports);
int config_parse_domains(const char *s, char out[MAX_DOMAINS][128], int max_items);
int config_parse_hostport(const char *s, char *host, size_t host_cap, uint16_t *port);
int config_load_file(spoof_config_t *cfg, const char *path);
int config_sni_allowed(const spoof_config_t *cfg, const char *sni);
void config_format_tricks(uint32_t mask, char *buf, size_t buf_cap);

#endif
