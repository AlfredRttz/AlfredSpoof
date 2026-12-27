#ifndef ALFREDSPOOF_PACKET_CRAFT_H
#define ALFREDSPOOF_PACKET_CRAFT_H

#include <stddef.h>
#include <stdint.h>

#define TRICK_BADTS   (1u << 0)
#define TRICK_TTL     (1u << 1)
#define TRICK_BADSEQ  (1u << 2)
#define TRICK_BADACK  (1u << 3)
#define TRICK_BADSUM  (1u << 4)
#define TRICK_BADMD5  (1u << 5)
#define TRICK_PRESEQ  (1u << 6)
#define TRICK_AUTO    (1u << 31)

typedef struct {
    int family;             /* AF_INET or AF_INET6 */
    uint8_t src_ip[16];     /* 4 bytes used for v4, 16 for v6 */
    uint8_t dst_ip[16];
    uint16_t orig_ip_id;    /* host byte order (IPv4 only) */
    uint8_t orig_ttl;
    uint16_t sport;         /* host byte order */
    uint16_t dport;         /* host byte order */
    uint32_t seq;           /* host byte order */
    uint32_t ack;           /* host byte order */
    uint16_t window;        /* host byte order */
    uint8_t flags;
    int has_ts;
    uint32_t ts_val;        /* host byte order */
    uint32_t ts_ecr;        /* host byte order */
    const uint8_t *payload;
    size_t payload_len;
} parsed_tcp_t;

typedef struct {
    uint32_t trick;         /* single TRICK_* bit */
    uint8_t ttl;            /* used for TRICK_TTL */
    int32_t seq_offset;     /* used for TRICK_BADSEQ */
    uint32_t ts_delta;      /* used for TRICK_BADTS (PAWS) */
    uint32_t ack_delta;     /* used for TRICK_BADACK */
} spoof_params_t;

typedef struct {
    int fd4;
    int fd6;
    uint32_t fwmark;
    char bound_if4[16];
    char bound_if6[16];
} raw_sender_t;

uint16_t inet_checksum(const void *data, size_t len);
int parse_tcp_packet(const uint8_t *pkt, size_t len, parsed_tcp_t *out);

size_t craft_fake_tcp_packet(
    const parsed_tcp_t *orig,
    const uint8_t *payload,
    size_t payload_len,
    const spoof_params_t *params,
    uint8_t *out,
    size_t out_cap
);

int raw_sender_open(raw_sender_t *rs, uint32_t fwmark);
int raw_sender_bind_device(raw_sender_t *rs, int family, const char *ifname);
void raw_sender_close(raw_sender_t *rs);
int raw_sender_inject(raw_sender_t *rs, const parsed_tcp_t *orig, const uint8_t *pkt, size_t pkt_len);

#endif
